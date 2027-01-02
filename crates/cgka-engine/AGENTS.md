# AGENTS.md — cgka-engine

Agent map for the OpenMLS-backed `cgka_traits::CgkaEngine` implementation. For the human overview, test tiers, and
background-recovery concepts, read [`README.md`](README.md). Test file map: [`tests/AGENTS.md`](tests/AGENTS.md).
Source-local rules: [`src/AGENTS.md`](src/AGENTS.md).

The engine is a **thin coordinator** above OpenMLS (pinned fork, workspace `Cargo.toml`), not a re-implementation of
MLS. It owns what OpenMLS does not enforce: commit sequencing, fork adjudication through distributed convergence,
capability negotiation, and MIP-03 admin policy.

## Contents

- [Where to start](#where-to-start)
- [Module map](#module-map)
- [Design deviations](#design-deviations)
- [Publish-before-apply](#publish-before-apply)
- [Fork resolution and branch-relative peel](#fork-resolution-and-branch-relative-peel)
- [Invariants](#invariants)
- [Regression-pinned rules](#regression-pinned-rules)
- [Verification](#verification)

## Where to start

| Task | Open |
| --- | --- |
| Public surface | `src/engine.rs` (`Engine<S>`, `EngineBuilder`); every `CgkaEngine` method dispatches from here |
| State machine | `src/epoch_manager.rs` + `cgka_traits::engine_state` |
| Inbound message | `message_processor/mod.rs::do_ingest` → `message_processor/ingest.rs::ingest_group_message` (peel → classify → apply) |
| Outbound intent | `message_processor/mod.rs::do_send` → matching `do_send_*` in `message_processor/send.rs` (or `do_*` in `group_lifecycle.rs` / `upgrade.rs`) |
| Feature capability | `src/feature_registry.rs` + `tests/engine/capabilities.rs` |
| Fork handling | `commit_should_enter_convergence` in `message_processor/ingest.rs` + `src/distributed_convergence.rs`; see [Fork resolution](#fork-resolution-and-branch-relative-peel) |
| SelfRemove auto-commit eligibility | `src/auto_committer.rs` |
| Wire-format policy | `src/wire_format.rs` (read the module comment first; known revisit point) |

## Module map

Each module's top-level rustdoc is the source of truth; this is an index.

| Module | Owns |
| --- | --- |
| `engine.rs` | `Engine<S>`, `EngineBuilder`, `CgkaEngine` impl, `drain_events` / `drain_auto_publish` / `drain_auto_proposals` queues, and `SystemMonotonicClock`. Re-exports `SystemWallClock` and `OsEntropy` from `cgka_traits`. |
| `identity.rs` | Local signer + credential bundle; `member_id_of_processed_message` / `member_id_of_sender` chokepoints |
| `provider.rs` | Single internal OpenMLS crypto boundary (`EngineCrypto` = `openmls_rust_crypto::RustCrypto`, `new_crypto()`), ad-hoc `OpenMlsProvider` adapter composed from crypto + storage, and `engine_supports_ciphersuite`. Its `MARMOT_CIPHERSUITES` table, named by OpenMLS variant, is the only place that says which suites this build operates and how they rank: `ciphersuite_security_rank` (ReInit upgrades and creator preference), `is_post_quantum_ciphersuite(_id)` (push policy, the account PQ seed, history-delivery budgets) and `known_secondary_ciphersuite_ids` (with `RETIRED_SECONDARY_CIPHERSUITE_IDS`, for derived-slot scans after a codepoint moves) read it; never classify a suite by raw codepoint elsewhere (#4234). Production retains `RustCrypto` (Config A) because `openmls_libcrux_crypto` currently uses non-strict `hacl::ed25519::verify` without weak/small-order public-key or `R` checks. `openmls_libcrux_crypto` remains dev-only for cross-provider PQ KATs; PQ ciphersuites (`0x0020`) are built unconditionally; `EngineBuilder` still operates only `[0x0001]` (`[DEFAULT_CIPHERSUITE]`) unless a caller opts in via `EngineBuilder::supported_ciphersuites` (`#3974`), as `MarmotAppConfig::white_noise()` does with `[0x0001, 0x0020]`. |
| `feature_registry.rs` | Runtime feature → capability-requirement registry |
| `capabilities.rs` | `cgka_traits::Capability` ↔ OpenMLS `Capabilities` translation, full-list `effective_leaf_ciphersuites`, and `leaf_node_advertises_ciphersuite` |
| `capability_manager.rs` | `feature_status`, `upgradeable_capabilities` (read from every current leaf), own-leaf and added-leaf profile checks |
| `leaf_advertisement.rs` | What the own leaf and sibling leaves advertise: `own_leaf_refresh_extensions` (a self-update re-advertises every supported component, installs missing `0x8013` leaf instances, strips Epoch-1 `0x8010` proofs, and carries a due device tag while keeping every other leaf byte), `own_leaf_refresh_capabilities` (updates `Capabilities.ciphersuites` and unions missing registered non-default `ExtensionType`s such as `0xf2e3` while preserving versions/existing extensions/proposals/credentials), `own_leaf_missing_app_components` (app-component and `0x8013` freshness, preserving its `AppComponentSet` contract), `own_leaf_ciphersuites_stale` / `own_leaf_advertises_ciphersuite` / `sibling_leaf_advertises_ciphersuite`, `own_commit_leaf_parameters` (every other own Commit's UpdatePath leaf, updating tag, due `0x8013`, and stale `ciphersuites`/extensions), per-component leaf-support blockers |
| `key_package.rs` | `fresh_key_package` (tagged once the device can tag), KeyPackage parse-time lifetime / OpenMLS accepted-range checks, `KeyPackageMetadata.advertised_ciphersuites`, `sibling_leaf_matches` / `sibling_leaf_supports`, `key_package_advertises_current_capabilities` (also stale when advertised `ciphersuites` or tag differ; refresh scheduling is a higher-layer concern), `durably_owned_key_packages_with_validity` (the owned list, the one clock reading its lifetimes are judged at, the next lifetime bound ahead, whether a stored bundle was skipped as undecodable, and whether a lifetime check disagreed with that reading; mdk#3273) |
| `group_lifecycle.rs` | `do_create_group` (on the current profile it requires account-devices exactly when its own leaf and every founding KeyPackage advertise it, mdk#2628 item 2.3; it can create under a host-chosen group id that names no record or live state this device holds, for a device link, on the current profile only; a device group's founding Add is a link's: with a member, exactly one KeyPackage and a roster update setting that device's entry, staged by value and held to the link shape by `Engine::validate_own_commit`, D41), `do_join_welcome` (joins a device group only through the Welcome a stored `DeviceGroupWelcomeExpectation` names: its sender leaf's signature key, adding this device by the `KeyPackageRef` the link confirmed, before its deadline, consuming the expectation in the join's transaction; while one is stored, every other Welcome into that group id is refused too, and while it is unexpired, so is a Welcome into any other group that adds this device by that KeyPackage; mdk#2628 D28, D30, D41; a Welcome an expectation waits for, by its `KeyPackageRef`, is held to that link rather than to a local forget's dated cutoff, so a device that forgot its device group joins it again through the next link; a `WelcomeRoute` says whether a Welcome came as a delivery or as a sibling Welcome, and only the sibling route may consume a private KeyPackage; a sibling Welcome into a copy still held active is held rather than offered; see the sibling-hold rule under [Regression-pinned rules](#regression-pinned-rules)), `*_with_ratchet_tree` join/ingest/rejoin/sibling paths (`resolve_welcome_ratchet_tree` enforces strict single tree source: inline extension xor exact-decoded caller-supplied `RatchetTreeIn`, plus R1/R11 reference checks, attached via `JoinBuilder::with_ratchet_tree` while keeping `skip_lifetime_validation()`, and `terminal_welcome_error` deliberately leaves `EngineError::WelcomeRatchetTreeUnavailable` non-terminal; mdk#3516), `inspect_welcome_for_ratchet_tree_fetch` / `inspect_sibling_welcome_for_ratchet_tree_fetch` (non-consuming pre-fetch R9 inspection inside `with_read_snapshot` + throwaway `MemoryStorage` deriving `MLS-Exporter("marmot", "ratchet-tree-v1", 32)` `RatchetTreeBlobKey` without mutating non-last-resort KeyPackages), `rejoin_retry` & `retire_expired_rejoin_offer` |
| `ratchet_tree_blob.rs` | External ratchet tree blob cryptography & verification (`features/ratchet-tree-reference.md`, mdk#3516): `RatchetTreeBlobKey` (redacted `Debug`, zeroized), NIP-44 `padded_len` without the 65,535-byte cap, ChaCha20-Poly1305 encryption/decryption with AAD `"marmot-ratchet-tree-v1"`, and strict size/SHA-256 vs AEAD/padding/trailing-zero/`RatchetTreeIn` error separation (`RatchetTreeBlobError`) |
| `ratchet_tree_custody.rs` | The sender's side of ratchet trees by reference (mdk#3516): building a staged commit's blob and its invite custody rows, the one rule for when a blob's custody ends (`blob_custody_ends_at`: a delivery's 30 days start when it is released, and a held one keeps the blob), condemning blobs that are never released, and `RatchetTreeCustody`, the borrowed view with the methods hosts call on blobs and expired invitations. `Engine::ratchet_tree_custody` lends it, and the account session and its runtime pass it on, so a new method goes on the view only |
| `welcome_content.rs` | `WelcomeContentId`, the content id every delivery of one Welcome shares (the hash of its MLS bytes), kept private so only `record_join` (a completed join, which also retires its group's other rejoin offers; an automatic rejoin keeps those for a later epoch) and `decline_rejoin_offer` write its dedup marker; every refusal marks only its delivery's wrapper (mdk#3514) |
| `welcome_split.rs` | `SplitWelcome`: extracts one single-recipient `MLSMessage(Welcome)` per target `KeyPackageRef` (RFC 9420 §12.4.3.1, mdk#3516 Rule R11) so outbound Welcomes carry no co-invitee `EncryptedGroupSecrets` entries |
| `outbound_welcomes.rs` | What this device still owes the members it added: binding a sealed Welcome to its stored row, the outstanding work and each Welcome's status, and its end (delivered, withdrawn, expired), also before its group is hydrated. Staging a Welcome with its commit is `message_processor/store.rs` |
| `message_processor/` | `mod.rs`: entry points (`do_ingest`, `do_send`, convergence/queue drains, `replay_buffered_messages`), shared helpers, re-exports. `ingest.rs`: inbound path, peel/snapshot recovery, `convergence_ingest_outcome`. `send.rs`: `do_send_*` incl. `do_send_invite` / `do_send_leave`, MIP-03 guards. `store.rs`: durable persistence, dedup classification, stored-message transitions, `retire_raw_wrapper`. `application_replay.rs`: bounded background drain of retained canonical applications |
| `message_disposition.rs` | Closed classification of why a raw inbound message was not applied; shared by both seams and the deferred-peel lifecycle |
| `epoch_manager.rs` | Only mutator of `EpochState`; one `PendingPublication` per staged commit: all the engine keeps in memory about it, its origin commit and the queued intent or host change it carries included |
| `group_state_changes.rs` | Pure before/after diffs (admins, profile name, avatar) → `GroupStateChange` / `GroupEvent::GroupStateChanged` |
| `publish.rs` | `do_confirm_published` (merge staged commit + mirror Marmot/cache) and `do_publish_failed` (`clear_pending_commit` + re-derive) |
| `pending_commit_guard.rs` | `PendingCommitCleanupGuard`: clears an orphaned OpenMLS pending commit if a commit-producing send path exits before handing off a `PendingStateRef` |
| `auto_committer.rs` | `decide_with_reason(mls_group, proposal) -> AutoCommitDecisionReport` (SelfRemove auto-commit eligibility + stable `reason`) |
| `self_update.rs` | Pure own-leaf rotation for `SendIntent::SelfUpdate` (`force_self_update`, no proposal-store consumption) |
| `upgrade.rs` | `do_upgrade_group_capabilities` (MLS primitives via `GroupContextExtensions`, app components via `AppDataUpdate`) |
| `update_group_data.rs` | `SendIntent::UpdateGroupData`: stages an `AppDataUpdate` for `marmot.group.profile.v1`; admin-policy and routing updates are out of scope. Also `SendIntent::RecordRemovedSlot`, a removed slot's lone record (mdk#2761): one roster `SetRejectedSlot` with reason `removed` and no tag signature key (marmot#520), in a group that requires the roster (`DeviceRosterNotRequired` otherwise), for a slot the roster holds neither as a device nor as a rejected slot; never queued (`LinkDeviceUnsettled`); no `OwnCommitIntent` re-issue |
| `disband.rs` | Durable terminal group-disband workflow |
| `reinit.rs` | Two-phase `ReInit` (`0x8010` / `marmot.group.reinit.v1` + `kind 462`/`463` codecs, `0x800e` device-group and legacy-profile exclusion, `Reinitializing -> Recovering -> Reinitialized` convergence settlement with `preflight_convergence_for_staging` and Phase-1/2 `new_group_id` free-id guards, Phase-2 `G_new` construction with rotated `0x8004` and an inline ratchet tree (`complete_reinit_phase2`) or one by reference staged as an encrypted blob before commit (`measure_reinit_phase2_inline_welcomes` / `prepare_reinit_phase2_reference` / `commit_prepared_reinit_phase2` / `abort_prepared_reinit_phase2`, crash leftovers discarded on the next attempt or when Phase 2 is abandoned; `measure_reinit_phase2_before_commit` dry-runs Phase 1 and Phase 2 on an in-memory `OverlayStorage` to measure the inline and by-reference Welcomes before committing), Epoch-1 leaf/signer authentication, durable `(leaf_index, incarnation_start_epoch)` tracking, fail-closed lapse checks, atomic secret/offer erasure, secret-scrubbed `without_secrets()` public read views, non-evicting deferred Welcome retries across transient errors and restarts via `reevaluate_pending_reinit_welcomes` / hydration, and open-time + explicit abandonment sweeps with periodic scheduling deferred to PR 2.3c) |
| `account_devices_activation.rs` | `SendIntent::EnableAccountDevices`: one admin Commit that requires 0x800d (and removes a stray GroupContext entry under its id) through the AppDataUpdate path; one eligibility check, `account_devices_activation_refusal`, serves the host's read and the refusal before staging, and derives its leaf reason from the same per-account walk as `account_devices_activation_blockers`, which names each blocking account with one reason for the host to disclose; a send queued behind convergence is checked before it is queued, and a drain-time refusal is retired like any other (`queued_intent_refusal.rs`); no `OwnCommitIntent` re-issue |
| `leave_retry.rs` | When a pending leave that no relay took is sent again: `leave_proposal_refused` (the session reports a SelfRemove every relay refused), the same count for a refused step-down (written in `do_publish_failed_with_fanout`'s transaction), and the wait, 30 s doubling to 1 h per epoch, that `LeaveRequest::retry` carries across restarts |
| `link_device.rs` | `SendIntent::LinkDevice`: one admin Commit in a device group that adds the KeyPackage a link confirmed and sets its roster entry, through the shared Adds-plus-AppDataUpdates staging, taking nothing from the proposal store; refused unless the group requires 0x800e, the KeyPackage is this account's and supports the group, and the update sets exactly one device entry; never queued (`LinkDeviceUnsettled` while the group settles, an own Commit is in flight or an earlier send is queued); no `OwnCommitIntent` re-issue. Also `SendIntent::UnlinkDevice`, its undo for a link whose new device never committed (D40): one admin Commit removing exactly one listed roster entry and, if the tree still has it, one other leaf of the account, under the same rules |
| `own_commit_intent.rs` | `OwnCommitIntent` records and re-issue of own commits superseded by branch selection (mdk#1734) |
| `queued_intent_refusal.rs` | What the outbound drain does with a queued intent whose preparation fails on the settled state (mdk#2694): retire and announce (`GroupEvent::QueuedIntentRefused`) a refusal, keep a failure the device or a closed group-wide gate caused; check an intent's KeyPackages before it is queued (a same-account Add's sibling checks: `check_queued_sibling_add` in `own_account_devices.rs`) |
| `own_account_devices.rs` | `SendIntent::AddOwnAccountDevices` / `RemoveOwnAccountDevices`: a by-value same-account Commit that leaves the proposal store alone, refused unless the classifier calls it same-account (so only while the group requires 0x800d); no `OwnCommitIntent` re-issue. An Add names each sibling by its roster slot (`SiblingKeyPackage`) and stages that sibling's Welcome for the device group, never the transport (mdk#2628 3.5b-2); `owed_sibling_welcomes`, `carry_sibling_welcome`, `sibling_welcome_delivered` and `sibling_welcome_send_failed` hand it to the app's 461 sender, and each state change a delivery makes writes its `MessageStateChanged` row. `sibling_add_refusal` and `chat_sibling_add_refusal` run an Add's checks short of staging it, the account's leaf limit included, writing nothing, so the app spends no KeyPackage on a chat that would refuse (3.5c) |
| `maintenance.rs` | KeyPackage replacement staging and promotion (OpenMLS material and the lifecycle record in one transaction), the own-leaf hash, native recovery source/grant validation and atomic `RecoverMembers` preparation, and mandatory sender-ratchet rotation after own-checkpoint installation. Replay rotation uses a durable Manual obligation whose phase cannot release the restored epoch's application-send gate; its private epoch-bound id is pruned only after exact checkpoints at the same horizon. Ordinary scheduling and other account records live above the engine; it adds no storage forwards for them (mdk#2602) |
| `private_key_packages.rs` | Private KeyPackages (mdk#2628 item 3.4b): single-use KeyPackages issued to one sibling slot, kept with their keys but never in the published inventory; the request (459) and hand-off (460) codecs, the receiver's KeyPackage checks (same account, a device tag that reads as the sender's slot, not last-resort, unexpired; mdk#2628 D33), stock counting, the per-sibling cap (a request at the cap is answered with the newest unexpired ones handed over again, never by deleting one; mdk#2628 D42), and discard. An ordinary Welcome that names one is refused as not addressed to this device. A sibling Welcome (461, mdk#2628 3.5b) is its codec and `Engine::join_sibling_welcome`: the caller admits it from the trusted device group, and the join consumes only the ref it names, issued to its sender's slot, deleting that issued record in the join's transaction; it is recorded under an id derived from its carrier's, so it never overwrites the device-group message's own record. |
| `sibling_recovery.rs` | Trusted device-group sibling chat healing (`kind 479`, `mdk#5252`, `marmot#574` wire v1): strict bounded JSON codecs (`"v": 1`, duplicate-key & canonical-integer rejection) for `SiblingRecoveryMessage` (`Probe`, `Offer`, `Grant` signed over canonical QUIC-varint `SiblingRecoveryGrantTBS`, `RecoveryWelcome` with optional `RatchetTreeReference`), coordinator exact-signer resolution on current settled state / corroboration / staging (`evaluate_sibling_recovery_probe`, `stage_sibling_recovery_grant`), and requester probe/key-package (`retain_signer: bool` preserving shared signers on discard)/grant/tentative-Welcome validation & hybrid-consent admission (`build_sibling_recovery_probe`, `issue_sibling_recovery_key_package`, `sign_sibling_recovery_grant`, `inspect_sibling_recovery_welcome_for_ratchet_tree_fetch`, `join_sibling_recovery_welcome`, `peel_stored_sibling_recovery_welcome`). Leaves unsolicited `kind 461` D72-locked (`SiblingWelcomeJoin::Held`) and `#2672` `sign_group_recovery` `Unrecoverable`-only. |
| `change_generation.rs` | Per-group change generations for published read answers (mdk#3273): `group_change_generations` pairs the backend's per-group write count with availability and the lifecycle state, held by value, in two scopes (`state`, and `hydrated` for answers read from a loaded group). Application-message ratchet steps move neither |
| `group_authority.rs` | Advisory live-engine authority facts for conversation capture; mutations still validate authority |
| `app_components.rs` | `app_data_dictionary` helpers, LeafNode/group `app_components` bytes, group profile and admin-policy bytes, the resulting-state check every send path and replay call (`validate_current_profile_invariants_for_staged_commit`, including the account-devices and device-roster rules) and its join-time twin (`validate_joined_group_invariants`), the Welcome author check, standalone proposal admission, and `resolved_app_data_update` / `apply_app_data_updates`, the one place every send, inbound and replay path turns an AppDataUpdate into resulting GroupContext bytes (whole replacement, except the device roster's diff) |
| `commit_class.rs` | The one Commit classifier (self-update, SelfRemove-only, same-account, admin-required) read from the parent state, and `validate_staged_commit`, the one list of rules a Commit meets before it is merged: authority, admin-leaf coupling, component integrity, identity proofs and the resulting state. Replay runs that list on every Commit it processes and every send path on the Commit it staged (`Engine::validate_own_commit`), because replay never checks an own Commit; a new rule goes into the list, never into one path. The publish stamp calls the classifier; the class decides both whether an admin must commit and the branch priority (`privileged` exactly for admin-required). Same-account exists only while the parent requires 0x800d. In a device group, `validate_own_commit` also holds every own Commit that adds a leaf to the link shape: one Add, by value, whose roster entry the same Commit sets for a new slot, announcing it |
| `account_identity_proof.rs` | Legacy LeafNode identity-proof extension (`0xf2f1`), current `0x8009` (`kind 450`), and hybrid post-quantum `0x8011` (`account-identity-proof-v3`, `kind 490` + Pure FIPS 204 `ML-DSA-44` with `ctx = "marmot.account-identity-proof.v3"`), strict profile classification (`{0x8009}`, `{0x8009, 0x8011}`, or `{0x8011}`; mixed/carrier-free rejected). `0x8011` data affects shared validity (replay, hydration, joins) only when the parent or resulting GroupContext requires `0x8011` (`ProofScope::Shared`); local checks of own leaves and KeyPackages stay strict (`ProofScope::Local`), and a member key reaches pinning only after its proof verifies |
| `push_v2.rs` | `marmot.member.leaf-instance.v1` (`0x8013`) CSPRNG generation + leaf extraction, `0xf2e3` (`marmot.feature.push_notifications.v2`) leaf advertisement helpers, and `PushSignedRecordV2` MLS leaf `SignWithLabel` / `VerifyWithLabel` (`"MarmotPushRecordV2"`) evaluated against the active canonical ratchet tree (`#4159`, PR 3.3a) |
| `device_tag.rs` | Device tags (0x800f, mdk#2628 3.1d). Reading: `device_tag_claim` reads a leaf's tag against the device group's roster as a device, a removed slot or unclaimed, never an error; `Engine::member_device_tag_claim` reads a member leaf of the current tree only, and `None` for any other epoch; `Engine::member_device_tag_claim_at` also reads a past epoch from that epoch's own retained anchor on an in-memory copy, and `None` when that epoch is neither current nor retained (never another epoch's tree). Use the current-tree reader where a claim must hold for the tree this device holds now (heartbeats, this device's own tag); the read at an epoch is for a message's sender (the app's `ensure_sent_by`). Producing: the host names the device group it trusts (`Engine::set_device_tag_group`); `OwnDeviceTag` is this device's roster entry, the one at its slot (the KeyPackage lifecycle's `stable_slot_id`), once it carries its MLS signature key, which signs its tags; another entry carrying that key is never its own; `device_tag_due` says when an own leaf needs a fresh tag, against the roster the Commit being built leaves. The Add that links a device sets that key (marmot#521): its first own Commit in a device group tags its UpdatePath there (`first_own_roster_tag` outside the named group, only while its leaf is still the Add's KeyPackage leaf), and it tags KeyPackages and other groups' leaves only once its named device-group leaf has committed since its Add or founded the group. `link_made`/`Engine::made_device_links` read a slot's link as made when the leaf signing with the slot's key has committed since its Add, or founded the group with a tag that reads as the slot; a key in an entry alone says nothing about it. Naming a group hydrates it and errs while it is not live (it stays named), and the roster is read only from a live group; one that is not live or does not load means untagged builds, never a failure, while the KeyPackage check keeps a tagged KeyPackage. No group may require 0x800f, and a GroupContext entry under it is unknown data the engine never writes (`NEVER_REQUIRED_APP_COMPONENTS` in `app_components.rs`). Sibling adds (mdk#2628 D76): inside an own Commit's confirmation, `Engine::sibling_slots_added` reads the slot each added leaf of this account's other devices tags as against the device group's roster, and the confirmation records them through `SiblingAddStorage` in its transaction, never in the device group itself and never for a create; a roster that does not read records none, never a failure. Written only; the app owes each the group's history |
| `history_key.rs` | History keys (mdk#2628 4.1): this device's HPKE key pair under its ciphersuite, generated on first use and stored through `AccountDeviceHistoryKeyStorage` before its public half is returned (`Engine::history_public_key`), so a roster entry never carries a key this device cannot open with. `seal_history`/`open_history` are MLS `EncryptWithLabel`/`DecryptWithLabel` under the label "Marmot History" with the caller's context, through `seal_with_label`/`open_with_label`, which `recovery_key.rs` shares; a bad recipient key or a value that does not decode exactly or open gives `None`, never an error |
| `recovery_key.rs` | Recovery keys (mdk#2628 4.4a, marmot#545, mdk#3975): Recovery Key v2 derives an explicit `(kem_id, kdf_id, aead_id)` HPKE key pair (default `(0x647a, 0x0002, 0x0003)` = `MLKEM768-X25519` / `HKDF-SHA384` / `ChaCha20Poly1305`) from 24 words (256-bit entropy) via `HKDF-SHA384` + `draft-ietf-hpke-pq` labeled `SHAKE256` `DeriveKeyPair`, encoded as `0x02 || u16_be(kem_id) || u16_be(kdf_id) || u16_be(aead_id) || pk_bytes` (`1,223` bytes) via `hpke-rs` + `hpke-rs-rust-crypto/experimental` decoupled from MLS ciphersuites (`supported_ciphersuites` stays `[0x0001]`). Legacy v1 (12 words / 128-bit entropy, raw 32-byte X25519 under `0x0001`) is retained for restore and unreplaced v1 roster keys. Sealing and opening use `EncryptWithLabel`/`DecryptWithLabel` under `"MLS 1.0 Marmot Backup"` with the caller's context. Nothing is stored; the private half exists only while the words are in hand |
| `roster_tag_keys.rs` | Tag signature keys device-group rosters listed (mdk#2761): each `(slot, tag_signature_key)` a device entry or `removed` record lists in every roster state this device applies, at the founding create, the Welcome join, an own Commit's confirmation and each commit a canonical apply merges, collected in the order the states were applied, so a slot's newest key is the one a state listed last, even within one pass, and marked `held_as_removed` once any applied state listed it in a `removed` record, or recorded its slot as `removed` with no key (marmot#520), which holds the slot's keys kept by then unless one already is. Kept 30 days after the last state that listed it, at most four per slot plus the slot's newest key held as removed. Written only; no convergence input, snapshot or fingerprint reads it. The app reads it to clean up after devices the roster no longer lists, and its add pass for a newly linked device (3.5c) skips a slot held as removed; the app also renews a removed slot's rows while a chat still holds its leaf (mdk#3679) |
| `roster_key_binding.rs` | The receiver rules of device-roster-v1.md "Key binding" (marmot#521), run at the shared staged-Commit checkpoint (`validate_current_profile_invariants_for_staged_commit`) for every send, ingest, replay and recovery path, and for standalone roster and Update proposals: every added leaf has a new entry, set inline, with its key, and an entry for an unlisted slot is set only that way; a key never changes; a keyed entry is removed only inline, with every leaf that signs with its key; a `removed` record keeps only its slot's key; a leaf keeps its signature key. Decided from the Commit and its candidate parent only, never from stored state, so a device group whose roster predates the rules keeps working and only new Commits are held to them. `refuse_new_moved_status` is for own sends only: a Commit this device stages never sets an entry to `moved`, while one from an older version still applies |
| `app_payload.rs` | `validate_app_payload_for_sender`: `MarmotAppEvent` sender validation; the `EpochPin` digest (`epoch_pin`, `staged_epoch_pin`) a pinned app message is checked against |
| `group_context_view.rs` | `GroupContext` snapshot view; `exporter_secret(label, length)` returns `None` rather than truncating |
| `overlay_storage.rs` | `OverlayStorage<'a, S>`, the in-memory copy on which the engine tries things out. `run_read_only` opens one over the stored state, held in `with_read_snapshot` (`PRAGMA query_only = ON` on SQLite). It is the only way to look at a group on an anchor, a checkpoint or a candidate branch, or to step it forward without storing the result: branch replay, retained-anchor verification, Welcome and ReInit sizing, moderation source checks, the check of a stored SelfRemove. (A past epoch's peel context needs no copy: it is read from the anchor's stored image.) A function that needs such a copy takes an `&OverlayStorage`, so it cannot run on stored state. `probe` tries something within a copy and takes it back; `stored` reads the stored state behind it. Restores, writes and nested savepoints stay in memory, so an error, a panic or a crash changes nothing |
| `interrupted_rewinds.rs` | Recovery of a group that an older version left on another state: `recover_rewinds_at_open`, run by `EngineBuilder::build`, and `recover_apply`, run by hydration. Nothing writes the snapshots they look for any more, but devices may still hold them, so no name in the list may change or go |
| `mls_group_cache.rs` | `load_mls_group_in`, the one gated OpenMLS load (refuses a group whose rewind restore failed, mdk#3280); loaded `MlsGroup`s reused only while the backend's per-group OpenMLS write generation (`mls_group_write_generation`) is unchanged; LRU-evicted past 32 groups |
| `bounded_id_set.rs` | Capacity-bounded FIFO caches (`seen_message_ids` / `sent_message_ids`, where durable `MessageRecord` stays authoritative; and per-group `capacity_refusal_cache`, strictly in-memory where eviction simply re-peels on the next redelivery) |
| `wire_format.rs` | `PURE_PLAINTEXT_WIRE_FORMAT_POLICY` + `WIRE_FORMAT_POLICY_REVIEW_REQUIRED` grep marker |
| `canonicalization.rs` | Executable post-peeling canonicalization-contract model |
| `convergence.rs` | Candidate-state-graph deterministic branch selection. `select_latest_split_first` settles a pass and counts every score from the split being compared, never from the replay start (mdk#5127). `select_canonical_branch_traced` compares the branches of one split and is what the Lean oracle checks |
| `convergence_input.rs` | Role-aware scheduling classification (commit edges, proposal deps, app witnesses); `PASS_OPENING_STATES`, `OUTBOUND_GATING_STATES` |
| `convergence_clock.rs` | Injectable dual clock: monotonic for live scheduling, persisted wall clock for restart deadlines |
| `distributed_convergence.rs` | Engine entry point for stored-message distributed convergence and its event emitters |
| `openmls_projection.rs` | Bytes-first OpenMLS projection/replay, Marmot record refresh on replay. `openmls_projection/resumable.rs`: shared candidate search + slice continuations, `candidate_peel_slice`. `openmls_projection/tests/candidate_replay.rs`: forked-graph, restoration, parity and measurement fixtures |
| `engine_metrics.rs` | Diagnostic telemetry for post-settle convergence reorgs |
| `audit_helpers.rs` | Stable, low-cardinality forensic audit-log strings |
| `conformance_snapshot.rs` | Feature `test-conformance-snapshot` only: privacy-safe canonical-state and aggregate pending-work projections for the simulator. Structural progress counts completed distinct-context attempts; terminal equality excludes device-local authorship metadata. Never feeds protocol selection or production telemetry |
| `test_crash_hooks.rs` | Feature `test-crash-hooks` only: subprocess pause points selected by `MDK_CGKA_TEST_CRASH_POINT` |

Features (`Cargo.toml`): `0x0020` post-quantum support is built unconditionally (no feature flag). `test-policy-overrides`, `test-crash-hooks`, `test-conformance-snapshot` are test-only and production/app consumers must not enable them. Device-group support has no feature: every build may advertise the adopted roster.

## Design deviations

Load-bearing departures from the original plan; each is also documented at its site.

1. **Storage aggregate uses accessor composition.** `cgka_traits::StorageProvider` exposes `type Mls;
   fn mls_storage(&self) -> &Self::Mls` instead of being `: openmls_traits::storage::StorageProvider<CURRENT_VERSION>`
   (avoids hand-forwarding 50+ OpenMLS methods). Site: `crates/traits/src/storage.rs`.
2. **Founding creation never invents a group-message publication.** Current-profile creation returns
   `SendResult::FoundingGroupCreated { welcomes }`: epoch 0 and the optional founding Add are already canonical, and
   each Welcome is an independent delivery obligation. The temporary explicit-legacy path keeps
   `SendResult::GroupCreated { welcomes, pending }`. Neither carries a `msg: TransportMessage`. Site:
   `crates/traits/src/engine.rs::SendResult`.
3. **`CreateGroupRequest::initial_admins: Vec<MemberId>`** bootstraps multi-admin groups so admins can later
   self-remove (MIP-03 "not the last admin"). The creator is implicitly an admin.
4. **Member capabilities come from the tree, not a cache.** `feature_status` and `upgradeable_capabilities` read every
   current leaf through `MlsGroup::export_ratchet_tree`, plus the leaves a pending own commit adds (as `members()`
   projects them). Members support a capability only when every leaf advertises it, so one device of an account never
   stands in for a sibling (mdk#2628 D10). Read `capability_manager.rs` before changing it.
5. **Group state is app-component state.** New groups never create or read the legacy `marmot_group_data` extension;
   the engine writes `app_data_dictionary`, advertises component ids in LeafNode `app_components`, records required ids
   in GroupContext `app_components`, and reads admin/profile state from component bytes.
6. **Test identities are 32 bytes via `pad32`.** Admin-policy pubkeys MUST be 32-byte x-only secp256k1; the engine
   strict-fails non-32-byte member identities at admin-set time.
7. **Two-layer addressing.** `IngestOutcome::Ignored { category: WrongRecipient }` is engine-layer identity filtering as well as transport
   defense.
8. **Advertise only what the engine implements.** `EngineBuilder::build` refuses a protocol-owned component id outside
   `ADVERTISABLE_PROTOCOL_APP_COMPONENTS`. A component joins that list only once the engine enforces every rule of it,
   because a group may require what its members advertise. Advertising never changes an existing group: upgrades
   require a component only when asked and never add account-devices (0x800d); only `SendIntent::EnableAccountDevices`
   does, sent on the host's request or by `marmot-session`'s automatic activation. Creation requires account-devices,
   unasked, exactly when the creator's leaf and every founding KeyPackage advertise it (`group_lifecycle.rs`). The
   device roster (0x800e, mdk#2628 3.1) is advertisable in every build; `marmot-app` lists it unless the host turns
   device groups off. The host never lists
   the device tag (0x800f): the engine advertises it on exactly the leaves it tags, and only a device group gives it
   a roster to tag from. `0x8013` (`marmot.member.leaf-instance.v1`) is advertised in KeyPackage and active-leaf
   `app_components`, omitted from all KeyPackage bodies (`30443`/`460`/`463`), initialized lazily on founding or leaf
   replacement, preserved across ordinary updates, and never permitted in `GroupContext` required lists or `RequiredCapabilities` (`0xf2e3` is likewise per-leaf optional only).

## Publish-before-apply

`do_send_invite`, `do_upgrade_group_capabilities`, `UpdateGroupData`, and auto-commit stage their commits and defer
merge until `CgkaEngine::confirm_published`; `CgkaEngine::publish_failed` discards via
`MlsGroup::clear_pending_commit` + Marmot re-derive. Auto-publish work carries a `PendingStateRef` and uses the same
lifecycle. While an evolution is pending, the Marmot record holds the _projected post-merge_ `members` so `members()`
and `feature_status` count the leaves it adds. Current-profile `do_create_group` is the founding exception (deviation 2): it publishes
no ordinary group commit and persists each Welcome as independent retryable work. Tests: `tests/engine/publish_lifecycle.rs`,
`tests/engine/group_creation.rs`, `tests/engine/invite_leave.rs`.

A rollback that resolves a change whose caller already holds an unresolved result writes a `ChangeNotDelivered`
record in the rollback's own transaction (mdk#2332): a queued intent it retires (`not_delivered` or a size refusal), on
any pass, or a host's direct change on a `RollbackPass::Later` pass. A host change is one sent through
`send_host_change_with_audit_context`; `host_change_kind` names it until the fanout stores it
(`OutboundFanout::set_host_change`), which is what a later pass, after a restart included, reads. A rollback inside
the staging call is that call's error and records nothing, and so does an automatic commit or a fanout stored before
the field. Only a direct record is announced (`GroupChangeNotDelivered`); a queued one keeps `QueuedIntentRefused`.
The record outlives later commits and rewinds; only the host's acknowledgement or the group's removal deletes it.
Tests: `tests/engine/publish_lifecycle/change_not_delivered.rs`, the queued retirements in `tests/engine/record_write_atomicity.rs`.

## Fork resolution and branch-relative peel

**One route.** Same-epoch rival commits are adjudicated by distributed convergence for every member — committer,
observer, or restarted committer. The durable source-epoch anchor (`openmls-retained-anchor-{epoch}`, retained on
every canonical advance) admits an in-horizon rival into the pass; own commits materialize from commit-addressed
checkpoints (#1285). A missing in-horizon anchor fails closed: ingest retains and schedules the rival, and the
coordinator issues the durable `Unrecoverable` + `GroupEvent::GroupUnrecoverable` from the authenticated
`MissingRetainedAnchor` pass. The former pairwise fast path (`ForkRecoveryManager`, `committed_from` routing,
`fork-` snapshots, `GroupEvent::ForkRecovered`) is deleted; do not reintroduce it. The deterministic ordering key
(source epoch, `privileged` before `ordinary`, authenticated committer identity, digest fallback) survives inside
branch selection, where valid branch depth outranks it. Tests: `tests/engine/fork_detection.rs` and the simulator's
route-equivalence family.

**Branch-relative peel.** Selection ranks on valid commit depth and app witnesses over *stored* inputs, and a group
message is sealed under the sender's current-epoch exporter secret with no epoch hint. Without help, each branch's
later traffic stays `PeelDeferred` on devices that adopted the other branch, contributes nothing, and the fork never
heals. So candidate branch states are part of a group's *peel context*:
`openmls_projection::candidate_peel_slice` materializes each candidate on an in-memory copy and captures its tip's
owned `GroupContextSnapshot` (exporter secret derived while the state exists) before the sweep peels.
`Engine::retry_deferred_peels` offers those contexts to every retained row through the ordinary ingest seam.

- **Gating.** The sweep returns before context work on an empty backlog; collection stops at the cheap "two commits
  share a source epoch" check before any replay; at most `MAX_CANDIDATE_BRANCH_PEEL_CONTEXTS` branches are
  materialized, one bounded replay each. Apply that cap to candidates ranked by tip epoch then branch id
  (content-derived, so peers with the same evidence keep the same branches) — never to BFS completion order, or a
  wide shallow fork evicts the deep branch carrying post-fork traffic. Branch *selection* is uncapped.
- **No verdicts here.** Failure to enumerate branches (missing anchor, missing own-commit checkpoint, exhausted budget)
  yields no contexts, never an error; the pass owns every verdict.
- **Two counters, kept apart.** `deferred_peel_context` folds in the stored commit graph, so a newly retained rival adds
  a context even when live epoch and anchor set are unchanged; that full fingerprint gates re-attempts and counts work
  in `distinct_context_attempts` (the conformance snapshot's progress witness). The retry budget
  `MAX_DEFERRED_PEEL_ATTEMPTS` is spent per distinct *live* context (live epoch + retained-anchor set) in
  `live_context_attempts`, never per stored commit — otherwise a victim wedged on its own branch, reaching a rival row
  one commit per sweep, releases deep rows before the crawl arrives (field case `8413db02`, 616 retry-budget
  releases). Collapsing the counters either over-charges the victim or leaves a draining generation with no durable
  progress witness (the simulator's 8-pass drain guard reads that as a stalled scheduler). `distinct_context_attempts`
  is a durable serde name; read its doc comment, not the name. Pinned by
  `tests/engine/deferred_peel_lifecycle.rs::wedged_victim_crawl_outlives_the_retry_budget` and
  `::advancing_live_epoch_spends_the_retry_budget_once_per_epoch`.
- **Contested-ness and contexts are separate answers.** The shared-source-epoch check alone decides contested-ness;
  `CandidateBranchPeel` carries it independently of captured contexts, because every later path (released anchor,
  missing checkpoint, exhausted budget, < 2 surviving paths, no tip) loses contexts without saying anything about the
  split. Never infer "healed" from an empty context set. Routing live-readable application traffic into the
  convergence seam keys on `has_branch_contexts`.
- **Every deferred-peel generation drains as a complete batch.** Contested and uncontested sweeps persist a
  `DeferredPeelGeneration` barrier before recovering rows; it survives slices and restart, and clears
  only after every retained row tried the final fingerprint (uncontested per-row convergence can otherwise prune the
  only epoch state that decrypts later rows). On a contested commit graph, `admit_stored_message_to_convergence_pass`,
  `converge_stored_openmls_messages_with_deadline`, and `advance_convergence_inputs_with_execution` all defer pass
  freeze and resolution while unattempted `PeelDeferred` rows or an active `DeferredPeelGeneration` remain (without
  extending an already-elapsed cutoff); live ingest evaluates contestedness and peel context including the incoming
  record, letting the deferred-peel sweep feed recovered evidence into the collecting pass before convergence
  freezes. Live ingest keeps its immediate drain when no unattempted contested peel barrier holds. Pinned by
  `tests/engine/deferred_peel_lifecycle.rs::contested_remove_does_not_fail_rival_deferred_witness_before_peeling`,
  `::live_ingest_past_cutoff_does_not_freeze_contested_pass_before_deferred_witness_peels`,
  `::late_rival_commit_past_cutoff_does_not_freeze_pre_contest_pass_before_deferred_witness_peels`,
  `::active_peel_generation_admits_recovered_input_past_cutoff_without_freezing_or_extending_deadline`, and the
  simulator's `tests/simulator/offline_catchup_regression.rs`.
- **Provenance.** A message readable *only* under a candidate context belongs to an unadopted lineage:
  `ingest_group_message` routes it to the convergence seam, never to direct apply, and derives nothing from it. The
  next pass's OpenMLS replay authenticates it; a failed peel is silence, never a verdict. Tests:
  `tests/engine/epoch_sealed_transport.rs` and the simulator's `convergence-e2e-delivery/v1` and
  `adversarial-reliability/app-witness-value/v1` families.

**Background budgets and resumable reconstruction** (concepts in README).

- One host background advance shares a 64-row allowance and cooperative 500-ms budget, timed on the engine's
  monotonic clock. Explicit-time entry points keep the row allowance without a deadline. The foreground
  deferred-peel budget is also cooperative: check it before starting a row and let that row finish even if
  it runs past the deadline. Return pending only at complete operation boundaries; never stop inside a probe
  or advance a partially tried generation.
- Historical anchor peel contexts live in `DeferredPeelGroupState::past_peel_contexts`, shared by live ingest, the
  sweep and `replay_buffered_messages`. Canonical changes and generation moves only demote them; a demoted entry is
  reused once `MessageStorage::group_snapshot_fingerprint` shows its anchor bytes unchanged, read with no write in
  between. Candidate-generation turnover alone does not demote them.
  Reuse without a storage read requires an unchanged `StorageProvider::past_peel_context_generation`, covering MLS
  writes and snapshot replacement/pruning. A missing context is read from its anchor on an in-memory copy within one
  exclusive transaction, and the cache is stamped before that transaction ends, so no other writer's generation is
  absorbed. Never persist this secret-bearing cache or extend epoch retention.
  Prepare an envelope once per ingest; reuse its prepared bytes across candidate keys.
- Readiness checks deferred rows via bounded paged scans over the storage state filter, stopping at the first page
  with unattempted or unnormalized work; an already-attempted prefix may be skipped via `retry_continuation` only
  while the storage metadata generation, convergence clock instance, and context fingerprint all match.
- `message_processor/application_replay.rs` spends the remaining allowance on retained canonical applications after
  selection and deferred peeling settle. Its signal is independent of branch ambiguity (no app-only pass, no
  foreground gate, no queued-intent fairness cost). MLS ratchet writes, disposition, and pending app output are atomic.
  Do not start the negative discovery scan at the retained anchor: a newly arrived below-anchor application still needs
  its terminal invalidation.
- `openmls_projection/resumable.rs` is shared by selection and branch peeling. Its memory-only frontier keeps
  cumulative replay-budget accounting across slices; the 32-probe slice allowance is not a selection cap or exhaustion
  verdict. Never expose a partial candidate set. Reuse requires exact graph/group/snapshot/policy/pass identity:
  `StorageProvider::group_replay_state_fingerprint` covers live canonical/OpenMLS state and retained
  snapshots/checkpoints. Never log or persist replay fingerprints; keep the cached-`MlsGroup` generation contract
  separate. Restart discards scratch work. The original BFS is a test-only differential reference.

## Invariants

- **Time enters through the engine's clocks (mdk#3496).** In-process budgets, deadlines and duration metrics read
  `Engine::monotonic` (`EngineBuilder::monotonic_clock`); timestamps read `wall_clock`; convergence scheduling reads
  `convergence_clock`. Code with no engine in scope takes the reading as an argument: `ReplaySlice` a
  `&dyn MonotonicClock`, `Identity::load_or_generate` and canonical apply a `Timestamp`. `Instant::now` and
  `SystemTime::now` are disallowed methods (`clippy.toml`), allowed only in the system clock implementations and in
  `key_package.rs::lifetime_clock_now`, which has to agree with the system clock OpenMLS checks a KeyPackage lifetime
  against. A test that needs time to pass moves a manual clock; it does not sleep.
- **Native member recovery retains its publication owner.** `maintenance.rs` owns source/grant validation and
  atomic `RecoverMembers` preparation; `engine.rs` restores its exact artifacts during hydration. `Preparing`
  proves no publication handle escaped and may roll back. `Prepared`/`Attempting` retain exact Commit/Welcome bytes
  and pending references across restart, and Welcomes wait for Commit confirmation — with three explicit exceptions:
  an unpublished `ExternalReference` sibling recovery Commit that crashed before attaching blob locators (or whose
  blob was condemned) rolls back cleanly to `Stable` (emitting `PendingCommitRecoveredOnOpen` and
  `PendingCommitRecovered`) instead of publishing an unjoinable tree-less Commit; a never-attempted (zero relay
  acceptances, zero possible exposure) sibling recovery Commit whose `Lifetime.not_after` (`deliver_until`) passed
  before first publication rolls back cleanly to `Stable` and condemns any external blob even when a durable pending
  fanout already exists (while possibly-exposed Commits stay retained); and a `StagedSiblingRecoveryWelcome`
  deliberately retired (`MessageState::Failed`) by a device-group trust cut is recognized on hydration so the chat
  Commit can settle without quarantine and without producing an owed Welcome. Never blindly reissue a signed
  recovery request. Existing-group Welcome origins follow held/ready/withdrawn eligibility: reversible deferral
  holds the artifact and retry owner, while only terminal loss retires undelivered outputs.
- **Saved pending references have an independent durable bound.** The engine reserves
  `StorageProvider::pending_ref_high_water` before hydration; saving a fanout or group evolution raises it atomically.
  Deletion and group snapshots never lower it. Exhaustion refuses new staging before mutation, without preventing
  exact saved work from being restored.

- Sibling Welcomes retain explicit confirmed-commit origin or canonical-founding origin for atomically retained
  founding siblings (mdk#2628 3.5d). Owed work and new carrier attachment derive new-delivery eligibility from
  stored origin; terminal loss retires the row permanently, but a deferred Add or temporarily unavailable state
  holds it. Already-handed-off carrier fanout follows the existing transport contract, and exact carrier outcomes
  still settle while Held. A due delivered-Welcome rearm keeps the original bytes/ref/expiry/origin and
  checks the selected matching target's current roster tag: only MLS Update/Commit participation suppresses repair,
  while an Add's tagged KeyPackage leaf is inconclusive. The host owns durable activity timing and previous-carrier
  settlement; the generic engine rechecks origin/readiness/expiry before re-owing the row. Older development rows with no provable origin are never handed off again.

- **Mirror every ingest invariant on every inbound seam.** An inbound MLS message reaches application-visible state
  through two seams — **direct ingest** (`message_processor/ingest.rs::ingest_group_message`) and
  **stored-convergence/replay** (`openmls_projection.rs::process_openmls_messages_inner`, materialization and apply;
  also the fork-resolution seam). Every sender-authentication, admin/identity-proof, app-payload, and
  component-retention check MUST run identically on both, through the *same* shared helper — never a seam-local
  re-implementation. Shared chokepoints: `identity::member_id_of_processed_message` (authenticated application
  credential → source-epoch `MemberId`; proposals/commits keep the current-tree lookup via
  `identity::member_id_of_sender`) and `app_payload::validate_app_payload_for_sender` (rejects an empty id). Never
  resolve a historical application's author against the current member leaf: removal or leaf reuse can erase or
  substitute that identity. An application whose sender cannot resolve to a validated member id is never surfaced as
  `MessageReceived` and never accepted into canonical state on any seam (direct: `Failed`; replay: `Ignored` →
  terminal). Fork-resolution paths fail closed with typed errors — never `unreachable!`/`panic!` — on
  attacker-influenced input. A guard on one seam only is a bug (mdk#707): add it to the shared helper and extend the
  parity tests.
- **Never derive durable terminal group state from unauthenticated inbound bytes.** "Fail closed" means refuse the
  input, not punish the group. The sharp case is the `WrongEpoch` arm in `message_processor/ingest.rs`: OpenMLS raises
  it from `validate_framing`, the first statement of `decrypt_message`, upstream of membership-tag and signature
  verification, so the claimed epoch is raw attacker input and, for a past epoch, unverifiable in principle. A durable
  `unrecoverable` marker written from that claim let any member freeze a group with one datagram. Correct response:
  retention, an audit row, and a scheduled convergence pass; the terminal verdict belongs to a seam with authenticated
  material (the coordinator's `MissingRetainedAnchor` halt). The same applies to durable *inputs*: a row keyed by an
  unverified claimed epoch steers a later pass as effectively as a flag. A hard stop for a genuine local anchor gap
  must be evaluated on a seam that reads no inbound bytes (session open / per-group full hydration).
- **The retained rival stays pass-opening, so the verified repair must retire it.** Ingest leaves the rival `Created`,
  and the pass seeder re-derives each retained commit's source epoch from its wire bytes, so an anchor-less rival keeps
  steering `openmls_projection::historical_replay_start_epoch` (the `min` over unresolved rows) back into
  `MissingRetainedAnchor`. The eviction belongs to the authenticated Welcome join: alongside
  `delete_convergence_pass`, `do_join_welcome` calls
  `openmls_projection::retire_commits_superseded_by_replacement_welcome` in the same transaction, terminalizing
  unresolved *commits* and *proposals* below the new copy's `MlsGroup::epoch()` (and, on explicit full-branch
  replacement via confirmed rejoin or `kind 479` sibling recovery, all unresolved commits/proposals plus `Processed`
  commits/proposals strictly at or above `MlsGroup::epoch()` from a taller discarded fork, while leaving pre-fork
  `Processed` commits untouched). Bound it by locally derived
  authenticated epochs only, leave application messages untouched (prior-interval applications may still decrypt,
  which is why a replacement Welcome records `join_epoch = 0`), and never move it to a seam that reads inbound claims.
- **A sibling's voluntary departure is local current-membership knowledge (mdk#2628 D99).** Only an authenticated
  `Proposal::SelfRemove` in an actually selected/applied staged commit records its source leaf's own-account tagged
  slot in `Group.self_removed_sibling_slots`; ordinary Remove, proposal receipt and candidate probes record nothing.
  Publication writes it before the existing own-commit checkpoint. Selected apply retains known slots through anchor
  rewind/checkpoint reconstruction and clears only slots present in the final selected tree. Fresh Welcome admission
  resets the set. Shared private Add admission returns `SiblingLeft` for an absent held slot before stock is spent.
  Known unavailable context (quarantined/unhydrated or missing MLS group) identifies no slot and never blocks another
  chat's apply. Source-roster load/decode errors on a live group still propagate through transaction retry; malformed
  or unclaimed tags identify no slot. Retain prior facts when context is unavailable; do not invent retroactive proof.
  Owners: `account_devices/sibling_welcomes.rs::an_applied_sibling_self_remove_holds_private_adds` and
  `::a_sibling_departure_hold_survives_rewind_until_a_selected_leaf_returns`.
- **Commit-derived group records are atomic with the MLS apply.** Every durable projection of an accepted commit (the
  Marmot group record and its mirrored required capabilities and components) shares the transaction that mutates
  OpenMLS state, and every projection read/write error propagates. On a failed direct
  apply, release its unowned recovery snapshot and schedule the retained commit for stored convergence; redelivery
  deduplicates against the retained content row and cannot repair the apply.
- **Hydration quarantine is enforced through `Engine::ensure_group_live`** (mdk#364 / #365). Every public accessor that
  reads durable or MLS group state (`members`, `group_record`, `group_context`, `admin_pubkeys`, `app_component`,
  `app_components`, `feature_status`, capability queries, the safe-export family, `own_leaf_index`) calls it first and
  returns `UnknownGroup`; `do_send` and `converge_and_drain_queued_outbound_intents` refuse; `ingest_group_message`
  retains input as `PeelDeferred`, classified `Stale { reason: Quarantined }`; `converge_stored_openmls_messages`
  reports `Blocked` without touching state; `retry_deferred_peels` skips the group. Those retained rows (like an
  `Unrecoverable` group's) are bounded by per-group deferred-peel caps alone and never charge the account-wide byte
  budget. Any new accessor or data path that reads group state needs the gate — a bypass can silently un-quarantine
  via `set_stable`. The queued-intent bookkeeping sits outside it (mdk#2332): `has_queued_outbound_intents` and
  `is_queued_outbound_intent` read only queued-intent rows; `pending_is_queued_invite` reads the drain's link for a
  pending commit, then its row; `retire_drained_queued_intent` deletes the row while it is still queued and clears the
  drain's message link to it; `confirm_regenerated_queued_intent` (through `CgkaEngine::confirm_queued_outbound_intent`
  too) deletes the row and clears both its message and pending-commit links; `regenerated_queued_intent_for_message` and
  `drained_queued_intent_id` read the message link and the pending-commit link, in that order; and
  `retry_regenerated_queued_intent` (through `CgkaEngine::retry_queued_outbound_intent` too) clears both and marks the
  group for another convergence pass. None loads MLS state, reads the group record or calls `set_stable`, so none can
  un-quarantine a group. A quarantined group's intents stay queued: the drain refuses the group and the fanout listings
  hide its fanouts, so a sent intent stays named by its stored fanout until the group is live again and a pass retires
  it. Hosts still ask `has_queued_outbound_intents` whether such a group has sends left, and the true answer keeps, for
  example, a failed send's discard waiting. Engine paths read a group's stored record only through
  `Engine::live_group_record` or `Engine::stored_group_record`, which refuse a quarantined group with `UnknownGroup`:
  `clippy.toml` bans `GroupStorage::get_group` and `list_group_records` in this crate, and each raw read (open-time
  recovery and hydration, forget, routing, retention and byte accounting of a quarantined group's input, code inside an
  already gated window, diagnostics) expects the lint with its reason. OpenMLS state loads only through
  `Engine::load_mls_group_in` (`load_mls_group` and the cached `take_mls_group` sit on it), which refuses
  `RewindRestoreFailed` alone, since every other reason's repair reads the group's genuine local state; `clippy.toml`
  bans `MlsGroup::load`, and each raw load (hydration, the cleanup of state its own create or send made, code on an
  in-memory copy or inside the pass) expects the lint with its reason (mdk#3280). `check_group_live` is the gate's
  public form: the session calls it before every group-scoped account record it keeps on its own storage handle, so
  only the engine decides liveness (mdk#2602). Quarantine clears only through `retry_hydrate_quarantined_group` or an
  authenticated re-join Welcome, both of which schedule retained input for replay, except `RewindRestoreFailed`, which
  only the next open clears (below).
- **A past or rival state is read in memory; only the canonical apply replaces stored state.** Everything that looks at
  a group on an anchor, a checkpoint or a candidate branch works on an `OverlayStorage`, so a failed read, a panic or a
  crash leaves live state as it was and no snapshot behind (mdk#4414). The apply restores a retained anchor into the
  store inside one savepoint, together with everything it applies (mdk#2326).
- **Engine construction restores every interrupted rewind before anything reads group state** (mdk#3272). Older
  versions rewound the stored group itself and kept its live state in a snapshot meanwhile. `EngineBuilder::build` finds
  the snapshots that their crashes left in all groups with one `list_snapshots_with_prefixes` read and restores them
  before the seed pass, ingest, a Welcome join or any other entry point can read an anchor's record. Do not move this
  recovery back behind hydration: lazy hydration lets entry points run before it.
- **A group that could not be restored is refused until the next open** (mdk#3272), which tries again: its stored record
  and OpenMLS state may be an anchor's. It is quarantined as `RewindRestoreFailed`, the one reason that refuses every
  OpenMLS load (above) and that nothing clears in the session. Retry answers `false`, `leave_hydration_quarantine`
  refuses, and a re-join Welcome is refused non-terminally; `pending_group_rejoins_for` (through `rejoin_offers`) omits
  the group's stored offers and `confirm_group_rejoin` refuses them with `UnknownGroup`, since a consent token would be
  the anchor's (mdk#3280).
- **Two-phase hydration (mdk#1161): session open seeds, full hydration promotes.**
  `hydrate_stable_groups_from_storage` is the cheap seed: per stored group it reads only the durable record (no MLS
  load, per-group snapshot list, or message scan), seeds a provisional `Stable(record.epoch)` so `live_group_ids` keeps listing
  the group (unless this device was removed), restores disband/unrecoverable terminal state, seeds the inbound routing
  index from durable `transport_group_routes`, and adds the group to `unhydrated_groups`. An unhydrated group fails
  closed through `ensure_group_live` with retryable `GroupNotHydrated` (never a partial view); `&mut` entry points
  (send, ingest, convergence drains) call `ensure_hydrated`, which retracts the seed, runs full hydration, and on
  failure quarantines with exact open-time parity (including removing the epoch entry — a quarantined group never
  holds one). `hydrate_all_stored_groups` is the eager path (seed + drain-all) used by `AccountDeviceSession::open`; it
  drains every seeded group, including unrecoverable ones, whose halt re-emits exactly once per open. Durable route
  rows carry a `source_epoch` stamp refreshed at every commit apply; the seed trusts a route set only when a stamp
  matches the record epoch, and stale/route-less groups sit in `route_backfill_pending`. Ingest probes at most
  `ROUTE_BACKFILL_PROBES_PER_MISS` pending groups per unknown route (mdk#408's O(groups) amplification stays closed),
  removing an id only on successful indexing or the terminal no-routing-component disposition; MLS-load failures stay
  owned by hydration/quarantine. Route refreshes retire rows the retained-history window (pinned v1
  `max_rewind_commits`) has moved past, per routing-v1's overlap rule.
- **A removed copy is seeded, audited apart, and is not a live member.** `Group.removed` is terminal for outbound work
  but not inert like a disband tombstone: the re-add path (`Engine::rejoin_retry`)
  calls `ensure_hydrated` before offering each delivery for unsealing, #1858 keeps the copy's refused rows `Retryable`, and the #1840
  ingest gate answers `Removed` off the durable record. So the cheap pass seeds a departed copy exactly like a live
  one (epoch entry and routing included) and full hydration still promotes it. Two differences: its hydration rows
  carry `hydrate_removed_group` instead of `hydrate_seed_group` / `hydrate_stable_group` (a copy that is removed *and*
  unrecoverable takes `hydrate_unrecoverable_group` — the halt is the stronger fact); and it is absent from
  `live_group_ids` (both terminal reasons excluded, not just `Disbanded`), because a copy that cannot send, rotate, or
  converge owes no periodic maintenance. The app's `reconcile_live_engine_groups` therefore neither re-adds nor repairs
  an unprojected removed copy; it resurfaces on re-add only.
- **Both legs of the account maintenance sweep skip a group the engine will not serve.** In
  `marmot-session::run_due_maintenance`, the per-group rotation pass and the account-wide obligation pass both *skip*
  rather than abort on `GroupNotHydrated` (seeded-but-unhydrated under `defer_group_hydration`) and `UnknownGroup`
  (quarantined): both are retryable, and one dead group must not stop work for every group behind it. The obligation
  pass fails an obligation terminally with `local_member_removed` when the durable record has gone terminal, and
  `schedule_manual_self_update` refuses a terminal record — otherwise a lost removal event leaves an uncapped
  `SelfUpdate` refused every tick (the field's `UseAfterEviction` loop). A group with `leave_in_progress` or
  `disbanding_in_progress` refuses the same `SelfUpdate`, but its obligation *waits* rather than fails: the removal
  ends it through the terminal verdict, and a reorg or acknowledged disband failure must find its rotation still owed.
- **An admin's Leave is recorded before anything is published (mdk#3014).** `SendIntent::StepDownAndLeave` from an
  active admin with another active admin writes the `LeaveRequest` (`last_proposed_epoch: None`), schedules the group
  and returns `SendResult::LeaveRequested`, in any epoch state and with no staged Commit; the re-drive below stages the
  step-down and then the SelfRemove. Never stage either inside the call: a step-down sent before the request is durable
  is the torn two-send leave this replaces. The last active admin is refused with `AdminDepletion` and nothing is
  written; a non-admin's call becomes `SendIntent::Leave`; a call on a group that already has a request returns it.
  Plain `Leave` from an admin stays `AdminCannotSelfRemove`, so only callers that opt in get the step-down. A call made
  while an intent queued earlier still awaits preparation queues behind it instead (mdk#2842), and the drain records the
  request when it reaches that row, deleting the row in the same storage transaction
  (`put_leave_request_state_replacing`): a request recorded first would hold the drain to the leave, and the
  removal would discard the earlier intent unsent. Never write the two separately: a row left beside its request
  records the leave again once a Cancel clears the request.
  The queued leave has started, so the drain records it even when the
  account has become the last active admin, and the re-drive blocks it; never refuse it at drain, since the app has
  already shown the leave. A repeated call returns the queued row before any admin check. Pinned by
  `invite_leave::admin_leave`, `queued_send_order`, and marmot-app's `rival_branch_leave` and `linked_device_chats`
  admin leaves.
- **A leave request owns its admin step-down (mdk#3014).** While a durable `LeaveRequest` exists, `next_leave_step`
  decides the next step on a `Stable` epoch: an account the selected branch makes an admin again stages a step-down
  (`stage_leave_step_down`: the selected branch's admin list minus itself, never the lost Commit's bytes, and only
  that update: proposals pending in the store stay there) while another active admin remains, and proposes its
  SelfRemove only once it is not an admin. The last active admin's leave is blocked: the re-drive records
  `LeaveRequest::blocked`, stages nothing and arms no wake, and clears the marker once the leave can move again.
  Only `cancel_leave` clears a blocked request, on a `Stable`, settled group (no unresolved convergence input), after
  re-checking the branch rather than the marker. It reads everything before its one durable step, clearing the
  request, and then restores the SelfRemove auto-commit schedules a leaving account dropped without another fallible
  call. `leave_redrive_delay_ms` is the scheduler's level signal, `Some(0)` also while the stored marker disagrees with
  the branch, and hydration schedules a group with a restored request; the drain runs the step. A pass that applies a
  branch while a request exists schedules the group too: a pass can apply from ingest, where no advance follows to
  re-drive the leave.
  `prepare_superseded_own_commit` leaves a leaving account's lost pure step-down (`is_pure_self_step_down`) to this
  re-drive and neither re-queues nor reports it; a commit that changed anything else keeps ordinary supersession.
  Pinned by `invite_leave::the_last_admins_leave_is_blocked_until_cancelled`,
  `invite_leave::cancel_refuses_a_leave_that_can_still_finish`,
  `record_write_atomicity::a_blocked_leave_retries_its_marker_and_cancel_after_storage_faults`,
  `invite_leave::a_restored_leave_request_that_owes_a_self_remove_wakes_its_group`,
  `invite_leave::admin_leave::a_branch_that_blocks_a_leave_schedules_its_redrive`,
  `invite_leave::a_leave_step_down_excludes_an_authentic_stored_peer_proposal` and marmot-app's `rival_branch_leave`
  tests.
- **A leave no relay took is sent again after a growing wait.** A SelfRemove or step-down that every relay refused is
  held by nobody, so no peer finishes the leave. `LeaveRequest::retry` counts the refusals at one epoch, in one write
  with the reset of `last_proposed_epoch`, or with the step-down's rollback, and the re-drive stages nothing until the
  wait is over; any other epoch starts afresh. Hydration must not read the refused proposal, still stored as `Sent`, as
  one that is out. Only the proposal the leave waits on (`LeaveRequest::last_proposal`) and its own step-down
  (`is_own_step_down`) count, never a late report of an earlier one or another refused commit. The queued row of a
  drained leave retires in the transaction that stores its SelfRemove (`queued_leave_ids`): beside the request it would
  keep the scheduler awake for a drain that the leave gate stops. Pinned by
  `invite_leave::a_refused_leave_waits_only_at_its_epoch_and_not_for_the_user`,
  `record_write_atomicity::a_queued_leave_retires_with_the_proposal_that_replaces_it`,
  `invite_leave::admin_leave::an_admins_refused_step_down_is_staged_again_after_a_growing_wait`, marmot-session's
  `refused_leave.rs` and marmot-app's `a_refused_leave_sleeps_until_its_next_attempt`.
- **A completed leave that loses a fork is finished by an admin.** The leaver's device may have applied the losing Commit:
  its copy is then removed for good, and it never asks again. So the selected branch's apply transaction queues
  `SendIntent::FinishUndoneLeaves` (`queue_undone_leaves_in`) on each device whose account is an admin there, one for
  each account that left entirely. The intent names all leaves of that account by slot, encryption key and source epoch,
  never the account alone, and `undone_leavers` decides again when it is prepared and when its Commit loses: an account
  that was added again, has another device, or cancelled its leave as the last admin and committed since must stay.
  Losing branches are replayed on every pass inside the rewind window, so an intent already queued is not queued twice.
  Pinned by `membership_effects::tests` and marmot-app's
  `a_member_whose_completed_leave_loses_still_ends_outside_the_group`.
- **The durable `Group::epoch` mirrors the epoch manager, and hydration seeds the epoch manager from it.** Every mirror
  write belongs to the same durable unit as the MLS change it projects, and every mirror failure propagates. Write the
  record inside the merging transaction (`publish::do_confirm_published`, the inbound apply in
  `message_processor/ingest.rs`) or write the projection and its sent artifacts in one storage unit before
  `begin_pending` (`record_sent_openmls_message_with_group`). A swallowed mirror error resurfaces as a wrong epoch on
  the next open. A failed inbound apply must also hand the retained commit back via
  `schedule_pending_convergence_group`, or the group parks one epoch behind a commit nothing will apply.
- **Stored-message audit rows describe work in a committed storage unit.** Route every `MessageStateChanged` through
  `audit_with_context`, which captures context at the transition and appends through `StorageProvider::after_commit`.
  Inner helper success is not an outer commit; rollback and abandoned savepoints emit no positive state row. Operation
  observations remain best effort and immediate.
- **A branch-selection withdrawal is provisional: announced once, and reversible.** A losing commit is parked
  `ConvergenceDeferred` (still a canonicalization input) so a later pass with deeper evidence can re-adopt it. Both
  halves of `distributed_convergence.rs` key on the commit's stored state *before* the pass's disposition persistence
  (`pre_apply_commit_states`, captured outside the apply transaction): `emit_rolled_back_commits` announces
  `CommitRolledBack` + `GroupStateInvalidated` only for a commit this pass is parking, and `emit_revalidated_commits`
  emits `GroupStateRevalidated` when an accepted commit entered the pass parked. Post-apply state cannot tell these
  apart. The app mirrors the asymmetry: its tombstone is terminal by default (#1608), the `GroupStateRevalidated` path
  clears `SupersededByBranchSelection` commit-origin rows and provisional `LosingBranch` locally-sent app rows whose
  engine record returned to `Processed`, and every other withdrawal stays terminal on both sides.
- **An application moves with the branch it rode.** A never-delivered application that decrypts only on non-selected
  branches is parked `ConvergenceDeferred` under `NonSelectedEligibleBranch` while any of those branches is eligible
  (`handle_app_message`'s losing arm mirrors `classify_losing_materialized_candidate_commits`). Graph seeding re-admits
  it, so the pass that revives the commits also delivers it; parking keeps the branch's witness weight, making
  selection independent of arrival order. A never-delivered inbound application parked this way is announced to nobody.
  A locally authored application (`Sent` with `OwnApplicationConvergenceStamp`) is likewise parked `ConvergenceDeferred`
  so its witness weight and revival parity match peers, while `persist_openmls_canonicalization_dispositions` atomically
  sets `provisional_losing_branch_withdrawal = true` on its `SignedOpenMlsWire` payload (clearing it again if a later
  pass accepts the message back into `Processed`) and `emit_invalidated_app_events` announces
  `AppMessageInvalidated { reason: LosingBranch }` once when that per-message flag transitions from `false` to `true` so
  the author's timeline withdraws it immediately without repeating on unrelated losing branches; if a later pass
  re-adopts its branch (`ConvergenceDeferred` -> `Processed`), the companion `GroupStateRevalidated` lets the app restore
  it. Terminal `AppMessageInvalidationReason::LosingBranch` (`EpochInvalidated`) is reserved for an application no
  branch it decrypts on can be reconsidered, and an already-delivered (`Processed`) application a reorg takes back
  (mdk#965).
  - The background drain honours the park: while the group holds a parked commit from an epoch below a parked
    application's, `pending_canonical_applications` does not report that application as drainable, so the drain cannot
    hand it the `UndecryptableInCanonicalState` verdict the pass withheld or rearm on it. A parked commit at or above
    the application's epoch is not on its branch, and any member can forge one, so it withholds nothing. Gate on
    "parked", not "pending": an unadjudicated commit already gates unconditionally
    (`ConvergenceInputContext::gates_outbound`, `CommitEdge => true`).
  - Keep in step: `handle_app_message` parks on exactly the materialized/eligible/non-selected branches for which
    `classify_losing_materialized_candidate_commits` answers `NonSelectedEligibleBranch`, so a branch-parked application
    always has a parked commit below it. The branchless park `NoCanonicalBranchSelected` (a pass that selected nothing
    may not answer `UndecryptableInCanonicalState`) is meant to reach the drain.
  - The gate cannot see *why* a row is parked (`FutureEpoch`, `NonSelectedEligibleBranch`, `NoCanonicalBranchSelected`
    share `ConvergenceDeferred`; the only stored epoch authenticator, `OwnApplicationConvergenceStamp`, is on local rows
    the drain skips). Withholding all three is safe only because a pass re-seeds and re-evaluates every parked
    application above the anchor before `advance_convergence_inputs` reaches the drain. If that ordering ever changes,
    distinguish by outcome (a matured application decrypts against canonical state), not by state.
  - Terminalization is owed to a later pass and the horizon arms (`BeyondAnchor`, `BeyondAppRetention`); a parked row
    opens no pass (`ConvergenceDeferred` is in neither `PASS_OPENING_STATES` nor `OUTBOUND_GATING_STATES`).
  - Pinned by `tests/engine/distributed_convergence.rs::a_reorg_delivers_the_application_that_rode_the_revived_branch`,
    `::a_parked_application_whose_branch_never_wins_is_terminalized_undelivered`,
    `::a_commit_awaiting_adjudication_is_adjudicated_before_the_application_drain`, and
    `::an_application_parked_ahead_of_its_commit_is_delivered_beside_a_parked_rival` (blast-radius guard).
- **A pass holds only the delivered applications that can witness (mdk#2330).** Every candidate a pass materializes
  forks at its replay start, `attach_app_witnesses` counts only epochs strictly after a candidate's fork, and an
  application at or below the replay start is probed on the shared base, so it decrypts on every candidate or none. A
  `Processed` application at or below the pass's witness floor (lowest unresolved commit source epoch in the window,
  capped by both tip authorities) is therefore inert: seeding leaves it out
  (`ClassifiedConvergenceInput::is_inert_delivered_witness`) and storage never reads it (`OpenMlsContentFilter`). An
  admitted commit forking below the floor lowers it, and admission takes the delivered applications in between back
  into the collecting pass; without that top-up a deeper rival wins over witnessed history. Inert for selection is not
  inert for replay: decrypting a delivered application steps its sender's receive ratchet in the anchor state, and
  OpenMLS refuses a generation more than 1,000 ahead, so a pass that holds an unresolved, non-own application at or
  below the floor keeps every delivered application of that epoch (seeding and admission alike;
  `ClassifiedConvergenceInput::replays_after_delivered_applications`). If replay ever starts below the lowest
  unresolved commit, or witnesses start counting shared-prefix epochs, revisit the floor. Pinned by
  `tests/engine/distributed_convergence/delivered_witnesses.rs`.
- **Only `NonSelectedEligibleBranch` may drive a withdrawal.** It means that another branch was selected. The other
  commit deferral, `MissingCandidateParent` (`append_missing_parent_deferred_commits`), only means that no branch of the
  pass reaches the commit. A pass that selected no branch decided nothing and must not tombstone a device's applied
  history — the hazard `emit_superseded_processed_commits` guards with its `selected_tip.is_none()` early return.
- **Only a commit's own parent may refuse it for good.** `InvalidMembershipTag`, or a state that removed this device,
  means that the tried state is not the parent (`is_foreign_parent_error`): the commit stays parked as
  `MissingCandidateParent` until its parent arrives or the horizon passes it. Every later OpenMLS or Marmot failure is
  the parent's verdict and terminal at once. A parked orphan opens no pass and gates no send. `Engine::foreign_parents`
  keeps the pairs already tried, by epoch authenticator, so a hopeless commit costs one try per state and process, not
  one per pass. It only saves work: never read a verdict from it. A try also judges the proposals pending at that state,
  so while any are pending one try per state still runs. Pinned by
  `tests/engine/distributed_convergence/orphan_side_branch.rs` and the unit tests
  `an_orphan_is_not_tried_again_until_a_new_state_could_be_its_parent` and
  `a_known_orphan_does_not_hide_a_later_proposal_from_its_verdict`.
- **Announce-once is paid for by derived-state reconciliation, not a durable event queue.** `events_buf` is in-memory,
  so a crash between the convergence apply and the app projection loses an announcement. A commit's branch-selection
  tombstone state is derivable from `cgka_messages.state`, and engine messages and `app_events` share one account
  database: `SqliteAppStorage::diverged_branch_selection_withdrawals` reports commit-origin disagreements
  (`ConvergenceDeferred` with live rows owes a withdrawal; `Processed` with a `SupersededByBranchSelection` tombstone
  owes a revival), `SqliteAppStorage::diverged_sent_app_withdrawals` reports the same for locally sent application rows
  (live sent rows whose engine record is `EpochInvalidated` or `ConvergenceDeferred` with durable
  `provisional_losing_branch_withdrawal = true` owe a `LosingBranch` withdrawal — leaving `NoCanonicalBranchSelected`
  parks and pre-upgrade unmarked tag-3 `ConvergenceDeferred` rows untouched until a selecting pass re-evaluates them —
  and `Processed` rows with a `LosingBranch` sent tombstone owe a revival at any epoch via
  `idx_app_events_sent_invalidated`), and `AppClient::reconcile_branch_selection_withdrawals` applies both on every
  account open. Keep that derivation total;
  a withdrawal the stored disposition cannot express needs its own durable evidence. The maintenance consumer has the
  same gap across awaited relay publishes: `AccountDeviceRuntime::reconcile_superseded_maintenance_from_state` treats a
  `DurableGroupEvolution` whose `signed_message_id` reads `ConvergenceDeferred` or `EpochInvalidated` as superseded.
  `emit_superseded_processed_commits` already announces once by durably flipping its record to `EpochInvalidated`.
  Those two maintenance repairs flip forward only (`GroupStateRevalidated` has no session/maintenance-layer consumer;
  `marmot-app` consumes `GroupStateRevalidated` for commit-origin and sent-app timeline revival).
- **Every own group evolution keeps its intent until the commit is beyond the rewind horizon.** `do_send_ready`
  records an `OwnCommitIntent` (kind, pre-staging baseline of edited fields, source epoch, attempt count) for
  `Invite`, `RemoveMembers`, `UpdateGroupData`, `UpdateAppComponents` and the roster entry replacements, keyed by the
  commit's message id; `publish_failed` deletes it, confirmation does not, and
  `reissue_superseded_own_commits_from_state` garbage-collects a `Processed` record once
  `high_water_tip_epoch > source_epoch + max_rewind_commits`. On withdrawal,
  `reissue_superseded_own_commit` (event path: the account `GroupStateInvalidated` reconciler; derived path:
  `run_due_maintenance`; until then `owes_superseded_own_commit_reissue` reports the commit as not yet at its
  outcome) decides from the record, never the losing branch's bytes: re-queue an edit only when every
  changed field's canonical value still equals the baseline, else `Conflict`; re-queue a removal for targets still on
  the roster; an invite keeps a durable `ReinviteRequired` record until the host supplies fresh KeyPackages (never
  replay consumed material). Active recipients get bounded durable offers and require explicit branch-bound consent
  via `confirm_group_rejoin`; local history remains, discarded-branch anchors do not. At most
  `MAX_OWN_COMMIT_REISSUE_ATTEMPTS` re-issues, then `Abandoned`; the decision returns as a `SupersededIntentReport`
  (mdk#1734). Tests: `tests/engine/distributed_convergence.rs::superseded_profile_edit_*`.
- **A commit row's `epoch` column is the epoch the commit forks FROM, at every inbound door that has parsed the content
  type.** Pre-parse persists (peel failure, non-MLS or Welcome body in a group envelope) stamp `current_epoch`. The
  convergence door stamps the projected `source_epoch`; direct ingest stamps the commit's wire epoch (always below
  `current_epoch` there, since `commit_should_enter_convergence` routes every commit at or above the live epoch into
  convergence). `distributed_convergence.rs` and `openmls_projection.rs`'s canonical apply-start calculation
  both read rows this way. Hazard from a device-epoch stamp (derived from
  `apply_start_epoch_for_canonicalization_result`, not pinned by a test): a direct-path row becomes the first
  non-prefix commit, `apply_start_epoch >= current_epoch`, `rewind_to_retained_anchor` stays false, and replay runs
  against live state (`WrongEpoch`, failed apply, rollback). The stamp is a stored-input shape, not a verdict. Forensics
  is decoupled on purpose: the persist's audit row and every direct-path error arm that writes the row keep reporting
  `current_epoch` (via `update_stored_message_state_reported_at`), and the pass's disposition transitions report the
  device's pre-apply tip, because audit analysis reads `MessageStateChanged.epoch` as where the engine was. Tests
  in `tests/engine/fork_detection.rs`: `restarted_committer_without_source_anchor_halts_through_convergence`,
  `stale_commit_outside_rewind_horizon_is_not_treated_as_recoverable_fork`,
  `canonicalization_transition_reports_the_device_tip_not_the_rival_source_epoch`,
  `inbound_commit_at_the_live_epoch_takes_the_convergence_door`,
  `commit_refused_by_the_incoming_wire_format_policy_reports_the_device_epoch`.
- **A retained anchor for epoch E is the state of E as the device *left* E.** `retain_current_group_epoch_snapshot`
  runs before an advance past E and immediately after a replayed proposal enters the store at E
  (`process_openmls_messages_inner`'s `ProposalMessage` arm, same `retain_replayed_anchors` gate). A rival at E may
  name proposals *by reference* (SelfRemove auto-commit shape); once the adopted branch merges, that proposal record
  is `Processed` and the seeder no longer re-supplies it, so the anchor is the only surviving copy. Capture it before
  the proposal arrives and the rival fails `InvalidCommit(MissingProposal)`, never becomes a candidate, and the device
  keeps the first-arrived branch while reporting `Settled`. Tests:
  `tests/engine/distributed_convergence.rs::by_reference_rival_that_wins_the_tiebreak_displaces_the_adopted_branch` and its
  losing-direction control.
- **Only `EpochManager` may construct non-`Stable` `EpochState` variants** (enforced by private fields). Never add a
  public constructor elsewhere.
- **`EpochManager::set_stable` only overwrites `Stable` and `Recovering`.** Other states owe their exit to a specific
  transition: `Unrecoverable` → `repair_to_stable` after a verified repair; `PendingPublish`/`Merging` →
  `confirm_publish` or `rollback_publish` (the only transitions that retire the `pending` entry; a blind overwrite
  strands that entry so both exits fail `InvalidTransition`); `Disbanded` → nothing. Legitimate callers come from the
  two overwritable states or no state (inbound apply behind `can_ingest`, the outbound drain behind its `Stable`-only
  re-check, hydration on fresh state, create/join), so a fired refusal means a new caller lost that gate — fix the
  caller, don't relax the refusal.
- **A queued intent the settled state refuses is retired, never retried.** The drain's preparation is the send, so a
  failure is a refusal when the device could evaluate the intent and every gate that holds back all of the group's
  sends was open (`queued_intent_refusal.rs`): the drain deletes the record, announces
  `GroupEvent::QueuedIntentRefused` with the id `SendResult::Queued` returned, and goes on with the next record; with
  the fairness slot, the refusal uses up the attempt. A failure whose error reports the device or the group's lifecycle
  (`reports_the_device`, an exhaustive match: classify a new `EngineError` variant there), or that came while a
  group-wide gate was closed, keeps the record and fails the drain as before. Classify by the gates, never by an
  error's text: one `InvalidTransition` is a hold or a verdict depending on its source. Returning a refusal from the
  drain instead wedges the group's queue, every later drain failing on the same record (mdk#2694). `Backend` is a
  refusal, not a hold: the engine maps every OpenMLS error to it, verdicts included (a bad KeyPackage signature, a
  same-account Add of a device already in the group). An intent's KeyPackages are also checked before it is queued
  (`check_queued_key_packages`, and a same-account Add's sibling checks, `check_queued_sibling_add`), so a bad one is
  answered at once. Pinned by
  `tests/engine/distributed_convergence/refused_queued_intents.rs` and
  `tests/engine/record_write_atomicity.rs::a_queued_intent_held_by_a_storage_failure_stays_queued`.
  A prepared intent whose event fits none of its relays is a refusal too (mdk#2334): the session calls
  `publish_refused_as_too_large`, which deletes the queued record in the rollback's own transaction and announces it
  with `EventTooLarge` once that commits, before any fallible step, so the drain finds no record to stage again and a
  failure or crash leaves both the pending commit and the record. The session calls it for a fanout that every target
  refused for size, known limit or relay answer (`OversizedEvent::of_fanout`), and for a drained invite whose Welcome
  fits none of its invitee's inbox relays, judged before the commit is published by the check a direct invite uses.
  A pending commit the session gives up because it reached no relay (mdk#2332) goes through `publish_not_delivered`:
  the same retirement in the rollback's transaction, announced as `not_delivered`. The drain's link from a pending
  commit to its intent (in its `PendingPublication`) is in memory, so the session stores it on the commit's frozen
  fanout as it stages it (`drained_queued_intent_id`, `OutboundFanout::set_queued_intent`), and hydration restores it
  from the fanout it restores the pending commit from, only while that intent is still queued in the group. So
  confirmation, the size rollback and `publish_not_delivered` retire the right intent after a restart; a fanout staged
  before the link existed retires none, and the drain prepares its intent once more. A drained application message
  names its intent on its fanout the same way (mdk#2332), and the drain and
  `has_queued_intent_awaiting_preparation` treat an intent a stored `NotApplicable` fanout names as in flight, from
  storage, not from `queued_intent_by_message`, which only covers this process's drain until the fanout is stored. The
  intent retires when the fanout resolves, before the fanout does, and the host keeps the fanout while the intent is
  still queued (`is_queued_outbound_intent`). Every fanout rollback refuses a
  fanout that a target accepted, that is incomplete, or that a target may hold (`OutboundFanout::possible_exposure`,
  mdk#1577). A plain `publish_failed_with_fanout` keeps the record, so the drain stages it again. Pinned by
  `tests/engine/record_write_atomicity.rs::a_too_large_queued_intent_is_retired_with_its_rollback`,
  `::a_queued_intent_whose_commit_reached_no_relay_is_retired_with_its_rollback` and marmot-app
  `src/tests/relay_event_limits.rs::a_queued_commit_too_large_for_every_group_relay_is_retired` and
  `::a_queued_invite_whose_welcome_fits_no_inbox_relay_is_retired_unsent`.
- **A send never goes ahead of an intent queued earlier for its group (mdk#2842).** While any queued intent of the
  group still waits for the drain (`has_queued_intent_awaiting_preparation`: one the drain prepared and the host has
  not resolved is in flight, not waiting), `outbound_queue_reason` queues a send it would otherwise prepare at once, so
  the intents that never queue are refused as they are while the group settles, and the drain prepares the queue in
  order; only the fairness slot, a requested disband and the engine's maintenance commits (replay rotation, SelfRemove
  auto-commit), none of which an application message takes, let a group change go first. A retried in-flight intent
  waits again and takes a later generation, which is why the session runtime re-arms a drained intent only when its
  attempt stored no fanout; one whose fanout is stored retries that exact event, keeping its generation, and stays in
  flight until the fanout resolves. Each encryption takes the sender's next generation, and a member reading history in
  `created_at` order loses any send `DEFAULT_OUT_OF_ORDER_TOLERANCE` (100) or more generations behind one it already
  read. That order is send order across seconds, not inside one, where the event id decides: more than 100
  application messages from one device in one group in one second can lose their oldest during catch-up, a
  documented limit (mdk#3036). A send ahead of the queue also lets a membership change overtake a message sent before
  it. A drained message keeps its `created_at`: it is the inner event's, part of its id, and the Nostr binding stamps
  the outer event with it. A queued intent that drains to `NoChange` is retired at once, since no confirmation will. A
  failed delete ends the pass and keeps what it prepared, and the intent goes first again in the next drain: sent after
  a later edit, it would undo that edit. Pinned by `tests/engine/distributed_convergence/queued_send_order.rs`,
  `tests/engine/record_write_atomicity.rs::a_queued_no_change_whose_retirement_fails_keeps_the_pass` and
  `::a_queued_no_change_whose_retirement_fails_does_not_undo_a_later_edit`.
- **A held publication and an unresolved convergence input are mutually exclusive**, which is why
  `converge_stored_openmls_messages*` needs no held-publication gate. Outbound: `should_queue_outbound_intent` settles
  convergence before staging, so an unresolved input diverts the intent to the retention queue and `begin_pending` is
  never reached. Inbound: once a publication is held, `can_ingest` is false, so an arriving commit is persisted as
  `Retryable` transport bytes, never buffered as a convergence input. Pinned by
  `tests/engine/publish_lifecycle.rs::a_publication_is_never_staged_while_a_convergence_input_is_unresolved` and
  `::an_inbound_commit_under_a_held_publication_is_retained_not_converged`.
- **A refusal for lack of room is never a verdict.** `IngestOutcome::ResourceRefused` has one mint site
  (`peel_deferred_capacity_refused`): the group's deferred-peel cap had no slot. Every seam leaves the row as it was
  (live ingest keeps the id redeliverable, `replay_buffered_messages` leaves `Retryable`, the sweep leaves
  `PeelDeferred`) and none stamps `Processed` — a terminal state makes `recorded_message_outcome` answer `Duplicate`
  forever. Pinned by `tests/engine/deferred_peel_lifecycle.rs::replay_keeps_a_row_refused_for_lack_of_room_redeliverable`.
- **A `Buffered` outcome never lets the caller retire the wrapper; ingest owns retirement.** Every post-peel `Buffered`
  site retires its own raw wrapper through `Engine::retire_raw_wrapper` (grep it for the current call sites). The
  **pre-peel** halt gate (`!can_ingest`) retires nothing: it parked bytes nobody opened, so the row is their only
  redelivery source. `replay_buffered_messages` and `reingest_deferred_peel_row` therefore stamp nothing on `Buffered`
  and read the row's current state. (`do_ingest`'s durable dedup seam also answers `Buffered`, pre-peel, for an
  existing `Created`/`Retryable` row; internal replay enters below it.) The halt gate is write-once, because internal
  replay re-enters below that dedup seam and re-stamping a `PeelDeferred` row `Retryable` would drop its deferred-peel
  lifecycle. The flood-cap slot belongs to the `PeelDeferred` *state*, not the stamp, so both callers release it via
  `release_cap_slot_if_row_left_peel_deferred` (on the direct path a content row replaces the deferred row under the
  same id without `retire_raw_wrapper` running). Pinned by
  `tests/engine/deferred_peel_lifecycle.rs::replay_keeps_a_row_the_halt_gate_never_peeled_redeliverable`, its controls
  `::replay_still_retires_a_deferred_row_it_resolves` and
  `::unchanged_192_row_contested_backlog_enumerates_candidates_once`,
  and `tests/engine/mip03_guards.rs::a_retained_wrapper_is_retired_when_its_proposal_waits_for_its_fork_parent`.
- **No new Nostr dependencies.** Keep transport-specific code out of this crate. The only `nostr` crate use is
  `account_identity_proof.rs` (event-shaped proof construction/verification), a known layering exception tracked by its
  `TODO(mdk#755)`; don't extend it. Referencing the `marmot.transport.nostr.routing.v1` component by id
  (`NOSTR_ROUTING_COMPONENT_ID`, `NostrRoutingV1`) and naming Nostr concepts in comments is fine.
- **No `leave_group()` (legacy MLS path).** Always `leave_group_via_self_remove` per MIP-03. Enforced by
  `tests/engine/invite_leave.rs::no_legacy_leave_group_call_in_engine_source`.
- **OpenMLS family is pinned to one fork revision** in workspace `Cargo.toml`. Move all `openmls*` crates together;
  companion-crate skew has broken this stack before.
- **Wire format is `PURE_PLAINTEXT_WIRE_FORMAT_POLICY`.** Read `src/wire_format.rs`'s module comment and its three
  alternatives before changing it.

## Regression-pinned rules

From the 2026-05-09 engine audit and follow-ups. Grep the rule when touching the area.

| Rule | Test |
| --- | --- |
| Recovery keeps exact source-bound artifacts through encrypted reopen and ACK gating; a parked origin preserves its Welcome for re-adoption | `tests/engine/invite_leave/recovery_batch.rs::batch_reopen`, `tests/crash_recovery_sqlite.rs::recovery_publishing_crash`, `tests/engine/fork_detection.rs::rival_win_leaves_displaced_own_commit_reconsiderable` |
| Convergence-side replay refreshes the recipient's Marmot record (`required_capabilities`, `name`, `description`) via `update_group_record_from_replay` | `tests/engine/update_group_data.rs::convergence_refreshes_recipient_marmot_record_name_and_description`, `tests/engine/capabilities.rs::convergence_refreshes_recipient_required_capabilities_on_upgrade` |
| `GroupContextView::exporter_secret` returns `None` when asked for more bytes than cached | `src/group_context_view.rs::tests`; exact-length assembly and staged-source exports: `tests/engine/group_creation.rs` |
| Snapshot names never embed plaintext group ids (hash to a digest) | `tests/engine/group_creation.rs::snapshot_names_do_not_embed_plaintext_group_id` |
| Every admitted message gets a current disposition; a child commit missing its frozen-batch parent is explicitly `deferred` and the pass reaches its fixed point | `tests/engine/distributed_convergence.rs::engine_defers_child_commit_until_parent_arrives` |
| No `MessageReceived` with an empty/unresolvable sender on either seam (direct: `Failed`; replay: `Ignored`; `emit_application_replay_events` skips empty senders as a backstop) | `app_payload::tests`; `tests/engine/distributed_convergence.rs::terminal_undecryptable_app_emits_invalidation_without_message_received` |
| `EpochManager::confirm_publish` / `rollback_publish` / `prepare_pending` run the fallible transition before mutating maps (mdk#146) and commit-staging paths validate via `prepare_pending` before durable SQLite writes (mdk#3794); auto-commit ingest staging requires `EpochState::is_stable` | `epoch_manager::tests::prepare_pending_validates_without_mutating_and_commits_infallibly`, `engine::prepare_pending_rollback_tests` |
| `convergence_ingest_outcome` reports `Stale` for terminal dispositions and `Buffered` only for retryable ones. A future-epoch app message whose commit hasn't arrived gets an explicit `deferred` disposition, is not marked seen, and emits no `AppMessageInvalidated` (mdk#144); legacy results encoding it as `UndecryptableInCanonicalState` keep the `Retryable` compatibility path. At or below the tip it is terminal and emits invalidation (mdk#995), but only from a pass that selected a branch; otherwise it is deferred `NoCanonicalBranchSelected` | `tests/engine/distributed_convergence.rs::future_epoch_app_message_stays_deferred_until_commit_arrives`, `::terminal_undecryptable_app_emits_invalidation_without_message_received` |
| `capability_manager::check_own_leaf` errors `EngineError::Backend` if `own_leaf_node()` disagrees with `self_id` | structural |
| Every roster state this device applies records each tag signature key it lists for a slot, from device entries and `removed` records, in the transaction that applies it, including a state a later commit of the same pass replaces; a state that records a slot as `removed` with no key holds the keys kept for that slot by then as removed, unless one already is (marmot#520); a branch-selection rewind keeps the record, and a candidate probe writes none. Nothing in group state, convergence or branch selection reads it (mdk#2761) | `tests/engine/account_devices/roster_tag_keys.rs`, `storage-sqlite` `protocol::storage::roster_tag_keys::tests` |
| Receivers refuse a device-group Commit that breaks "Key binding" (marmot#521): an Add without a new inline entry carrying the added leaf's key, an entry for a new slot without its Add, a changed or cleared key, a keyed entry removed while its leaf stays, or a `removed` record keeping a key its slot's entry did not have; a standalone roster proposal that changes a key is refused at ingest | `tests/engine/account_devices/device_roster.rs::receivers_hold_a_device_group_commit_to_key_binding` |
| A removed slot's lone record (`SendIntent::RecordRemovedSlot`) is staged only as one `SetRejectedSlot` with reason `removed` and no tag signature key (marmot#520), in a group that requires the roster, for a slot the roster holds neither as a device nor as a rejected slot. It is never queued (`LinkDeviceUnsettled` while the group settles or an own Commit is in flight) and keeps no `OwnCommitIntent`, so neither a drain nor a re-issue after a lost fork makes it again: only its caller does (mdk#2761) | `tests/engine/account_devices/link_device.rs::a_lone_removed_record_is_checked_and_never_queued`, `::a_lone_removed_record_a_lost_fork_drops_is_not_reissued`, `::a_link_needs_a_device_group` |
| An own Commit's confirmation records each sibling slot it adds to a group other than the device group, as the added leaf's tag reads against the device group's roster, in the transaction that merges it; a branch-selection rewind keeps the record, and nothing in the engine reads it (mdk#2628 D76). Skipping the device group is defense in depth: a device the link adds has no readable tag yet, and the app owes no history for the device group | `marmot-app` `tests::device_group::history_delivery::the_device_that_adds_a_sibling_to_a_chat_sends_it_the_history`, `::an_add_to_the_device_group_owes_no_history`, `storage-sqlite` `protocol::storage::sibling_adds::tests` |
| Every record write that merges, clears or re-derives committed membership writes the group's committed roster in its transaction (`put_group_with_roster`): the merged tree's distinct account ids (`group_lifecycle::committed_membership`). A disbanded group's roster is the members its disband ended, from that disband's evidence and never from the record (`disband::former_members_of`: the tree the disbanding commit was staged on, which its candidate and then its tombstone carry): the own confirmation and the canonical apply that merge a disband write it (an own disband realized from its checkpoint from the parent tree, read before the checkpoint replaces it), self-eviction before the settle keeps it, and the settle writes the tombstone's. Staging, probes, a canonical apply's intermediate records and metadata writes keep it (`put_group_keeping_roster`), so a staged commit's projection never reaches it; a branch-selection rewind keeps it, and the apply's final record writes it. Full hydration records a missing roster and replaces one that disagrees (an unsettled disband's from its candidates for the epoch), and the session-open cheap pass does so for a settled disband from its tombstone, logging only a count, before either exposes any recovered state; a missing roster it cannot record stays missing and its group live, and a wrong one it cannot replace or read quarantines the group (`GroupRecordLoadFailed`) until an open replaces it (mdk#3273) | `tests/engine/publish_lifecycle.rs::invite_publish_failed_rolls_back_projected_member_set`, `::active_rival_rearms_disband_then_terminal_retry_keeps_authenticated_roster`, `tests/engine/invite_leave.rs::invite_adds_third_member_and_advances_epoch`, `::readd_after_remove_produces_fresh_welcome_join`, `tests/engine/pending_commit_recovery.rs::reopen_after_crash_during_publish_recovers_stranded_pending_commit`, `tests/engine/two_phase_hydration.rs::full_hydration_records_a_missing_committed_roster_and_repairs_a_wrong_one`, `::cheap_pass_records_a_settled_disbands_roster_from_its_tombstone`, `tests/engine/record_write_atomicity.rs::disband_cleanup_failure_preserves_earlier_canonical_activity_once`, `tests/engine/publish_lifecycle.rs::own_disband_roster_comes_from_the_tree_it_ends_not_the_record`, `::own_disband_realized_from_its_checkpoint_writes_the_members_it_ends`, `tests/crash_recovery_sqlite/disband_settle.rs::kill_between_a_disbands_apply_and_its_settle_keeps_the_disbands_roster`; the simulator checks `Engine::committed_roster_divergence` for every client's groups after every scenario action |
| A withdrawn outbound Welcome (`withdraw_sent_welcome`, owed or staged) stays `Failed`: staged-Welcome promotion skips it, and the runtime's publish gate (`sent_welcome_withdrawn`) refuses it on every path. Only delivery-aware Welcomes can be withdrawn; a legacy-profile create's Welcome rides its frozen fanout (mdk#2628 3.5a) | marmot-session `tests/session/runtime/welcome_withdrawal.rs` |
| A staged or owed outbound Welcome keeps the `KeyPackageRef` of the KeyPackage it answers through promotion and withdrawal, and a founding Welcome records it too; `sent_welcomes_for_key_package` finds every Welcome of a group for that KeyPackage, in stored order, without hydrating the group, so a caller that lost a Welcome's id after the commit can still withdraw it (mdk#2628 3.3b, D40). A Welcome stored without one keeps its original payload bytes | `tests/engine/account_devices/link_device.rs::a_welcome_is_found_by_its_key_package_ref`, `cgka-traits` `message::tests::welcomes_decode_from_legacy_json_and_keep_their_key_package_ref` |
| Every staged or founded Welcome records a `deliver_until`: a device link's, from `SendIntent::LinkDevice` or a chosen-id founding create, the end of the new device's wait (mdk#2628 D40); an invite's or a founding create's, `WELCOME_DELIVERY_WINDOW_SECS` after it is staged or its KeyPackage's `not_after` if sooner (`welcome_deadline.rs`, mdk#3589). It keeps it through promotion (`sent_welcome_deliver_until`), and `outbound_welcome_status` reports it `PastDeadline` from then on; the runtime's publish check refuses it on every path. `expire_sent_welcome` marks an owed one (an `OutboundWelcome` whose commit is canonical, the rows withdrawal fails too) past its deadline in one row write (`Failed` plus a `WelcomeExpiry` payload mark); a Welcome staged with its unconfirmed commit is never marked, because resuming that commit counts its staged Welcomes (a recovery commit's mismatch quarantines the group), and it is marked once promoted; marked, it reads `Settled(Expired)` at any clock and through its commit's later fate, refuses a delivered mark, and is never promoted; reopening it is the one explicit transition back (row to `Sent`, new deadline, no mark). `record_sent_welcome_expiry` flips the mark to recorded; `unrecorded_welcome_expiries` lists the rest, reading only `Failed` rows with no OpenMLS message (`OpenMlsContentFilter::NoOpenMlsMessage`) and naming any group it cannot read instead of failing. A Welcome stored before Welcomes kept one is held to its transport timestamp plus the window and keeps its payload bytes. A legacy create, which keeps no deadline, never takes a chosen id | `tests/engine/account_devices/link_device.rs::a_links_welcome_keeps_its_delivery_deadline`, `tests/engine/group_creation.rs::invite_and_founding_welcomes_are_deliverable_for_the_window_or_their_key_packages_life`, `::an_owed_welcome_marked_expired_stays_expired_and_a_staged_one_is_not_marked`, `tests/engine/invite_leave/recovery_batch.rs::a_pending_recovery_commits_staged_welcome_is_never_marked_expired`, `::a_legacy_engine_refuses_a_chosen_group_id`, `tests/engine/account_devices/device_group_welcome.rs::a_founding_welcome_keeps_its_delivery_deadline`, marmot-session `tests/session/runtime/welcome_withdrawal.rs::a_link_welcome_is_never_published_from_its_deadline_on`, `tests/session/runtime/welcome_deadline.rs`, `cgka-traits` `message::tests::a_welcome_keeps_its_delivery_deadline_and_only_it_changes_variant` |
| A device group founded with a member adds exactly one KeyPackage, and its founding Add sets that device's roster entry by the chosen-id create's roster update, for a slot the founding roster does not list, announcing that KeyPackage: the sender rule every own device-group Add meets. Any other device-group founding with a member, and a roster update on a create that founds no device group with a member, is refused, leaving no group state behind and the chosen id free (mdk#2628 D41). The founder's leaf keeps the signature key its Confirm named through the founding Add and every later linking Commit, with or without an UpdatePath | `tests/engine/account_devices/device_roster.rs::a_device_groups_founding_add_sets_exactly_its_one_devices_entry`, `::a_device_group_is_created_under_the_id_its_link_chose`, `tests/engine/account_devices/device_group_welcome.rs::the_key_a_new_device_confirmed_signs_the_commit_that_adds_it` |
| Capability answers count every current leaf: one device of an account that lacks a capability withholds it, whatever its siblings advertise, on every member and after restart (mdk#2628 D10) | `tests/engine/capabilities.rs::a_device_that_lacks_a_capability_withholds_it_until_its_leaf_advertises_it`, `::removing_the_device_that_lacks_a_capability_makes_it_available` |
| A sibling Welcome is never a rejoin offer (mdk#2628 3.5b, D72). Into a chat whose copy is still a member and not unrecoverable, the sibling route returns `SiblingWelcomeHeld` where an ordinary Welcome would store its offer, so the join's transaction rolls back: no offer, no dedup marker, the private KeyPackage still issued. `join_sibling_welcome` answers `SiblingWelcomeJoin::Held` with the chat's id, and the app joins the same Welcome once that copy reads removed or unrecoverable. Held is not a terminal failure: marking it would refuse for good a Welcome the removal is about to make joinable | `tests/engine/account_devices/private_key_packages.rs::a_sibling_welcome_into_a_chat_still_held_waits_for_its_removal`, `::a_held_sibling_welcome_joins_a_chat_whose_copy_is_unrecoverable` |
| The engine never calls the account signer (mdk#3498). An Add stages every Welcome unsealed (`StoredMessagePayload::UnsealedWelcome`, keyed by a local id no event-id reader sees) and finishes every fallible projection before its first write; a same-account Add refused for one of its sibling Welcomes writes nothing. The session seals a pending commit's Welcomes and `bind_sealed_welcomes` replaces their rows in the transaction of the commit's first fanout write, so a restart finds both or neither; a staged Welcome still unsealed at its commit's confirm or rollback is `Failed`. A seal failure rolls the commit back before any relay I/O. A founding create's Welcomes are bound with no fanout; one left unsealed is `unsealed_owed_welcomes` until maintenance seals it | `tests/engine/account_devices/sibling_welcomes.rs::a_sibling_add_refused_for_its_welcome_writes_nothing`, `tests/crash_recovery_sqlite.rs` (`recovery_ref_*`), marmot-session `tests/session/runtime.rs::invite_seal_failure_rolls_back_staged_commit`, `tests/session/runtime/staged_invite_welcome.rs::founding_welcome_unsealed_at_stop_is_delivered_after_restart` |
| A create's `welcome_check` judges the founders' unsealed Welcomes by the length their sealed events will have (`InboxSealer::sealed_welcome_len`) before the creation's canonical write: one it finds too large refuses the create with `EventTooLarge`, nothing written and no OpenMLS state left. The check is synchronous and reads limits the session cached before the create, so a creation awaits nothing (mdk#3499). Sibling Welcomes and chosen-id creates are never judged (mdk#2334) | `tests/engine/group_creation.rs::create_whose_welcome_fails_the_size_check_writes_no_group`, marmot-app `src/tests/relay_event_limits.rs::a_create_whose_welcome_fits_no_inbox_relay_is_refused_unsent` |
| A same-account Add stages each sibling's Welcome with its Commit and owes it only once that Commit confirms; a rollback, or a restart before the confirm, fails it. The Add is refused unless this device is tagged in a trusted device group and the chat names one to 16 relays, none repeated once parsed (`valid_sibling_welcome_relays`, the sibling's own rule), with every KeyPackage naming no publication and passing the private KeyPackage check for the slot it is named for (this account's, tagged as that slot, single-use, unexpired), no slot this device's own, and none named twice. Before the queue, these sibling checks refuse it at once with nothing written (`check_queued_sibling_add`); once queued, the drain checks it again and refuses it as `QueuedIntentRefused`, retiring the intent with its KeyPackages. An owed Welcome has at most one carrier, only that carrier delivers or fails it, and it stays owed until its KeyPackage's deadline; a disbanded chat owes none (mdk#2628 3.5b-2) | `tests/engine/account_devices/sibling_welcomes.rs` (test-policy builds) |
| A sibling Welcome is dated by the message that carried it, so one dated no later than a local forget is refused for that carrier alone (`SiblingWelcomePredatesForget`): the refusal marks the carrier's wrapper, never the Welcome's content, and its KeyPackage stays issued, so the same Welcome in a carrier dated after the forget joins. Marking the content would leave the user's way out of a held chat (forget, then the sender's resend) refusing the resend as a duplicate | `tests/engine/account_devices/private_key_packages.rs::a_sibling_welcome_carried_before_a_forget_joins_from_a_later_carrier` |
| A Welcome's content is marked only by what settles it: a completed join (which retires its group's other rejoin offers, marking each; an automatic rejoin keeps those for a later epoch, which the next removal needs) and an explicit decline of a rejoin offer (`welcome_content`). A refusal marks only its delivery's wrapper, so another delivery of the same bytes is judged afresh: across a local forget, a co-invitee's rewrap or a delivery without an authenticated time later than the forget leaves the inviter's delivery joinable, and so does a refusal for this build's capabilities after an upgrade, or for a device link not yet confirmed once it is (mdk#3514). Markers past refusals wrote are kept: the store records no reason, so they cannot be told from settled ones, and they age out of its bounded ring | `tests/engine/invite_leave.rs::forgotten_group_rejects_welcome_without_authenticated_creation_time`, `::a_co_invitees_rewrap_leaves_the_inviters_welcome_joinable`, `tests/engine/group_creation.rs::join_welcome_rejected_when_client_no_longer_supports_required_capability`, `tests/engine/account_devices/device_group_welcome.rs::a_device_group_welcome_no_link_expects_is_refused` |
| `do_join_welcome` rejects a repeated Welcome via `seen_message_ids` and stored-message state | `tests/engine/group_creation.rs::join_welcome_called_twice_for_same_welcome_errors_on_second_call` |
| `do_join_welcome` joins a group that requires the device roster only against a stored `DeviceGroupWelcomeExpectation` for its id whose sender key, `KeyPackageRef` and deadline match, and consumes it in the join's transaction; any other Welcome into a reserved id, a device-group Welcome with no expectation, and, while an expectation is unexpired, a Welcome into any other group (a chat included) that adds this device by its KeyPackage, is the terminal `UnexpectedDeviceGroupWelcome` (`AuthorizationFailed`), so a forged Welcome or another invite never consumes the KeyPackage the real one needs (mdk#2628 D28, D41). So is an expected Welcome whose roster has no entry announcing the confirmed KeyPackage, at the slot this device holds when it holds one, with this leaf's signature key (marmot#521). An expectation stored before it named a KeyPackage reads with an empty ref, which matches no Welcome. A Welcome an expectation waits for, by its `KeyPackageRef`, skips a local forget's dated checks (the cutoff and the timestamp author), so the next link's Welcome into a group this device forgot joins whatever either clock says; the new device never names a KeyPackage it already joined by, so the Welcome that installed the forgotten copy cannot match | `tests/engine/account_devices/device_group_welcome.rs`, `::a_welcome_by_another_key_package_of_the_device_is_refused`, `::a_welcome_whose_roster_binds_the_new_device_elsewhere_is_refused`, `::a_waiting_links_key_package_joins_no_other_group`, `tests/engine/account_devices/link_device.rs::a_device_that_forgot_its_device_group_joins_it_through_the_next_link` |
| A Welcome still staged with its unconfirmed invite commit (`StagedInviteWelcome`, `Sent`) is never published, whoever asks: the runtime's Welcome hold (`welcome_hold`, read by the publish preparation step and by maintenance's retry of a stored fanout, via `sent_welcome_awaits_commit`) holds it, recording neither a failure nor a delivery, until the commit confirms and promotes it. The app drives an invite's Welcomes only when its commit is published (mdk#2726) | marmot-session `tests/session/runtime/staged_invite_welcome.rs`; marmot-app `src/tests.rs::invite_with_unresolved_commit_holds_its_welcome`, `::invite_with_unresolved_commit_leaves_no_welcome_slot`, `::retained_invite_leaves_no_welcome_for_a_later_create_to_send` |
| A staged Welcome is delivered once its commit confirms, with no restart: the runtime watches the ids it stages, the startup pass (or else the first maintenance pass) reads every staged and owed Welcome from `outbound_welcome_work`, and a group that read skipped because it was not live is read with `outbound_welcome_work_in` once it is. Each maintenance pass publishes the watched Welcomes that `outbound_welcome_status` reports owed and no attempt record holds, and keeps watching each until it is settled, so one whose fanout expired goes out again; a group that is not live reports `Waiting`, never `Settled`. A Welcome is marked delivered by whichever attempt meets its acknowledgement policy, maintenance's retry of its stored fanout included (mdk#2628 3.5a) | marmot-session `tests/session/runtime/staged_invite_welcome.rs`, `tests/session/runtime/welcome_delivery.rs` |
| `FeatureRegistry::register` warns on a conflicting duplicate (last write wins) | tracing audit |
| Replay swallows only `ProcessMessageError::ValidationError` for application messages, and, on a candidate path only, a pending proposal's parent-dependent authentication failure (`is_parent_dependent_process_message_error`: `UnknownMember`, `InvalidMembershipTag`): the proposal was sealed under another branch's state, so it is that branch's evidence and never fails the path's commits (mdk#3226). A proposal the path authenticates stays live evidence (#963); on candidate replay, classified/unauthorized proposal rejections record a typed drop in `feedback.rejected_proposals` (plus `rejected_refs` when parsed) and skip the proposal so unrelated commits at the same epoch still materialize, while direct replay and selected-branch apply fail closed with `RejectedProposal`; `LibraryError` and structural failures propagate | replay tests; `src/openmls_projection/tests/candidate_replay.rs::a_proposal_sealed_on_a_rival_branch_does_not_fail_this_path`, `tests/engine/distributed_convergence.rs::late_unauthorized_proposal_does_not_poison_unrelated_rival_commit`, `marmot-app` `tests::canonical_membership::rival_branch_leave` |
| `auto_committer::decide_with_reason` refuses to auto-commit a SelfRemove whose leaver credential is not 32 bytes | MIP-03 guard tests |
| Reading a past or rival state writes nothing, and a read that fails leaves the group live (mdk#4414); leaving-epoch anchors still capture the exact state as the device left `E` (with `storage-sqlite` skipping byte-identical row rewrites) and `E+1` is written once inside the enclosing commit/confirm transaction | `tests/engine/write_amplification.rs`, `tests/engine/hydration_quarantine/rewind_restore_fault.rs` |
| A group that an older version left on another state is restored at open, whatever that version called the snapshot, or refused for the session (mdk#3272) | `src/interrupted_rewinds.rs::tests`, `src/engine/rewind_gate_tests.rs`, `tests/engine/hydration_quarantine/rewind_restore_fault.rs`, `tests/crash_recovery_sqlite.rs::legacy_*` |
| An OpenMLS load, fresh or cached, refuses a group whose interrupted rewind could not be restored, and loads a group in any other quarantine (mdk#3280) | `src/engine/rewind_gate_tests.rs::openmls_loads_refuse_only_a_failed_rewind_restore`, `tests/engine/hydration_quarantine/rewind_restore_fault.rs::a_failed_restore_hides_a_rejoin_offer_until_the_next_open` |
| `current_audit_context` is set only through `OperationAuditScope`, which clears it on every exit, its `Drop` included, so an operation lends its context to no later row | `tests/engine/audit_log.rs::completed_group_creation_keeps_its_context_until_it_returns` |
| The engine only records into the recorder it was built with; it exposes no audit-sink methods (record, rotate, finish, swap). Owners hold a clone of the session's `SharedRecorder`, so engine and app rows share one sequence | `marmot-app` `tests::audit_ownership::app_rows_and_engine_rows_share_one_sequence_and_group_ref`, `::finishing_the_audit_log_closes_it_for_every_clone` |
| The reorg apply goes back to its retained anchor with `rollback_group_state_to_snapshot`, never `rollback_group_to_snapshot` plus a re-put: a legacy full anchor must not drop a pending application event or restore a removed row or queued intent, and the rewind must not read or write the ledger (mdk#2330) | `tests/engine/record_write_atomicity.rs::reorg_onto_a_legacy_full_anchor_keeps_live_records`, `storage-sqlite` `snapshots::tests::group_state_rollback_does_not_grow_with_history` |
| A `SendIntent::ReplaceDeviceEntry` is staged only while the roster still holds its `expected` entry. `do_send_replace_device_entry` checks it wherever the commit is prepared: a direct send after its own convergence settlement, a drained queued copy, and a re-issue after a lost fork, whose supersession also compares that one entry rather than the whole roster. Otherwise `DeviceEntryChanged` and nothing is staged; a drained copy is retired and announced as refused. `SetDevice` replaces an entry whole, so this keeps an entry computed from an older read from undoing a newer one (mdk#2628 3.6) | `tests/engine/account_devices/device_roster.rs::a_queued_device_entry_replacement_never_lands_on_a_changed_entry`, `::a_device_entry_replacement_never_lands_on_an_entry_its_send_changed`, `::a_device_entry_replacement_never_lands_on_a_rival_branch_at_the_same_epoch`, `::a_superseded_device_entry_replacement_is_reissued_when_the_winner_left_its_entry_alone`, `::a_superseded_device_entry_replacement_of_an_entry_the_winner_changed_is_a_conflict` |
| A `SendIntent::ReplaceAccountEntry` is staged only while the roster still holds its `expected` account entry, checked as `ReplaceDeviceEntry` is: on a direct send, and on a re-issue after a lost fork, which is a conflict when the winner's tip holds another account entry and is checked again when drained. A send is never queued: while the group would queue it, `AccountEntryUnsettled` and nothing is kept, so the app never reports a change the drain could still refuse. Like every re-issued intent's check, it compares the tip's value, so a winning branch that turned backups on and off again reads as unchanged: a known limitation, stated in the backup spec. The engine's re-issue is the only path that commits any backup change again; `marmot-app` never sends one again itself, so a lost change whose re-issue is refused stays lost (D75). Otherwise `AccountEntryChanged` and nothing is staged. `SetAccount` replaces the backup writer and recovery key whole (mdk#2628 4.4a) | `tests/engine/account_devices/device_roster.rs::an_account_entry_replacement_sets_only_the_account_entry`, `::an_account_entry_replacement_is_refused_rather_than_queued`, `::an_account_entry_replacement_never_lands_on_an_entry_its_send_changed`, `::a_superseded_account_entry_replacement_is_reissued_when_the_winner_left_it_alone`, `::a_superseded_account_entry_replacement_the_winner_changed_is_a_conflict` |
| An attempt at a frozen convergence batch that fails before its apply commits is charged to the durable pass (ledger E14): it records the failing step, backs off, and parks after its budget. Only a commit or proposal the reseeded batch would hold and this one does not, an explicit retry, or the existing stale-base discards wake it; application traffic and restarts never reset the count, and no entry point (scheduled advance, send preflight, ingest handoff) bypasses the wait. The check for new input runs in `load_or_open_convergence_pass`, the one loader of every runtime path, never at a storage seam; it lists the horizon's commits and proposals as stored now (`OpenMlsContentFilter::CommitsAndProposalsBetween`), so a row rewritten in place counts as much as a new one and a load that finds them all in the batch reseeds nothing, and a proposal processed at the current epoch schedules a load (mdk#2684) | `tests/engine/record_write_atomicity.rs::convergence_pass_retry::a_failing_convergence_pass_backs_off_then_parks_after_its_budget`, `::new_commit_input_reopens_a_parked_pass_and_an_application_does_not`, `::a_current_epoch_proposal_reopens_a_parked_pass_and_idle_loads_reseed_nothing`, `::a_current_epoch_proposal_schedules_its_own_load_of_a_parked_pass`, `::a_proposal_rewritten_into_an_older_row_reopens_a_parked_pass`, `::an_unvalidated_group_reports_no_park_and_takes_no_retry`, `::input_beyond_the_pass_horizon_leaves_a_parked_pass_parked`, `::an_explicit_retry_grants_one_attempt_and_a_failure_parks_again`, `::a_failed_pass_keeps_its_backoff_and_park_across_a_restart`, `::structural_progress_waits_out_a_failed_pass_and_idles_a_parked_one` (with `test-conformance-snapshot`) |
| Every convergence entry, graph seed, pass seed, send gate, and deferral-lineage check enforces `effective_retained_anchor_epoch = retained_anchor_epoch.max(join_epoch).max(local_copy_install_epoch)`; `do_create_group` (Current profile) retains the founding canonical epoch anchor inside its creation transaction; candidate-branch recovery never bypasses `commit_should_enter_convergence` or the copy history floor; an active collecting pass only admits an unanchored past-epoch commit when it holds an unresolved commit at an anchored epoch strictly below it (and graph seeding preserves those descendants above an anchored unresolved root so candidate replay authenticates the full chain); and an absent anchor produces `MissingRetainedAnchor` / `Unrecoverable` only when authenticated installed-copy lineage proves this copy held that epoch (`missing_anchor_is_proven_local_history_with_anchored_epochs`: floor-based when `copy_history_floor > 0`, and otherwise an unbroken `Processed` commit chain cryptographically bound via `confirmation_tag` / own-commit `resulting_epoch_authenticator` to the live `MlsGroup` and active intermediate retained anchors read on an in-memory copy, propagating storage faults for pass retry rather than misclassifying genuine anchor gaps), otherwise rejecting the commit as stale / `BeyondAnchor` (mdk#3793) | `tests/engine/epoch_sealed_transport.rs::candidate_branch_recovery_enforces_copy_history_floor`, `tests/engine/fork_detection.rs::current_profile_creator_rejects_unverified_epoch_zero_commit_without_halting`, `::legacy_unrecorded_floor_group_rejects_unanchored_past_epoch_during_normal_and_active_pass`, `::seed_enforces_local_copy_install_epoch_when_join_epoch_is_zero`, `::upgraded_automatic_rejoin_with_retained_old_anchors_rejects_gap_commit_without_halting`, `::upgraded_fork_rejoin_does_not_chain_discarded_branch_processed_commits`, `::collecting_pass_preserves_unanchored_descendant_commit_above_anchored_root`, `::creator_losing_own_commit_anchor_still_halts_through_convergence` |
| `ReInit` (`0x8010`) never targets or appears in a `0x800e` device group (`ReInitAuthorizationFailed`), enforces inline sole-proposal strictly-upward upgrades, tracks per-leaf `(leaf_index, incarnation_start_epoch)` from `E_join` onward (clearing local `G_old` offers on removal/self-eviction), settles `G_old` through `Recovering -> Reinitialized` (`UnknownGroup` on post-settlement inbound traffic), enforces strict Epoch-1 `GroupInfo.signer == 0x8010.primary_creator_signature_key` + 1-to-1 `ReInitLeafProofV1` bijection (rejecting Epoch >= 2 `0x8010` leaf proofs), fails closed on Phase-2 lapse, and atomically erases `resumption_psk_secret` / unused offers (`ReInitTombstone` / `dismiss_reinit_predecessor`) | `tests/engine/reinit.rs`, `tests/engine/multi_suite.rs::pq::reinit_*`, `cgka-conformance-simulator` `tests/simulator/reinit.rs` |

Deliberately deferred: **H2** (AAD-binding transport wraps to group_id + epoch) — exporter secrets already differ per
(group, epoch); revisit if a transport reuses exporter material across contexts. **H3** (zeroize `SignatureKeyPair`) —
`openmls_basic_credential` doesn't expose private bytes; needs upstream change or a custom `Signer`.

## Verification

```sh
cargo test -p cgka-engine
cargo test -p cgka-engine --features test-policy-overrides   # suites that install custom policies
just test-convergence-policy-pin                            # default-build v1 policy pin; never with overrides
just check-engine-no-default-features                       # engine build without optional features (PQ 0x0020 stays enabled)
```

For convergence, delivery, branch-selection, group-data, or multi-client changes, also run the simulator's Canary smoke
selection, or the narrowest simulator gate `crates/cgka-conformance-simulator/AGENTS.md` names:

```sh
just simulator-smoke
```

`--features conformance-slow` is a pre-release pass; run it locally only when asked.

Benchmarks and per-file targets are in [`README.md`](README.md#tests-and-measurements) and
[`tests/AGENTS.md`](tests/AGENTS.md).
