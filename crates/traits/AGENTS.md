# AGENTS.md - crates/traits

Agent map for the shared trait and type crate.

## Scope

Values and traits that cross crate boundaries (engine, peeler, transport adapter, storage, callers). The human list of
what lives here is in [`README.md`](README.md#what-lives-in-here).

- Do not depend on engine internals, storage implementations, Nostr libraries, or OpenMLS concrete engine types.
  OpenMLS appears only where the storage aggregate needs the OpenMLS storage trait bound (`openmls_traits`).
- Keep `cgka_traits::app_components::*` paths stable: `app_components/mod.rs` re-exports every submodule.
- Cross-boundary types must keep their JSON fixtures and inline expectations current; error `Display` must not leak ids or pubkeys.

## Key files

| Path | Owns |
| --- | --- |
| `src/engine.rs` | Public engine trait, send/create requests, outputs, group events. |
| `src/storage.rs` | Storage traits, the `StorageProvider` aggregate (`type Mls` / `mls_storage()`, and `mls_storage_failure()`, which tells a failed OpenMLS read from a stored value that did not decode), and the snapshot/rollback contract. `CommittedRosterStorage` holds each group's committed roster; `GroupStorage`'s two record writes say whether a write moves it (mdk#3273). |
| `src/engine_state.rs` | Epoch and welcome state machines. |
| `src/welcome.rs` | `PendingWelcome` pending-welcome persistence record; `SiblingWelcomeJoin`, what joining from a sibling Welcome came to: settled, or held while this device still holds the chat. |
| `src/sibling_recovery.rs` | `KIND_SIBLING_RECOVERY` (479) `marmot#574` v1 wire constants, canonical QUIC-varint `sibling_recovery_grant_tbs`, and shared cross-crate domain types (`SiblingRecoveryProbeTip`, `SiblingRecoveryIneligibleReason`, `SiblingRecoveryProbeEvaluation`, `SiblingRecoveryStageOutcome`, `ExpectedSiblingRecoveryGrant`, `SiblingRecoveryJoinOutcome`) for sibling device-group healing (`mdk#5252`). |
| `src/error.rs` | `EngineError` and `PeelerError` — the engine/peeler error vocabulary. |
| `src/types.rs` | Core id newtypes (`GroupId`/`MemberId`/`MessageId`), `EpochId`, and the `Backend` enum. |
| `src/group.rs` | `Group` and `Member` storage records. |
| `src/message.rs` | `MessageRecord`, `MessageState`, and the `StoredMessagePayload` envelope. |
| `src/peeler.rs` | The synchronous group-message `TransportPeeler` and the async account-inbox `InboxSealer` (wasm32 builds drop the `Send` bound). |
| `src/transport.rs` | Transport-facing message envelope types. |
| `src/transport_adapter.rs` | Account-aware adapter trait, publish targets, delivery metadata. |
| `src/ingest.rs` | Peeled-message content and ingest outcomes. |
| `src/app_components/mod.rs` | Shared component ids, schema-name strings, length limits, `AppComponentData`, `AppComponentSet`; re-exports everything so `cgka_traits::app_components::*` paths are unchanged. |
| `src/app_components/codec.rs` | QUIC-varint / var-bytes primitives and the `ComponentsList` encoder. |
| `src/app_components/host_safety.rs` | Canonical public-IP / loopback host classifiers shared by app-component URL policy and media SSRF guards. |
| `src/app_components/routing.rs` | `NostrRoutingV1` state and codec; the relay URL profile check and the sibling Welcome relay-list rule (`valid_sibling_welcome_relays`), which both the sender's Add and the receiver's admission apply. |
| `src/app_components/profile.rs` | `GroupProfileV1` state and codec. |
| `src/app_components/blossom_image.rs` | `GroupBlossomImageV1` state, codec, and Marmot media-type canonicalization. |
| `src/app_components/encrypted_media.rs` | Frozen `EncryptedMediaPolicyV1` / `BlobStoreEndpointV1` state, codec, and endpoint-URL validation. |
| `src/app_components/encrypted_media_v2.rs` | Current `marmot.group.encrypted-media.v2` state and codec. |
| `src/app_components/device_roster.rs` | `DeviceRosterV1` (`marmot.account.device-roster.v1`) state: the leaf tag key, devices with their tag signature keys, rejected slots (a removed device's keeps its key), and multi-suite slot helpers (`SUITE_SLOT_DERIVATION_DOMAIN`, `derive_suite_slot`, `derive_suite_slot_hex`, `parse_canonical_slot_id`); its diff-style `DeviceRosterUpdateV1` operations, codec and `apply`. Adopted format; every build may advertise it, and `marmot-app` lists it unless the host turns device groups off. |
| `src/app_components/device_tag.rs` | `marmot.member.device-tag.v1` (0x800f) wire structures (`DeviceTagV1`, the sealed `DeviceTagContentV1`, the signed content) with exact decoding, and `DeviceTagClaim`. Sealing, signing and reading need the MLS crypto provider and live in `cgka_engine::device_tag`. |
| `src/app_components/lifecycle.rs` | `GroupLifecycleV1` (`marmot.group.lifecycle.v1`) authenticated terminal lifecycle state. |
| `src/app_components/leaf_instance.rs` | `LeafInstanceV1` (`marmot.member.leaf-instance.v1` / `0x8013`) 32-byte non-zero per-membership instance identifier codec. |
| `src/app_components/group_reinit.rs` | `GroupReInitOriginV1`, `ReInitLeafProofV1`, and `ReInitLeafProofContentV1` (`marmot.group.reinit.v1` / `0x8010`) canonical codecs and lifetime constants. |
| `src/app_components/account_identity_proof_v3.rs` | Hybrid PQ `marmot.member.account-identity-proof.v3` (`0x8011`) fixed-width `3,836`-byte proof (`AccountIdentityProofV3`), `MarmotAuthorizationProof`, and `AccountIdentityProofV3TBS` canonical codecs and constants. |
| `src/app_components/tests.rs` | Byte-level component codec unit tests. |
| `src/app_components/avatar_url.rs` | `GroupAvatarUrlV1` state, codec, wire URL validation, and contact-safety helper. |
| `src/app_event.rs` | Typed `MarmotAppEvent` application-message event and sender-validation errors. |
| `src/capabilities.rs` | Capability/feature negotiation types and requirement levels. |
| `src/group_context.rs` | `GroupContextSnapshot` group-context view. |
| `src/agent_events.rs` | Agent items (kind 1201) and answers and controls (kind 1202): tag names, the 64 KB limit, the parsers MDK interprets (version, state, type, `seq`, `settles`, agent, action), an item's NIP-22 thread tags, and the alert rule with the agent's silent thread comments. Every other tag passes through unread. |
| `src/agent_text_stream.rs` | The retired agent text stream component (`0x8006`): state codec, validation, role bits, features and capabilities, kept so existing groups that require it keep working. |
| `src/convergence_pass.rs` | Durable state for one bounded convergence pass. |
| `src/maintenance.rs` | Durable maintenance and publication-recovery value types. |
| `src/polls.rs` | Bounded Marmot profile of NIP-88 polls carried in MLS app messages. |
| `src/push_notifications.rs` | `marmot-push-v2` constants (`0xf2e3`, `PUSH_ENCRYPTED_TOKEN_V2_LEN`, `PUSH_V2_KEM_ID`), canonical `PushSignedRecordV2` / `record_digest_v2` / `SignWithLabel` preimage codec, and `(group_id, member_id)`-salted `push_token_fingerprint_v1` / local / removal-fallback fingerprint derivations. |
| `src/ratchet_tree_reference.rs` | `RatchetTreeReference` / `RatchetTreeLocator`, `0xf2e1` capability marker (`RATCHET_TREE_REFERENCE_FEATURE`), exporter/AEAD constants, and canonical `blossom-v1` URL matching (`marmot-protocol/mdk#3516`). |
| `src/threads.rs` | Marmot profile of NIP-22 thread messages: which kind-1111 events are comments, and the tags naming a thread's parent and root. |
| `src/reporting.rs` | Typed group reports, dismissal labels, and admin deletion. |
| `tests/snapshots.rs` | JSON shape checks for cross-boundary types. |
| `tests/error_display.rs` | Asserts `EngineError`/`PeelerError` `Display` output leaks no group/member ids or pubkeys. |
| `tests/host_safety_public.rs` | Public host-safety classifier surface (`reject_non_public_ip` and friends). |
| `benches/stored_message_codec.rs` | `StoredMessagePayload` codec benchmark. |

## Verification

```sh
cargo test -p cgka-traits
```

For deliberate JSON changes, update the affected files in `tests/snapshots/` or inline strings in `tests/snapshots.rs`.
Review the diff and run `cargo test -p cgka-traits --test snapshots`.
