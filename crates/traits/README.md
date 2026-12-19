# cgka-traits

The shared trait surface and cross-boundary value types for the CGKA stack. Anything that crosses a crate boundary
between engine, peeler, transport adapter, storage, and caller imports from here (`cgka_traits::...`).

## What lives in here

- `CgkaEngine` — the synchronous engine trait; calls return directly without an async runtime.
- `TransportPeeler` — synchronous group-message crypto boundary: `prepare_group_message`, `peel_group_message`,
  `wrap_group_message`, plus `wrap_group_message_with_metadata` (defaults to the plain wrap).
- `InboxSealer` — async account-inbox boundary the session owns, over the account signer: `unseal`, `seal_welcome`,
  `seal_group_recovery` and `sealed_welcome_len`. The engine never calls it; it hands out `OutboundWelcome`s and the
  session binds the `SealedWelcome`s back.
- `TransportAdapter` — account-aware network boundary for activation, subscription refresh, publish receipts, and
  inbound deliveries.
- `InvitationAdmission` — the installed local copy's original validated invitation generation and exact local Welcome
  association, or founding origin. `GroupStorage::invitation_admission` and `put_invitation_admission` are required
  backend methods; creation/join writes join the native transaction. Legacy copies remain unidentified. This local
  source association is not the shared generation seed and never comes from the group's latest epoch.
- `StorageProvider` and the Marmot storage traits it aggregates (groups, messages, outbound intents and fanouts,
  leave/disband requests and tombstones, Welcomes, capabilities, convergence policy and passes, deferred-peel
  generations, member-validation cache, account-device signer, KeyPackage bundles, maintenance) — plus an accessor for
  the underlying OpenMLS storage provider. `MessageStorage::get_messages` reads a batch by id,
  omitting missing rows; `OutboundFanoutStorage::outbound_fanouts_for_app_event` finds retained carriers
  by application event id. `MaintenanceStorage::transport_fanouts_by_ids` reads only requested transport retry
  records. All three have defaults for existing backends.
- `EpochState`, `WelcomeState`, `IngestOutcome`, `StaleReason`, `EngineError` — the typed state-machine and error
  vocabulary.
- `MessageRecord`, `MessageState`, `StoredMessagePayload` — durable message state plus the typed envelope that
  distinguishes raw transport bytes, delivery-aware outbound Welcomes, and peeled OpenMLS wire bytes.
- Cross-boundary value types: `TransportMessage`, `TransportEnvelope`, `TransportAccountActivation`,
  `TransportPublishRequest`, `TransportDelivery`, `PeeledMessage`, `EncryptedPayload`, `SendIntent`, `SendResult`,
  `AutoPublish`, `GroupEvent`, `PendingStateRef`, `MessageId`, `GroupId`, `MemberId`, `EpochId`, `Group`, `Member`.
  `GroupEvent` separates renderable account activity from device-local termination,
  restoration and leaf-destination cleanup. Consumers must not reconstruct these
  effects from newer engine state. `GroupMemberLeaf` names account and leaf index.
- App-component value types: `AppComponentSet`, `AppComponentData`, and typed component states (`NostrRoutingV1`,
  `GroupProfileV1`, `GroupLifecycleV1`, `GroupAvatarUrlV1`, `GroupBlossomImageV1`, frozen `BlobStoreEndpointV1` /
  `EncryptedMediaPolicyV1`, current `BlobStoreEndpointV2` / `EncryptedMediaPolicyV2`), plus the public-IP / loopback
  host classifiers used by the dial-safety rules.
- `MarmotAppEvent` — the typed application-message event — and the poll (NIP-88 profile) and group-report
  interpretations carried in app messages.
- Capability negotiation types: `Capability`, `Feature`, `RequirementLevel`, `CapabilityRequirement`,
  `GroupCapabilities`, `FeatureStatus`.
- `GroupContextSnapshot` — the cross-boundary group-context view.
- Durable convergence-pass and maintenance/publication-recovery records.
- The retired agent text stream component (`0x8006`): its state codec (`AgentTextStreamQuicPolicyV1`), role bits,
  role features and capabilities, kept only so groups that already carry it keep working.

The rustdoc on each trait in `src/` is the reference for method responsibilities: legal states, which errors fire, and
ordering guarantees.

## Key contracts

**Group envelope preparation.** Call `prepare_group_message` once per ingest, then pass its
`PreparedGroupMessage` to `peel_group_message` for each candidate context. Custom peelers move
context-independent validation and decoding into preparation; peeling performs only key-dependent work.
Raw transports can use the default preparation, which borrows the original payload. Wrappers must
delegate preparation to the same inner peeler that decrypts the prepared content.

**Historical-context caching.** `StorageProvider::past_peel_context_generation` optionally enables
cross-input reuse of retained exporter contexts. Its generation must track live MLS writes, rollbacks,
snapshot replacement and pruning, including external writers. The default `None` disables reuse;
backends that track only live MLS writes must leave this hook disabled. Opting in also requires exclusive
writer transactions and atomic group savepoints, so a context's source cannot change during capture.
Mutation generations must advance under the acquired writer boundary, never before a writer blocks on it.
No cache is persisted.

**Committed-state observations.** `StorageProvider::after_commit` lets a backend release best-effort observers only
after the owning outer transaction commits, discarding them when a transaction or savepoint rolls back. SQLite
supports it. The default drops observations, so an alternate backend or wrapper that has not implemented the complete
boundary omits positive stored-message audit rows; other forensic observations remain available. Missing audit rows
never prove that a mutation did not happen.

**Current-membership sibling departures.** `Group.self_removed_sibling_slots` records authenticated sibling
SelfRemoves applied by this local copy. Storage and snapshots preserve it; an empty set is omitted from JSON, and
older records read as empty. Selected leaf return clears the corresponding slot, and fresh Welcome admission starts a
new membership without prior holds. This is local metadata, not a replicated invitation choice or another journal.

**Publish-before-apply.** `AutoPublish` follows the same contract as explicit group evolution: callers publish the
message, then confirm or fail the attached `PendingStateRef`.

**Publish receipts.** `TransportEndpointReceipt` carries optional typed ACK detail in `ack_kind`. Rust callers that
construct a receipt must set it, usually to `None` for an injected or reconstructed receipt:

```rust
TransportEndpointReceipt {
    endpoint,
    accepted_at: None,
    ack_kind: None,
}
```

`Some(Affirmative)` means an affirmative endpoint ACK was observed without a typed duplicate marker; `Some(Duplicate)`
means the endpoint reported an already-held exact event; `None` means the detail was unavailable, not that the event
was new. Serialized receipts without `ack_kind` decode as `None`, and `None` is omitted when serializing. `ack_kind`
does not change publish quorum decisions.

## Run the tests

```sh
cargo test -p cgka-traits
cargo bench -p cgka-traits --bench stored_message_codec
```

`tests/snapshots.rs` compares serialized JSON with fixtures in `tests/snapshots/` and inline strings.
For deliberate format changes, update the affected expectations and review the diff.

## Stability

Versioned with the workspace; no public consumers outside it. Snapshot tests catch accidental drift; deliberate drift
is a normal trait-evolution change for now.

Agent-facing scope and file map: [`AGENTS.md`](AGENTS.md).
