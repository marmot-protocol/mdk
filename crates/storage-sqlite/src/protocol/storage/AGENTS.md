# AGENTS.md - crates/storage-sqlite/src/protocol/storage

Map for Marmot engine-side SQLite tables (the `cgka_traits` storage traits). App projections live under
`src/app/`; see [`../../../AGENTS.md`](../../../AGENTS.md).

## Modules

| Module | Owns |
| --- | --- |
| `mod.rs` | Module wiring and shared helpers. |
| `groups.rs` | `GroupStorage`: group CRUD, listing, cascade delete; delegates route rows to `transport_routes.rs`. `put_group_with_roster` writes a record and its committed roster in one transaction, `put_group_keeping_roster` the record alone; the inherent `put_group` is a `test-support` fixture that writes the record alone. Also owns `cgka_group_high_water_tips` (migration `0282`, `ON DELETE CASCADE`), the monotone `high_water_tip_epoch` that no snapshot holds, so a rewind never lowers it, `cgka_group_other_account_activity` (migration `0270`, `ON DELETE CASCADE` on `cgka_groups`), tracking the highest authenticated non-self-account activity epoch per group for sibling recovery corroboration without moving `GroupWriteGeneration`, and `cgka_group_local_mutations` (migration `0271`, `ON DELETE CASCADE` on `cgka_groups`), persisting a durable `authored_group_mutation` boolean flag (seeded `true` for pre-upgrade groups, cleared only on fresh create/join/explicit-rejoin) so sibling recovery auto-install fails closed whenever a copy has authored any non-`SelfUpdate` mutation or has unknown pre-upgrade history. |
| `reinit_lineage.rs` | Authenticated non-device `ReInit` lineage (`cgka_group_reinit_lineage`, migration `0248`): stores acyclic `predecessor_group_id -> successor_group_id` edges verified by OpenMLS + resumption PSK + `0x8010`. Outside every snapshot; rows survive `delete_group`, terminal `delete_local_group_data`, and forgetting a successor (`forget_group_local(G_new)`), acting as the durable `ReInit` anti-rollback guard (matching `cgka_disband_tombstones`), and are removed only by `forget_group_local(G_old)`. |
| `committed_rosters.rs` | `CommittedRosterStorage`: each group's committed roster, its distinct member account ids, at a revision drawn from one account-wide counter that is never reset, so a group forgotten or deleted and joined again never reuses one (mdk#3273). A read takes the revision and the members from one snapshot. A write changes only the member rows that differ and takes a new revision only when the members change. Each write is its own savepoint, so one refused inside a caller's transaction leaves no rows. Outside every snapshot, so a rewind keeps it; group deletion drops it. |
| `transport_routes.rs` | Durable transport-route index rows (routing id → group id + observing epoch) seeded at session open (mdk#1161). |
| `account_device_history_key.rs` | `AccountDeviceHistoryKeyStorage`: this device's HPKE history key pair (mdk#2628 4.1). |
| `account_device_signer.rs` | Marmot identity to MLS signing-key binding. |
| `device_group_welcome.rs` | `DeviceGroupWelcomeStorage`: the device-group Welcome a confirmed link expects (sender key, deadline). |
| `messages.rs` | `MessageStorage`: message rows (storage format 2 columns), deferred-message metadata, format promotion. |
| `snapshots.rs`, `snapshots/` | Snapshot capture, rollback, listing, release, checkpoints, replay fingerprints; see its local `AGENTS.md`. |
| `outbound.rs` | `OutboundIntentStorage` / `OutboundFanoutStorage`: durable queued outbound intents and fanouts. |
| `welcomes.rs` | Pending Welcome put/list/take. |
| `member_validation_cache.rs` | `MemberValidationCacheStorage`. |
| `convergence_passes.rs` | `ConvergencePassStorage`: durable bounded convergence passes. |
| `deferred_peel_generations.rs` | `DeferredPeelGenerationStorage`: deferred-peel generation barriers. |
| `leave_requests.rs`, `disband_requests.rs` | Durable leave and disband requests (plus disband candidates/tombstones). |
| `maintenance.rs` | `MaintenanceStorage`: maintenance and publication-recovery records. A KeyPackage lifecycle read reuses the last decoded value while the row holds the same bytes. |
| `commit_refusals.rs` | The relays that refused this device's confirmed commits (mdk#2333, migration 0207): one record per commit, merged before its fanout is deleted and kept, acknowledged, until then. Session-only inherent methods, not a storage trait. Outside every snapshot; rows go with the group's `cgka_groups` row and outlive an active chat wipe. |
| `welcome_delivery_ledger.rs` | The sender's record of each outbound Welcome's delivery (mdk#1706, migration 0225): one record per Welcome: its invite and its attempt counts, never its state; a pass's counts are saved with its retry record in one transaction (`put_transport_fanout_with_welcome_delivery`), and an invite's new records are inserted together, all of them or none (`insert_missing_welcome_delivery_records`). Session-only inherent methods, not a storage trait. Outside every snapshot; rows go with the group's `cgka_groups` row. |
| `private_key_packages.rs` | `PrivateKeyPackageStorage`: one issuer record per private KeyPackage handed to a sibling (mdk#2628 item 3.4b); the key itself stays in the OpenMLS bundle store. |
| `record_codec.rs` | Additive version-prefixed binary codecs (`MDKGR` v1 for `cgka_groups` and `MDKS` v3 snapshots, `MDKTF` v1 for `cgka_transport_fanout`) with transparent legacy JSON fallback and fail-closed version/bounds validation. Completed Welcome fanouts compact to metadata-only (and strip dead `rewrap_material`) only once all targets are terminal, `required_acks` is met, `cgka_messages.state == Processed`, and no `cgka_outbound_fanout` row still references the Welcome in `pending_post_confirmation_welcomes`. |
| `roster_tag_keys.rs` | `RosterTagKeyStorage`: each tag signature key a device-group roster this device held listed, in a device entry or a `removed` record, by group and slot (mdk#2761). A renewal (mdk#3679) moves a slot's sighting times in one statement and never its order; holding a slot as removed (marmot#520) marks its unexpired keys, unless one is already held, and moves neither. Outside every snapshot, so a rewind keeps them; group deletion drops them. |
| `sibling_adds.rs` | `SiblingAddStorage`: each sibling slot one of this device's own confirmed Commits added to a group, until the app owes it that group's history (mdk#2628 D76). Outside every snapshot, so a rewind keeps them; group deletion drops them. |
| `sibling_recovery_grants.rs` | `SiblingRecoveryGrantStorage`: durable requester-side active `kind 479` sibling recovery grant per `group_id` (`cgka_sibling_recovery_grants`, migration 0278, `marmot#574`, `mdk#5252`), including cancellation marks, Commit-first coverage, probe baseline, and carried-forward superseded public pairs. Outside every snapshot; group deletion cascades. |
| `group_recovery.rs` | Bounded authenticated recovery jobs in `cgka_group_rejoin`, including exact outbound artifacts and retry evidence. |

## Rules

- Keep tests beside the module they exercise.
- Prove that a write joins or owns its transaction by behavior, never by reading source: hold the write lock on a
  second connection (`write_contention::SharedDatabase` in `mod.rs`) or inject a trigger failure, and match the
  injected error's text. `StorageError::Backend(_)` alone also matches the error a nested `BEGIN` raises.
- Message rows follow storage format 2 (`docs/marmot-architecture/storage-format-v2.md`): scalar columns, `payload`,
  and `deferred_peel` are authoritative and `record` is `NULL`; legacy format-1 rows stay readable and promote
  atomically on mutation. Other Marmot records (for example groups) are serialized `record` blobs so trait shapes can
  evolve through Rust migrations.
- `openmls_content` / `openmls_epoch` are derived from `payload` in `put_message_on_connection`, the one write path
  for message rows; never write them anywhere else. Filtered listings may only *leave out* rows they classify, and
  must return pending (`-1`) and unclassified (`4`) rows.
- Select state-filtered message rows by id from a covering index, then read them by id in id order
  (`state_filtered_message_sql`). A plain `ORDER BY insert_order` lets SQLite walk the whole group to skip a sort.
- Preserve insertion order where replay depends on deterministic ordering.
- Group delete must remove group-scoped OpenMLS rows too.
