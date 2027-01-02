### Breaking changes

- Account schema migration `0281_history_delivery_send_binding` advances the account database schema version from `280` to `281` (adding `owed_at` and `owed_revision` to `history_delivery_sends`, backfilling existing rows, and issuing a conservative one-time requeue for any pre-upgrade sent row still holding an unbindable older receipt — including same-second replacements, backward clock skew, and pre-upgrade replacements — so a zero-ack terminal failure cannot drop the delivery); older builds supporting only schema versions through `280` refuse to open upgraded account databases (`#5232`).
- Replaced `SqliteAppStorage::owe_history_delivery_again` with `owe_history_delivery_again_if_unexpired` and `SqliteAppStorage::expire_history_deliveries` with `expire_history_deliveries_keeping_sends` / `expire_history_deliveries_preserving_all_sends` (`#5232`).

### Added

- Added migration `0281_history_delivery_send_binding` (`owed_at`, `owed_revision` on `history_delivery_sends`) and `SqliteAppStorage::record_history_delivery_send_for_owed` so stale send mappings cannot mutate or match newer replacement owed rows (`#5232`).
- Added `SqliteAppStorage::expire_history_deliveries_keeping_sends`, `expire_history_deliveries_preserving_all_sends`, `owe_history_delivery_again_if_unexpired`, `history_delivery_send_destination`, `history_delivery_send_owed_row`, and `has_history_delivery_sends` for durable retention handoff and post-link sender-work tracking (`#5232`).
