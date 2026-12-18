### Breaking changes

- **Protocol types (`cgka-traits`, `cgka-engine`)**: Added `GroupReInitLineage.reinit_welcome_verified: bool` (`#[serde(default)]`) populated only on authenticated Epoch-1 `ReInit` and verified `kind 461` sibling Welcomes (`Part of #3976`).
- **SQLite schema & app storage (`storage-sqlite`)**: Added migration `0250_account_groups_reinitialized` (`account_groups.reinitialized` with historical backfill and push table retirement) and added required field `reinitialized: bool` to `StoredAccountGroup` and `ConversationAccountSnapshot` (`Part of #3976`).
- **App lifecycle (`marmot-app`)**: Added `AppGroupRecord.reinitialized: bool`, `AppGroupLifecycleState::Reinitialized` (removing the prior `Disbanded` fallback for `cgka_traits::GroupLifecycleState::Reinitialized`), and corresponding UniFFI (`AppGroupRecordFfi.reinitialized`, `GroupLifecycleStateFfi::Reinitialized`) and C ABI (`MarmotAppGroupRecord.reinitialized`, `MarmotGroupLifecycleState::Reinitialized`) types (`Part of #3976`).

### Added

- **Automatic push rotation & linked-sibling `ReInit` auto-accept (`marmot-app`)**: Retired push registration queues, gossip state, and per-group token rows on reinitialized predecessors while scheduling fresh `SignedRecord` shares for verified `ReInit` successors, and automatically cleared `pending_confirmation` for verified `ReInit` Welcomes on already accepted, un-declined, non-deleted predecessors (`Part of #3976`).
- **`wn-cli`**: Reported `reinitialized` state and boolean flag in group disband status JSON (`Part of #3976`).
