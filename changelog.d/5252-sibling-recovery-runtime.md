### Breaking changes

- `marmot-app`: `GroupRecoveryStatus` gains `sibling_recovery: Option<SiblingChatRecoveryStatus>` (defaulting to `None` in JSON and omitted when absent). Rust code constructing `GroupRecoveryStatus` or pattern-matching all of its fields must account for the new field (`#5252`).
- `storage-sqlite`: `OwedHistoryDelivery` gains `from_epoch: Option<u64>` and `from_timestamp: Option<u64>` for scoped delta history deliveries (`#5252`).

### Added

- `marmot-app`, `marmot-session`, `storage-sqlite`, and `marmot-forensics`: Phase 1 trusted device-group sibling chat healing (`KIND_SIBLING_RECOVERY = 479`), including `MarmotAppRuntime::request_sibling_chat_resync`, `SiblingChatRecoveryStatus` on `GroupRecoveryStatus`, `Probe` -> settle window -> single-winner self-signed `Grant` -> atomic `RecoverMembers` Commit -> `RecoveryWelcome` (with Policy A `SiblingWelcomeV4` Blossom ratchet-tree upload/fetch and hybrid auto-install vs `confirm_group_rejoin`), `Unrecoverable` fast-path with `#2672` NIP-59 fallback, scoped delta `KIND_HISTORY_DELIVERY` catch-up on heal confirmation, fork-local `sibling_recovery_fork_undelivered` marking for confirmed-missing own messages (excluded from future history exports), durable crash/restart recovery state, and privacy-safe v5 `sibling_recovery_changed` audit events (`#5252`).
