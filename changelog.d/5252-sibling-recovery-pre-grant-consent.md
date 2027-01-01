### Breaking changes

- `marmot-app`: Added `AwaitingGrantConfirmation` and `Cancelled` variants to `SiblingChatRecoveryState` for pre-grant consent and explicit recovery cancellation (`marmot#574`; UniFFI/C ABI/CLI command exposure follows in Wave 3) (`#5252`).
- `marmot-forensics`: Added `SiblingRecoveryStage::{AwaitingGrantConfirmation, GrantCancelled, GrantSuperseded}` and `SiblingRecoveryReason::{OfferNotAhead, BaselineChanged, SupersessionConfirmationRequired, CorroborationLost, Undeliverable}` to the v5 audit catalog (`schema/audit-log-event.v5.schema.json`) (`#5252`).
- `cgka-traits`: Added `probe_baseline_broken: bool` to `SiblingRecoveryGrantOptions` (`#5252`).
- `storage-sqlite`: Added SQLite migration `0279_sibling_recovery_pre_grant_consent`, extended `SiblingRecoveryEpisodePhase` (`AwaitingGrantConfirmation`, `Cancelled`) and `SiblingRecoveryEpisodeRecord` with probe-time baseline fields (`probe_baseline_intact`, `probe_own_send_count`, `probe_has_local_changes`, `pending_grant_candidate_json`), and updated `SqliteAppStorage::device_group_work_owed(&self, now_secs: u64)` to accept the caller's current unix timestamp (`#5252`).

### Added

- `marmot-app`: Added `confirm_sibling_chat_resync` and `cancel_sibling_chat_resync` on `MarmotAppRuntime` and `AppClient` to explicitly confirm pending pre-grant offers (including timeout supersession of retained-signer grants) or cancel active recovery episodes while retaining private KeyPackages/signers per `marmot#574` (`#5252`).
- `cgka-engine` and `marmot-session`: Added `resume_sibling_recovery_grant`, `clear_sibling_recovery_matching_welcome_observed`, and `sibling_recovery_usable_copy_is_clean` across `Engine`, `AccountDeviceSession`, and `AccountDeviceRuntime` (`#5252`).

### Fixed

- `marmot-app`, `cgka-engine`, `marmot-session`, and `storage-sqlite`: Enforced pre-grant consent and full probe-time durable baseline tracking (including invalidation on same-epoch local chat sends and local group mutations) before signing or sending `kind 479` `grant` messages, never resetting the baseline on grant signing or restart (`#5252`).
- `cgka-engine` and `marmot-app`: Verified durable device-group carrier state on reopen and confirmation so withdrawn `kind 479` rejoin offers cannot be surfaced or confirmed after restart while preserving `active_grant` and private keys for valid resends (`#5252`).
- `cgka-engine` and `marmot-app`: Made grant signing crash-resumable across restarts between the engine's active-grant transaction and `marmot-app`'s `Granted` episode write without minting duplicate KeyPackages (`#5252`).
- `marmot-app`: Reconciled terminal coordinator commit invalidation (`TerminallyInvalidated`) independently of `delta_history_queued` so post-confirmation branch loss still waives coordinator cooldown (`#5252`).
- `cgka-engine` and `marmot-app`: Cleared stale `matching_welcome_observed` on terminal external ratchet-tree blob failures when no other viable delivery survives, unblocking manual supersession and NIP-59 fallback while preserving `active_grant` for valid resends (`#5252`).
- `storage-sqlite`: Excluded expired unsent `Granted` sibling-recovery staging rows (`grant_sent = 0` past `grant_expires_at`) from `device_group_work_owed` to eliminate repeated 15-second worker wakeups while retaining rows for late delivery (`#5252`).
- `marmot-session`: Checked adapter-admitted endpoints via `limits.publish_endpoints(target)` on both live staging and restarted `frozen_fanout` sibling-recovery delivery checks so all-excluded device-group routes fail closed before publishing (`#5252`).
