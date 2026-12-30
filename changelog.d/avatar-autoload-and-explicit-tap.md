### Breaking changes

- Added account-database schema migration `0272_explicit_avatar_approvals` (`approved_avatar_owners`, `avatar_acquisition.explicit_request`, `avatar_acquisition.user_approved`, `avatar_acquisition.restricted_refusal`, `cgka_committed_roster_members_member_idx`, `chat_presentation_members_member_idx`, `avatar_approved_owner_blocked` trigger, and one-time requeue of `Blocked` `RemoteImage` rows), advancing schema version to 272; older binaries refuse upgraded account databases with `UnsupportedSchemaVersion`.
- `storage_sqlite::AvatarWorkFilter` gains `acquire_public_avatars: bool` and `followed_accounts: HashSet<String>`; callers constructing struct literals must set the new fields (or use `..AvatarWorkFilter::default()`).

### Added

- `MarmotAppRuntime::request_explicit_avatar_assets`, `Marmot::request_explicit_avatar_assets` (UniFFI), and `marmot_request_explicit_avatar_assets` (C ABI): explicit user-tap avatar loading for up to 16 opaque targets that bypasses `HeldForPolicy` for the tapped fetch, queues durable acquisition into MDK's avatar cache, and persists per-account approval (`approved_avatar_owners` and `user_approved`) so future views and profile updates for that person load automatically under `AllMembers` without tapping again. Later periodic refreshes still honor `Restricted`/network rules and `TrustedOnly`, and blocked accounts (`HeldForBlockedAccount`) and `disable_public_avatar_acquisition` remain strictly enforced.

### Changed

- Under the default automatic fetch policy (`AllMembers` + `TrustedServersOnly`), `RemoteImage` profile avatars now automatically load from arbitrary HTTPS hosts (subject to dial safety) for accepted groups and DMs, members of any accepted chat (including 3+ member groups via committed rosters), locally cached Nostr follows (`kind:3`), and previously tapped avatar owners (`approved_avatar_owners`). Pending or ended chats from unfollowed strangers outside accepted chats remain gated to deployment-trusted origins (`HeldForPolicy` otherwise), `TrustedOnly` sender audience and `Restricted`/network rules remain enforced for automatic fetches, and encrypted attachment host policy remains `TrustedServersOnly`.
