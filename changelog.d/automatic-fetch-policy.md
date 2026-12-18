### Breaking changes

- `MarmotAttachmentTransferStatus` in the C ABI gains `has_policy_block_reason` and `policy_block_reason` fields (changing the struct layout; rebuild C/Swift callers against the regenerated `marmot.h` and matching library).
- `AvatarAcquisitionState`, `AvatarAcquisitionStateFfi`, and `MarmotAvatarAcquisitionState` gain the `HeldForPolicy` variant (exhaustive `switch` / `when` matches in Swift, Kotlin, and C must handle it).
- Public Rust structs `AttachmentTransferStatus` (`policy_block_reason`) and `AttachmentTransferFrame` (`row_senders`) gain new fields.
- `NativeAutomatic` mode now enforces the durable `AutomaticFetchPolicy` matrix instead of downloading every received attachment unconditionally; defaults are `images = Always`, `audio = Always`, `videos = UnmeteredOnly`, `files = Never`, `remote_avatars = Always`, `sender_audience = AllMembers`, and `host_policy = TrustedServersOnly`.
- Automatic event-preview refreshes in `nostr-directory` now drop both sender-supplied relay hints and author-advertised NIP-65 write relays, querying only configured directory relays and discovery indexers (events hosted only on external author relays now resolve to `Missing`).

### Added

- Durable account-scoped `AutomaticFetchPolicy` (`images`, `videos`, `audio`, `files`, `remote_avatars`, `sender_audience`, `host_policy`) persisted in SQLite with UniFFI and C ABI parity (`automatic_fetch_policy`, `set_automatic_fetch_policy`, `begin_network_class_update`, `set_runtime_network_class`, `trusted_fetch_senders`, `set_trusted_fetch_sender`, `clear_trusted_fetch_senders`).
- Runtime-only `RuntimeNetworkClass` (`Unknown`, `Offline`, `Metered`, `Unmetered`, `Restricted` for OS Lockdown Mode) with race-free single-use generation fencing and cancellation-safe in-flight lease revocation on policy, trust, or network tightening.
- Typed `PolicyBlockReason` (`NetworkOrCategory`, `UntrustedSender`, `UntrustedHost`, `SizeLimit`, `Disabled`) on `AttachmentTransferStatus` when `state` is `PolicyBlocked` or `Paused` by automatic fetch policy, and `AvatarAcquisitionState::HeldForPolicy` for policy-held `RemoteImage` avatars across requests, snapshots, and subscriptions.

### Changed

- Automatic attachment fetches now default to `TrustedServersOnly`, dialing only `MarmotDeployment::new_group_media_endpoints` by hash (and enforcing the same trusted origins on HTTP redirects); sender-chosen `imeta` locators and non-deployment group endpoints are contacted only on explicit user tap (which tries deployment endpoints, then group fallback endpoints, then sender `imeta` locators) or when opted into `AllowSenderLocators`. Automatic fetches whose blob is missing on trusted deployment endpoints while valid untrusted locators exist now stop with `PolicyBlocked(UntrustedHost)` instead of retrying.
- `RemoteImage` peer/member avatars are now gated by `AutomaticFetchPolicy` (auto-fetching only when the host is deployment-trusted — including across HTTP redirects — or the owner is in `trusted_fetch_senders` or own account, and reporting `HeldForPolicy` otherwise without disturbing cached refresh schedules), while `EncryptedGroupImage` avatars remain unaffected.
- `set_attachment_automatic_permission` and `begin_attachment_permission_update` are kept as deprecated compatibility shims for host-managed category masks while `sender_audience` and `host_policy` remain enforced on top.
