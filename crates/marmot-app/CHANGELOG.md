# Changelog

Unreleased entries wait as fragment files in `changelog.d/` until a release folds them in here.

## 0.25.0 - 2026-12-27

### Breaking changes

- `RuntimePerformanceOperation` gains `ConversationPresentationIdentityHydration` and `ConversationPresentationRemaining` for conversation presentation phase latency diagnostics; exhaustive Rust matches on `RuntimePerformanceOperation` must add these two arms (`#1967`).
- `send_message_draft` and `submit_message_draft` now require each prepared attachment reference's `plaintext_sha256` to match the selected draft revision's stored bytes (in addition to filename, media type, and order), returning `InvalidMessageDraft` and leaving the draft intact on mismatch (#2430). Hosts that transcode a draft attachment before uploading must save the final upload bytes as a new draft revision before uploading.
- `CatchUpAccountsSummary` now includes `catch_up_id: u64`.
- Added `AppGroupEncryptionStatus` (`Unavailable`, `Classical`, `PostQuantum`; default `Unavailable`) and `AppGroupMlsState.encryption_status` (defaulting to `Unavailable` when omitted in JSON) to expose MDK's engine-derived encryption classification for active groups, returning `Unavailable` for terminal records (removed, disbanded, or reinitialized) or missing/unrecognized live MLS ciphersuites (`#4504`).
- `AccountSetupRequest` and `OnboardingOptions` have a new `selected_relays_only` field, and `MarmotAppRuntime::nip46_login` takes it as a new last argument (#4671). `false` keeps the previous behavior.
- `DeviceLinkOp` gains `ReportMismatch` and `ReportPromptMismatch`; exhaustive Rust matches must add them. No public function takes or returns this type.
- `transport_nostr_adapter::network_proxy::nostr_builder` still accepts a proxy snapshot, but now installs it when no process policy is set and fails closed on conflict with an installed policy. Use `set_network_policy` before constructing clients. `ProxyConfig` gains `tor_egress`, and `NetworkPolicy::Required` wraps a `ProxyConfig`. `WN_SOCKS5_TOR` values other than empty, `0` or `1` are now a configuration error instead of silently disabling Tor resolution. Combined SOCKS5 username and password length is capped at 234 UTF-8 bytes to stay within the HTTP SOCKS5 connector's handshake buffer on IPv4 and IPv6.
- Externally coordinated Rust hosts using `MarmotApp::with_relays_and_account_home` or `with_relays_and_account_home_and_config` must handle an error if MDK cannot prepare the installation root at construction. The root for shared storage is no longer resolved at first use.

### Added

- `MarmotAppRuntime::subscribe_notification_events` opts in to `NotificationSubscriptionEvent` (`Notification` and `DrainedThrough { catch_up_id }`) via `recv_event`. Hosts can release push wake locks as soon as their catch-up batch resolves. `subscribe_notifications` keeps delivering notification candidates alone (`#3863`).
- `selected_relays_only` keeps an account's setup, later relay-list and profile edits, and relay repair off the deployment's public indexers. It is saved with the account, and only `MarmotApp::set_account_selected_relays_only` lifts it. Publishing or rotating a restricted account's KeyPackage while its relay lists are not known locally fails with `MissingRelayLists` instead of asking, or publishing, the app's relays. `MarmotApp::account_setup_destinations` previews the relays setup may contact (#4671).
- `submit_tagged_poll` durably admits a poll with a client token and returns its message id before relay publication. The token recovers the same poll after a lost response or restart (`#4831`).
- `report_device_link_mismatch` on the new device and `report_device_link_prompt_mismatch` on the one already signed in, for a user who says that the emoji differ while linking. Both devices then show `CodesDiffer`; after `cancel_device_link` or `decline_device_link` the other device shows only `CancelledElsewhere`.
- `AppError::privacy_safe_kind` is public: a stable name for each error, without ids or text. `wn` reports it for an error it has no code of its own for (#4936).
- Hosts can install an Off/Required network policy before opening a runtime. MDK persists the policy in the installation's shared store with a durable commit, seals proxy credentials there under one per-root key kept in the platform keyring, and every process loads it before constructing clients. An unreadable policy, a missing key or credentials that fail to open fail closed with `AppError::NetworkPolicyUnavailable`; an invalid policy is `AppError::InvalidNetworkPolicy`. With no saved policy, client construction still reads `WN_SOCKS5_*` and fails with `InvalidInput` on invalid values; that failure installs nothing, so a host can save a valid policy and open again without restarting.
- Explicit Tor egress enables Tor RESOLVE for HTTP destinations; MDK validates and pins the returned address. Generic SOCKS5 retains local resolve/vet/pin behavior.
- A bounded, candidate-only Tor connectivity check with typed outcomes.
- Use `nip46_replace` to switch an existing pairing. `Nip46Error::AccountBound` and `ClientKeyInUse` distinguish local conflicts from queue saturation (`Busy`).
- `MarmotAppRuntime::update_user_profile` changes some fields of the account's profile: the caller edits the newest version this device knows. `wn profile update` uses it (#4936).

### Changed

- Default encrypted-media uploads (`blossom_server: None`, across byte, file-backed, draft-attachment, and epoch re-uploads) now preserve usable `blossom-v1` group endpoints in group policy order as primary targets (falling back to usable deployment `new_group_media_endpoints` only if every usable group endpoint fails) and perform a bounded, best-effort mirror of the same ciphertext and ephemeral upload key to a receiver-fetchable deployment server (preferring one also in group endpoints, skipping mirroring when the primary is already in the deployment's receiver-fetchable `.bin` endpoint set, skipping failed mirror servers for remaining attachments in a batch, and staying within a 30-second per-batch mirror budget). Under `AutoFetchHostPolicy::TrustedServersOnly`, automatic fetch requires a server trusted by the receiver's deployment to hold the ciphertext alongside the receiver's category, network, sender, and size rules (`#4626`).
- Deployment media endpoint bases are now validated against V2 encrypted-media URL rules (rejecting queries, fragments, credentials, and overlong URLs) for both uploads (extensionless `/<sha256>` within 2,048 bytes, preserving the 2,176-byte limit for ratchet-tree uploads) and receiver `TrustedServersOnly` `.bin` fetches (passing normalized endpoint lists to receivers), and outbound descriptor URL validation now runs inside both the byte and file upload failover loops so an invalid same-host descriptor fails over to the next candidate server (`#4626`).
- Existing persisted explicit or 900 MiB hard-ceiling size-blocked attachment rows now project as `AttachmentTransferState::Failed` with `policy_block_reason: None` instead of `PolicyBlocked(SizeLimit)` (with no dedicated size failure reason on `Failed`), and exhausted automatic-history size-capped or untrusted-host rows now project as `AttachmentTransferState::RetryExhausted` (`policy_block_reason: None`) instead of `PolicyBlocked(SizeLimit)` or `PolicyBlocked(UntrustedHost)` (`#4661`).
- `PushRegistrationShareOutcome::pending_groups` no longer counts a group whose invitation is unanswered (`#4672`).
- Relay and HTTP clients follow the installed policy without falling back to direct under Required. A process uses one policy: a different valid save returns `SavedForRestart` and takes effect at the next launch. The free save, load and `install_network_policy` refuse while a client or a reset holds the root; the corresponding `MarmotApp` methods are coordinated with `close_storage`. Credentials use a single wrapping key, created only by the first authenticated save on a root that records none and recorded in the same commit as the credentials. A recorded key the process cannot read fails both loads and authenticated saves closed, and is never replaced; `reset_local_root` is the way forward. A key write the platform keyring reports as failed leaves the previous policy in place and can be retried without a reset, including Android `SharedPreferences` commits that fail to reach disk: `marmot-account` depends directly on a pinned Git backport of `android-native-keyring-store` that reports them, so apps pulling MDK through Git resolve it too. `PreparedMarmotRoot::install_network_policy` takes a shared root lease and refuses while a client or reset holds the root exclusively. IPv6 proxy endpoints with a nonzero scope id or flow label are invalid.
- `reset_local_root` deletes the network policy key and wipes local data under one exclusive lease, keeping the directory and stable lock file. It durably marks the root before deleting the key or any file and clears the mark only after the wipe is synced; an interrupted reset blocks opening the root until it is run again. An unreadable shared store (`StoreUnreadable`), a keyring that refuses to delete the key (`RemovalFailed`), a stored key reference MDK did not generate, which is never passed to the keyring (`InvalidKeyReference`), or a resumed reset that can no longer name the key (`RemovalUncertain`) is reported after the wipe finishes, so callers can warn that a key might remain. The reset marker is only created new, and a Windows root that is a symlink or junction is refused rather than followed.
- Opening the shared store no longer tightens an existing installation root to 0700; it creates a missing root owner-only and keeps the database files owner-only.
- `MarmotApp` constructors that take an `AccountHome` fix a relative root to an absolute path when the app opens, as the UniFFI constructor already did, so a later working-directory change cannot move account reads to another installation. `AccountHome::with_absolute_root` does this for hosts that build their own.

### Removed

- MDK no longer imports two files of development builds from before 0.9.0: the app database `accounts/<label>/app.sqlite3` and the plaintext directory cache `app-cache.sqlite3` in the root directory. It also no longer converts the directory records that such builds kept as JSON in the table `user_directory_records`. No release wrote any of these, so upgrading from a release is unaffected. 0.9.12 is now the oldest version that must upgrade directly.

### Fixed

- Batch conversation window identity hydration in `MarmotApp::conversation_window_presentation` using chunked per-store `O(stores * ceil(ids / 900))` profile-summary reads (`Directory::profile_summaries_for_account_ids_with_handles` / `DirectoryProfileSummary`) instead of per-identity directory entry lookups, eliminating `identities x stores` SQL fan-out, discarding unused `extra` profile metadata per chunk to bound peak memory, ensuring corrupt non-profile directory columns (follow tables, relay lists, key-package evidence) no longer fail conversation presentation hydration, and recording privacy-safe phase timing diagnostics (`#1967`).
- Deferred automatic push-registration gossip retries behind account startup drain, catch-up completion, and worker reconnect durable-send handoff so pending push gossip cannot preempt or stall durable local sends (`#2188`).
- A sync no longer tries, fails and warns about encrypted media keys for every group this device has left, such as a declined invite. The remaining warnings now carry a privacy-safe `error_kind` (`#2701`).
- Eliminated remaining account-worker missed wakes across `post_join`, `key_package_catch_up`, and `session_maintenance` by reconciling schedule signals after pre-`select!` admission seams, waking `PostJoin` for joins published through `applied_summary` and ratchet-tree settlement, re-reading maintenance due times after local submissions / retained projection retries / onboarding and relay-list replication transitions, reading the watchdog wall clock before `try_maintenance_due`, keeping fractional-second epoch-gap holds aligned with their rounded wall deadline, and preserving earlier plans on transient due-read errors (`#2923`, `#3265`).
- Kept open-time secondary KeyPackage maintenance behind `marmot-session`'s 5–25 second consumption-replacement jitter when a Welcome consumes the current `0x0020` KeyPackage during startup catch-up, while preserving immediate explicit publication and urgent replacements (`#4462`).
- Kept incomplete own-slot sign-in retries within one hour even at maximum jitter (`50–60` minutes instead of `60–70` minutes) for both scheduled and host-initiated checks (`#4462`).
- Trust the validated deployment `profile_image_endpoint` origin (such as `https://blossom.primal.net` in `MarmotDeployment::white_noise()`) for automatic `RemoteImage` avatar acquisition under `AutoFetchHostPolicy::TrustedServersOnly`, while keeping group attachment host policy separate and preserving network, sender-audience, pending-invitation, block-list, and cross-origin redirect restrictions (`#4530`).
- Replace the fixed 1,000 ms `ReadStateNotReady` retry sleep during `open_conversation_window` with a capped exponential backoff (15 ms to 250 ms, governed by the caller's deadline, cancellation, shutdown, or account reset) and use atomic read-or-refresh conversation snapshots (`conversation_account_snapshot_or_refresh`) in `Reader::read_local` to eliminate concurrent-ingest re-dirty races (`#4624`).
- Gate background `RecoveryRunner` sweeps, periodic NIP-77 re-checks, epoch-gap return visits, timed probes, and background storage-maintenance jobs (`ContentBackfill`, `LegacyPromotion`, `Housekeeping`) under `pause_maintenance()` while keeping live-frame fence unblocking and explicit foreground repair active, and offload heavy synchronous MLS/SQLite ingest, convergence, recovery, and storage-maintenance turns off multi-threaded Tokio async workers with cooperative batch pacing (`#4625`).
- Project explicit and 900 MiB hard-ceiling attachment size failures as `AttachmentTransferState::Failed` (`policy_block_reason: None`) instead of `PolicyBlocked(SizeLimit)`, allow `MarmotAppRuntime::request_explicit_attachment` to promote automatic size-cap refusals while keeping hard-ceiling failures terminal until deliberate `Retry`, preserve automatic `SizeLimit` classification when a sibling locator returns missing (`404`/`410`), and report the enforced transfer limit (rather than untrusted `Content-Length`) on file-download size-limit failures (`#4661`).
- Record and schedule an owed push token snapshot when adding a linked sibling device to an existing chat (`add_sibling_to_chat`), restoring prior owed state on refusal or relay rejection, so newly linked devices receive current peer push tokens promptly instead of waiting for a slow repair cycle (`#4667`).
- Re-queue and re-share a monotonic `marmot-push-v1` token (clearing any stale local v1 retirement tombstone) when a non-`0xf2e3` leaf joins a coexistence group after v1 retirement without firing `MemberAdded` (`#4667`).
- Reuse a healthy, unconsumed `CursorPersistence::Frozen` startup transport activation and drain for the first post-startup `CatchUp` (`collect_notifications_after_wake()` / `catch_up_accounts()`) instead of tearing down and reinstalling relay subscriptions and draining a second time, while keeping fresh activation and drain on subsequent wakes of a reused runtime (`#4669`).
- Returning to the newest messages after paging through a conversation loads as many rows as it opened with, instead of up to 200 (`#4678`).
- Persist `AutomaticFetchPolicy`, pause active automatic attachment work, and resume eligible `UntrustedHost`-parked rows atomically inside `SqliteAppStorage::set_automatic_fetch_policy`, holding the `attachment_permissions` lock across the storage transaction and publishing the bumped runtime revocation epoch only after the transaction commits so rolled-back writes keep live leases valid, stale worker passes cannot lease resumed rows, and concurrent settlement cannot miss a paused-claim refund (`#4714`).
- Heal pre-upgrade automatic attachment rows stranded in `PolicyBlocked(UntrustedHost)` (including with stale `permission_paused = 1`) at each worker start when the account is already configured for `AllowSenderLocators`, while leaving exhausted automatic-history rows in `RetryExhausted` (`#4714`).
- `peer_pq_key_alerts` no longer waits for the account's running work, such as a long catch-up, and no longer fails after 10 seconds when that work takes longer. Apps read it when a chat, an invite or a profile opens, so a busy account showed a key-check error and kept Accept disabled. It now answers at once from the account's last published state, and accepting an invite still checks the keys itself (#4819).
- Saving a draft no longer makes the open conversation window re-read its messages through the account worker. If nothing
  else changed, it reads only the draft, so typing stays cheap (#4829).
- A message that arrived just before a jump to a missing message no longer stays hidden in the open conversation window
  until something else changes (#4829).
- Sending or receiving a message no longer reads the stored record and media key of every other group, so the cost of one message grows less with the number of groups (`#4833`).
- Throttled background `ReadState` rebuilds during startup group hydration after publishing the first batches immediately, while still publishing before commands, emitted events, and hydration completion so accounts with many groups avoid `O(N)` rebuilds every four groups (`#4851`).
- `NotificationUpdate.is_from_self` is now true for a message from any account signed in on this device, not only the receiving one. When two of a user's accounts share a chat, a message sent as one no longer alerts the other. After the sending account signs out here, its messages alert again (`#4866`).
- Signing back in to a signed-out account by its public key keeps the relay lists the account already published, instead of replacing them with the relays passed to `login`. When relays are passed, it now looks first and publishes only missing lists, and only when `publish_missing_relay_lists` is set, as private-key sign-in does. When none are passed, publishing the initial KeyPackage can still publish MDK's configured relays for lists it confirms are missing, as before (#4867).
- After a restart, a connected relay is asked for missed history at once, even if an earlier outage left it on a stored wait of up to an hour. Before, new messages in the affected groups could be held back until that wait ran out (`#4908`).
- A relay that starts delivering live messages again after an outage is asked for missed history again soon after, no sooner than two minutes after the last try. Before, new messages in the affected groups could be held back for up to an hour while the same relay delivered messages to other groups (`#4908`).
- Turning push notifications off and back on after a failed token removal no longer lets a delayed retry of the old removal delete the newly shared token for the same platform and push server (#4985).
- Queue pre-departure push registration removals and their compensating shares in a single SQLite transaction, closing the crash, client-reopen, and transaction-rollback windows left by the previous in-memory hold (`#4994`).
- `delete_group_local` now also drains a pending push share that restores a token retired by this device's own removal before wiping local projection data, while continuing to wipe ordinary pending shares without blocking offline or dead-relay deletes.
- A conversation opened while its account worker is busy no longer stays unable to send for as long as the worker keeps a queue. The window waits only 50 ms for each request before it shows stored messages, and the worker used to throw away the live state it could have given a request it reached later than that. The window now gets it.
- When a background catch-up hit its time limit, the messages it had already saved were announced only by the next catch-up, even if the user had deleted their chat by then. They are now announced as soon as the catch-up stops (#4936).
- A device making a link of its own ignored a cancel from another device it was comparing codes with, and went on showing the code until time ran out. The prompt now ends with the reason the other device sent.
- **The import's legacy-setup check no longer caches the database of an account that is being removed (`marmot-app`)**: The check at the start of an import opened the account database without `worker_transactions`, so a removal that had evicted the caches but not yet renamed the account directory could have its deleted handle cached again, and the next sign-in under that label reused it. The check now runs under `worker_transactions`, the lock is released before the rest of the import, and nothing the check decides changes. Other unlocked storage opens are listed in #4484.
- Deleting a KeyPackage by hand now reaches every relay. The first relay to accept used to cancel the requests to the
  others, which could keep offering the KeyPackage. The number returned is how many relays accepted, where it used to be
  1 at most.
- After a device's clock was set back, a profile stored with a date in the future no longer replaces the one just saved, so changing the profile twice no longer undoes the first change.
- Saving a profile no longer brings back an older banner or custom field when a newer version from another device or app arrives while the save waits for a relay.
- An access to an account's storage reads the account's record file once instead of twice.
- When an account was removed, or an unfinished or failed setup was undone, another call reading that account at the same moment could reopen its database just before the files were deleted, and MDK kept using the deleted file. If the account was then added again without a restart, settings and other data saved to it were lost at the next start. The other call now waits and reports an unknown account (#4484).
- A saved profile, follow list or relay list is now dated after the newest version seen from another device or app. Before, a save made right after a change elsewhere, or while the other device's clock ran ahead, could be refused by relays or lose to the older version.
- Following or unfollowing someone no longer undoes a newer change that this device has already seen from another device or app, for example when a relay still answers with an older follow list. The edit then fails as "follow list unavailable" and can be tried again.
- Account setup no longer needs a second check of the relay lists when the configured relays and the published list
  spell the same relay with and without a trailing slash. MDK counted that relay as two.
- When two versions of a follow list or profile were signed in the same second, MDK read the one with the higher event id, while Nostr keeps the lower one. A follow or unfollow then built on the dropped version and overwrote the list other apps show. MDK now reads the version Nostr keeps (#4936).
- Block lists, sticker lists and packs, and the relay lists published while an account is set up now reach every relay they are saved to. The first relay to accept one used to cut off the others, which kept serving the old version.

### Security

- Hold this device's push registration, token announces and repair lists back from a group until the user accepts its invitation. Joining on the Welcome used to share the token with the group before the user answered, and declining did not stop its members from having it. Accepting on this or a linked device now shares the current registration, and declining publishes only the departure, unless an earlier version already shared the token, which is then withdrawn (`#4672`).

## 0.24.0 - 2026-12-17

### Breaking changes

- Added `ConversationMessageReferences.mentions_viewer` to expose MDK's authoritative, active-account mention classification (protocol `p` tags and bounded inline mentions, evaluated over the original message body for edited rows) independently of the bounded `mentions` display list and scan limit (#3866).
- Encrypted backup indexes become version 2 when they carry `ReInit` lineage between backed-up chats; older readers refuse a version 2 index. Without lineage they stay version 1, byte for byte (`Part of #3976`).
- Added `MarmotAppConfig::reinit_auto_upgrade_tiers` (`ReInitAutoUpgradeTiers`; direct messages and multi-member groups both on by default) and `with_reinit_auto_upgrade_tiers` (`Part of #3976`).
- Added `AppGroupRecord.reinitialized: bool` and `AppGroupLifecycleState::Reinitialized`, replacing the temporary `AppGroupLifecycleState::Disbanded` fallback for `cgka_traits::GroupLifecycleState::Reinitialized` (`Part of #3976`).
- `AppError` gains `ExternalSignerUnanswered(String)`, for a registered signer that did not answer a Blossom upload or delete authorization in time, distinct from `ExternalSignerUnavailable`. Only Blossom authorization returns it, in place of waiting forever; other signing paths report a signer that does not answer as before. Handle it in exhaustive matches (`#4141`).
- Added `pub require_push_v2_only: bool` to the exhaustive `MarmotAppConfig` struct; struct literals must set it or use `..Default::default()` (`#4159`).
- Groups that require `0x8011`, use a post-quantum ciphersuite, or run under `require_push_v2_only` now reject inbound `marmot-push-v1` gossip and no longer publish v1 push records (`#4159`).
- Every leaf now advertises `0x8013` (`marmot.member.leaf-instance.v1`) and `0xf2e3` (`marmot.feature.push_notifications.v2`), so existing groups schedule one leaf-refresh SelfUpdate after upgrade and after each Welcome join (`#4159`).
- Added `AppGroupRecord.successor_group_id_hex` and `AppGroupRecord.successor_status` (`AppReInitSuccessorStatus`: `Awaiting`, `NotReceived`, `Dismissed`). A reinitialized group whose successor has not joined names that successor, and reads `NotReceived` once `REINIT_SUCCESSOR_NOTICE_DELAY_SECS` (one day) passes or the successor can no longer arrive, so hosts can show the "successor group not received" notice (#4185).
- `MarmotAppRuntime::attachment_local_assets` returns `AttachmentLocalAsset` (`reference`, `byte_count`, `verification`) instead of `RetainedAttachmentAsset`, and `AttachmentHandoff` gains `verification` (#4223).
- `MarmotAppEvent` gains `DeviceLinkActivityChanged`. Update exhaustive event matches; `DeviceLinkChanged` retains its interactive snapshot timing.
- Added `AppGroupMlsState.ciphersuite` (`u16`) and `AppGroupMlsState.leaf_count` (`u32`) so callers and conformance harnesses can inspect a group's active MLS ciphersuite and total device leaf count alongside its deduplicated account `member_count`.
- Changed `push_token_fingerprint` to require `(group_id, member_id_hex, platform, token_bytes)` and return `Result<String, AppError>`, removing the legacy unsalted 2-argument helper; added `local_push_token_fingerprint` for local account registrations.

### Added

- Advertised `GROUP_REINIT_COMPONENT_ID` (`0x8010`) in `MarmotApp::supported_app_component_ids()` / KeyPackage capabilities (`Part of #3976`).
- Wired `AppClient::stitch_reinit_continuity_and_sync` across open, sync, and local-effect checkpoints with multi-hop push retirement, rotated push registration queuing, `archived` mirror carry-over, and `Removed` / `SnapshotRefresh` projection updates (`Part of #3976`).
- Added transparent `ReInit` lineage head resolution across `MarmotApp`, `AppClient`, `ReadState`, `MarmotAppRuntime`, `ConversationWindow`, `subscribe_{messages,timeline_messages,chats,group_state}`, drafts, pin/mute/archive/read markers, and origin-hop encrypted media secret lookup, while rejecting stale local submissions targeting retired predecessors (`Part of #3976`).
- Automatic post-quantum `ReInit` upgrade behind the `supported_ciphersuites` gate; `kind 462`/`463` never project as messages, previews, unread counts or notifications, and are reserved from custom sends (`Part of #3976`).
- Mapped `AppGroupLifecycleState::Reinitialized` to `ConversationParticipation::Unavailable`, added terminal composer/capability gating and offline `ConversationAccountSnapshot` handling, retired push state on `G_old` while scheduling `SignedRecord` shares for verified `G_new`, and auto-accepted verified `ReInit` Welcomes whose predecessor chat was already accepted and not declined/deleted (`Part of #3976`).
- `MarmotAppRuntime::next_retention_sweep_due` tells a host when `sweep_expired_retention` next has work to do: now when a sweep would prune, otherwise the earliest pinned expiry plus the sweep's clock-skew tolerance, or `None` when nothing will expire. Expired rows the sweep defers as unread are left out until they are read, so a host can schedule its background sweep instead of waking on a fixed timer (`#3986`).
- `EXTERNAL_SIGNER_UNANSWERED`, carried in a signer error when the signer never answered: a NIP-46 request that timed out, or a host adapter that refused a Blossom authorization because the host still owes earlier callbacks (`#4141`).
- Added `EncryptedTokenV2` (`MLKEM768-X25519` `0x647a` / `HKDF-SHA384` / `ChaCha20Poly1305` HPKE Base Mode) and strict `marmot-push-v2` wire codecs and field validators for kinds `446`, `447`, `448`, and `449` in `notifications::push_v2` (`#4159`).
- Added authenticated `0x647a` (`MLKEM768-X25519`) push server KEM configuration (`PushServerKemConfig`, `set_push_server_kem_public_key`, `push_server_kem_config`), v2 registration sharing (`upsert_and_share_push_registration_v2`), `MarmotAppConfig::require_push_v2_only`, full `marmot-push-v2` kind `447`/`448`/`449` gossip/announce/reshare/repair/removal, strict `446` trigger preference without mixing v1 and v2 chunks, coexistence fallback & automatic v1 retirement, `LeafNode.signature_key` rotation reconciliation, rollback-horizon tombstone reactivation/purge, ReInit continuity, and fail-closed `marmot-push-v1` anti-downgrade in `0x8011`, PQ ciphersuite, and `require_push_v2_only` groups (`#4159`, `marmot#460`).
- Added `MarmotAppRuntime::dismiss_reinit_successor_notice`, which dismisses that notice through the engine's `dismiss_reinit_predecessor`: the resumption secret and unused `ReInit` offers are erased now, and the group reads `Dismissed` (#4185).
- `ReInit` Phase 2 runs in the app's maintenance and puts the successor's ratchet tree on Blossom when the inline Welcome would pass 64 KiB or a relay's limit, as a founding create does (#4191).
- Added `AttachmentVerification`: an attachment's `AttachmentKind` sniffed from its verified bytes (JPEG, PNG, GIF, WebP, HEIC, AVIF, MP4, M4A, MP3, Ogg, WAVE, PDF, plain text, ZIP, APK, executable, unknown), whether it matches the declared type (`AttachmentDeclaredMatch`), what opening it does (`AttachmentOpenClass`: `Media`, `Document`, `Archive`, `RunsCode`) and the `file_name` for any file written from it. Local assets and handoffs carry it; `AttachmentVerification::of_bytes` judges a body in memory (#4223).
- Added `display_file_name`, a sender's file name made safe to show: last path component, no control, bidirectional or invisible characters, at most 128 bytes (#4223).
- `MarmotAppRuntime::device_security_status` returns a `DeviceSecurityStatus` for a device-group security screen: the trusted device group's id, ciphersuite and required app components with the account post-quantum key each roster device's leaf carries (`DeviceGroupSecurity`, `DeviceGroupDeviceKey`), this device's own account post-quantum key, and one `KeyPackageSlotStatus` per configured ciphersuite, primary first. Keys are SHA-256 hashes; the read returns no secret (`marmot#562`).
- `MarmotAppRuntime::begin_nip46_onboarding(session, options)` adopts a verified `Ready` MDK-owned NIP-46 session into MDK's durable interactive onboarding flow (`OnboardingSnapshot` / `AccountSetup`), enforcing session ownership, `unlinked` and `local_signing` gating, rollback on failure, cold-restart restoration without starting the normal account worker before `snapshot.ready`, and `WaitingForSigner` (`SignerUnavailable` / `SignerRejected`) error mapping across signing steps.
- `MarmotAppRuntime::device_link_activity` returns published incoming device-link attempts (`DeviceLinkAttempt` and `DeviceLinkAttemptState`) without advancing pairing or invoking the signer. Refresh on `DeviceLinkActivityChanged`.
- `marmot_app` re-exports the shared reference decoder at the crate root — `decode_reference`, `DecodedReference`,
  `ReferenceContext`, `ReferenceDecodeError` and `ReferenceTarget` — as the surface the UniFFI/C bindings consume
  (mdk#2362).

### Changed

- Byte uploads (`upload_media` and its client-token form) extend their outer worker-response wait to cover up to two re-uploads (48 minutes) instead of timing out after a single 16-minute window (`#2158`).
- Filtered stitched superseded predecessors from `MarmotApp::groups()` and `routing_for()`, kept exact-hop guards on terminal projection paths, and updated `founding_welcome_sizes.json` for `0x8010` advertisement (`Part of #3976`).
- `download_media` resolves a stitched chat's head and opens each file with the media epoch secret of the `ReInit` hop whose attachment history names it, so a predecessor's files no longer try the head's secret for the same epoch number (`Part of #3976`).
- History bundles for a replaced group become version 2 with the lineage path to the chat they are delivered for; a chat's own bundles stay version 1, byte for byte. Restore and history import link the replaced groups to the held chat in the same transaction as their rows, after checking the last link against the chat's MLS-authenticated `ReInit` origin (`Part of #3976`).
- The `ReInit` component (`0x8010`) is advertised only while a ciphersuite a `ReInit` may upgrade to is configured (`Part of #3976`).
- A NIP-46 request timeout now reads `remote signer request timed out: external_signer_unanswered` in signer errors, so callers can recognize it (`#4141`).
- A push registration share is now always a plain self-update; any announce it owes follows as its own message, built by the one announce path, which in groups still mixing `marmot-push-v1` and `marmot-push-v2` sends both a v2 and a v1 part and counts the announce as sent only once both publish (`#4159`).
- `MarmotAppConfig::reinit_auto_upgrade_tiers` defaults to both tiers; the `supported_ciphersuites` gate (#3973) still decides whether anything upgrades, and an automatic upgrade commits Phase 1 only once its Phase 2 can reach every member, inline or through a deployment Blossom endpoint (#4199).
- A new chat on a post-quantum ciphersuite is no longer pinned to `{0x8009}` for push v1, which it cannot use, so it requires `0x8011` when every founding member carries it; the automatic upgrade to a post-quantum suite also requires `0x8011` once every member carries it (#4235).
- External-signer unanswered/unavailable errors during interactive onboarding (for both NIP-46 and host external signers) now map to `WaitingForSigner` / `SignerUnavailable` with `ReconnectSigner` and `Retry` actions instead of `RetryableFailure`.

### Fixed

- An upload whose group moves to another epoch or branch while its bodies are on the network is no longer lost after its last byte (`#2158`). The runtime encrypts the staged bodies again at the current epoch, uploads them again under the same server rules and rebinds their staging, up to twice, before replying or sending. `MediaReferenceStaleEpoch` still comes back if the group keeps moving through both re-uploads, if it moves after the upload finishes, or if admission applies a commit still held in convergence (`#4140`). When a ReInit replaced the group mid-upload and this device has joined the successor, the bodies are encrypted again for the successor at its current epoch, and the references, the staging and a `send = true` message move to the successor (`#4194`).
- A failed upload or re-upload no longer marks the host's transfer control cancelled; only a dropped upload (such as worker teardown) does (`#2158`).
- A staged file body now starts streaming only after Blossom resolves the host and signs the request, avoiding blocking-pool self-deadlock with a host signer (`#2158`).
- A failed setup attempt no longer deletes the account or its local setup files after another attempt starts publishing (`#2433`).
- An interrupted sign-out no longer signs the account back in automatically (#2439).
- A message rejected by every relay now shows as failed even when another update published successfully at the same time.
- Outgoing attachment upload staging (`SendStaging::stage` and `SendStaging::bind`) now wakes the account worker's attachment pass immediately when staging or binding `outgoing_attachment_uploads` rows, eliminating `watchdog_missed_wake_attachment_pass` misses while uploads are in flight or awaiting promotion (`#2923`, `#3265`).
- The account worker's native-admission path now marks session maintenance due-time dirty when native frames are admitted or produce a sync summary, keeping `SessionMaintenance` aligned with the live-receive path without waiting for the watchdog tick (`#2923`, `#3265`).
- Account worker reconnects now preserve `pause_maintenance` across client reopen, keeping maintenance paused until the host calls `resume_maintenance` (`#2923`).
- While maintenance is paused, account open and reconnect defer fresh automatic KeyPackage preparation (strict-cutover replacements without a prepared candidate, generator upgrades, primary refreshes on open, and unprepared secondary suites) until `resume_maintenance`, while keeping already-prepared publication retries enabled without authoring device-group commits (`#2923`).
- The Phase 2 creator projects and subscribes the `ReInit` successor without reopening (`Part of #3976`).
- On multi-threaded runtimes, other accounts can keep receiving messages while one account waits for SQLite to forget a group locally (#4040).
- After restart, you can send messages and transfer attachments in a ready chat while other chats on the account are opening or recovering history. A send also no longer waits for an unrelated chat to retry a secondary relay that missed an already-published message (#4091).
- Keeping a busy conversation open during catch-up no longer postpones an accepted send until incoming messages stop. Earlier queued changes still take effect before the send.
- Blossom authorization no longer waits forever for an account signer that never answers (`#4141`). After three minutes, longer than the approval windows signers give the user (Amber's 120 seconds, a NIP-46 request's 90), Blossom uploads and deletes fail with `ExternalSignerUnanswered`, so a file upload releases its media permit and staging. A NIP-46 request timeout, or a host adapter refusing the signature, counts as unanswered too, and attachment, history and backup uploads stop at either instead of asking the signer again for the next server.
- Once the signer refuses or does not answer a condemned backup blob's delete, a backup pass backs off the rest of its due deletes without asking that signer again, keeping them for a later try even past their week of tries, and still recovers and writes the due backup, which a signer that declines deletes may sign (`#4141`).
- Bound Blossom host DNS lookups (uploads, downloads, and profile-image fetches) at `BLOSSOM_CANDIDATE_STARTUP_TIMEOUT` (10 seconds) across both the per-origin lock wait and resolution on dedicated bounded OS-thread pools separate from Tokio's blocking pool (with profile-image lookups isolated in their own pool), returning `media host DNS lookup failed` and freeing staging and media permits promptly instead of waiting indefinitely on a stalled system resolver (`#4148`).
- `MarmotAppRuntime::set_group_archived` runs its commit and notifications in a runtime-owned task, so a caller that stops waiting cannot leave a committed archive unannounced, and `set_chat_muted` / `clear_chat_muted` name the chat's head in their `MuteChanged` update (#4181).
- Resolved a chat's `ReInit` head inside the storage transaction for drafts, mutes, pins and the presented chat list, so a stitch that commits between the lookup and the write cannot leave a draft or mute on the hidden predecessor; `PinOrderChanged` names the chat the transaction pinned (#4181).
- `MarmotAppRuntime::abandon_uploaded_media` releases staging bound to any hop of the chat's `ReInit` chain, `invite_plans` lists plans from every hop, a draft send retried after a stitch returns its stored acceptance instead of `MessageDraftRevisionConflict`, and `discard_failed_send` waits on the sends of the hop the failed send was made in (#4181).
- The device that ran a `ReInit`'s Phase 2 retries projecting the successor chat with the rest of its retained maintenance batch when that projection fails, instead of staying on the reinitialized predecessor, whose sends fail, until the account reopens (`Fixes #4195`).
- A ratchet-tree upload to Blossom gives up on an endpoint after a minute plus a second per 64 KiB instead of the 15-minute media-file floor, so a stalled endpoint no longer holds the account worker (#4199).
- A Blossom endpoint that no canonical `blossom-v1` locator can name is no longer chosen for a ratchet-tree upload (#4199).
- Generated account setup no longer reports `NetworkReady` on relay acknowledgements alone (`#4202`). It reads the kind 10002 and 10050 relay lists back, and finishes only once a relay the NIP-65 list advertises serves both; until then the account stays `Publishing` and setup keeps retrying, resending the original signed lists to any relay whose read finished without them. A relay that missed the lists at setup, or acknowledged and kept nothing, keeps owing them across restarts: account maintenance reads it back on each start and then at most hourly, and resends the same signed events once it answers. A newer relay list the account signs replaces the older one in that replication. A setup that had already published its bootstrap before this update finishes on its acknowledgements, as before.
- A handoff copy takes the extension of the kind its bytes are, never the sender's alone: a package declared and named as a photo is copied as `.apk`, and a photo named `x.apk` as `.jpg` (#4223).
- Received `dim` and `thumbhash` hints out of bounds (`dim` other than `<width>x<height>` with sides 1..=65535, `thumbhash` other than 1..=64 base64 characters) are dropped before they reach hosts; the attachment is kept (#4223).
- `display_file_name` no longer cuts a long name with no extension to one that reads as having one (`….command` of `….command-notes`) (#4263).
- An Ogg stream that is not audio (Theora video) keeps a sender's `.ogg`, `.oga` or `.ogv` name instead of being written as `.bin`, and Ogg Vorbis no longer keeps `.opus`, which only Ogg Opus does (#4263).
- `AttachmentKind::Mp4` is documented as an MP4 or QuickTime container whose tracks are not read, since an audio-only MP4 is `Mp4` too, not as video (#4263).
- Scrub deleted `app_events` plaintext, `imeta` tags, dependent edits, and media references immediately on published local user delete and eagerly on peers once convergence rollback eligibility (`max_rewind_commits`) passes across inbound syncs, outbound commits, terminal group transitions, and startup reconciliation (#4433).
- `AppClient::sweep_expired_retention` and `AppClient::next_retention_sweep_due` now prune already-read (and own sent / blocked-sender) expired messages even when newer unread expired messages remain in the same group, deferring only once every remaining expired row is unread (#4433).
- `MarmotAppRuntime::nip46_resume` now returns an already-restored live NIP-46 session without blocking behind an active foreground onboarding transaction, so hosts can retrieve the session handle mid-signing after a cold restart to inspect and service `auth_url` challenges while still serializing with session adoption and teardown.
- `AccountSetup::cancel_onboarding` and `AccountSetup::recover_onboarding` now finish active NIP-46 adoptions and erase local NIP-46 session credentials when signing out a NIP-46 account, so a cancelled or recovered sign-in does not leave an active pairing behind or block a subsequent sign-in.
- `SetupRecords::onboarding_worker_allowed` no longer admits normal account worker startup when `OnboardingStep::KeyPackage` is paused in `WaitingForSigner` with signer error findings (`SignerRejected` / `SignerUnavailable`), stopping any worker for such checkpoints until the user retries.
- Return the saved `RetryableFailure` onboarding snapshot when `publish_onboarding_repair` revokes an approved relay repair preview after declaration validation fails, instead of returning an error after persisting the refusal.
- Live timeline subscriptions keep updates when a receive call times out during a storage read, so new messages can appear without reopening the conversation.
- Live timelines refresh when retention removes messages, including while a receive call is waiting. Pending updates and pagination no longer bring those messages back.

### Security

- Encrypted chat attachments use a fresh Blossom upload key per encrypted blob instead of revealing the sender's Nostr account key. A server that rejects the upload key cannot cause the client to send an account-signed request (`#4346`).
- Linked-device history bundle (`kind:473`) Blossom uploads now authorize each ciphertext bundle with a fresh ephemeral upload keypair instead of the account's long-term Nostr signing key, matching encrypted chat attachments (`#4436`).
- Losslessly strip EXIF, XMP, IPTC, comment, thumbnail, and trailing container metadata from outbound JPEG, PNG/APNG, WebP, and GIF images across profile images, group avatars, chat media byte/file/draft uploads, and composer draft staging, retaining only a canonical non-default `Orientation` tag (`2..=8`) when present and failing closed on malformed supported image containers. HEIC/AVIF and non-raster chat attachments pass through unchanged (`#4436`).
- Derived wire `token_fingerprint` per `(group_id, member_id)` on both `marmot-push-v1` and `marmot-push-v2` token shares and kind `449` removals, preventing cross-group and cross-account device correlation while preserving within-group same-member reinstall deduplication between leaves sharing the same fingerprint scheme (a stale pre-upgrade unsalted leaf does not deduplicate against an upgraded salted leaf until removed; `#4430`, `marmot#569`).
- Randomized `kind 446` push rumor `created_at` timestamps across the 48-hour NIP-59 past window in `build_notification_gift_wrap` and `build_notification_rumor_v2` (`#4430`).

## 0.23.0 - 2026-12-09

### Breaking changes

- Added public field `supported_ciphersuites: Vec<u16>` to `MarmotAppConfig` (use `MarmotAppConfig::white_noise().with_supported_ciphersuites(...)` or `..Default::default()`).
- Changed `BackupHistoryAvailability.recovery_public_key` from `[u8; 32]` to `Vec<u8>`; `begin_recovery_words` now generates 24 BIP-39 English words (`RecoveryKeyVersion::V2`) when backups are newly enabled or recovery words are replaced (`#3975`).
- Extended `AppInvitePlanSource` (`FoundingCreate`), `AppInviteTreeMode` (`Reference`), `AppInvitePlanMemberFailure` (`MissingRequiredCapabilities`, `BlobUploadFailed`), and `AppError` (`RatchetTreeBlobUploadFailed`) (`#3516`).
- `AppGroupHydrationQuarantineReason` adds `UnsupportedCiphersuite` to mirror `GroupHydrationQuarantineReason::UnsupportedCiphersuite` for stored groups whose MLS ciphersuite is not enabled; exhaustive matches must handle it (`#3974`).
- Re-exported `WelcomeDeliveryProblem` adds `ProofOfWorkRequired` when all answering inbox relays refuse an outbound Welcome for insufficient NIP-13 proof of work even after MDK's bounded PoW pre-check and retry; exhaustive matches must handle it.

### Added

- `MarmotAppConfig::with_supported_ciphersuites`, multi-suite KeyPackage inventory projection across primary and derived secondary slots, sign-in classification/pairing and compromise checks for secondary slots, and removed-device secondary slot withdrawal.
- Wired creator ciphersuite selection into group creation, direct-conversation creation, own-account linked-sibling founding, and ordered multi-suite device pairing fallback while keeping default `supported_ciphersuites` strictly on `[0x0001]` under `#3973` Option A (`#3975`).
- Added `kind 459` v2 (`want_private_key_packages_for_ciphersuite`) and `28 KiB` single-ciphersuite `kind 460` batching so siblings maintain, request, hand over, and admit private KeyPackages independently per ciphersuite without falling back to other suites or public KeyPackages (`#3975`).
- Support Recovery Key v2 (`"v": 2` backup archives, heads, and `HKDF-SHA384` / `"marmot backup pointer v2"` pointers) while retaining legacy `"v": 1` writing for unreplaced 32-byte v1 roster keys and accepting both 24-word v2 and 12-word v1 phrases in `begin_backup_restore` (`marmot#545`).
- `MarmotAppRuntime::abandon_uploaded_media` releases the staging rows of uploaded references a host will not admit, such as a `send = false` upload whose send was cancelled or refused for good, so those uploads no longer hold one of the account's 256 staging slots for seven days. References a pending or engine-owned message owns keep their staging (`#4102`).
- `MarmotAppRuntime::submit_prepared_media_reply_snapshot` admits an uploaded media snapshot as a reply under a stable client token, with `submit_reply`'s `e` and `q` tags and target rule. It consumes the captured draft only while that revision is current and replies to the same target, so a newer or cleared composer draft no longer fails a media reply or its retry with `MessageDraftRevisionConflict` (`#4103`).
- `MarmotAppRuntime::submit_tagged_media` durably admits uploaded attachments and application
  tags in one message and recovers the same send with the original client token.
- Added external ratchet-tree receive orchestration (`ratchet_tree_receive`), R10 download budget reservations and per-locator byte caps in bounded Blossom retrieval, off-worker rejoin confirmation (including startup-hydration deferral), `MarmotApp::expired_ratchet_tree_invites` / `dismiss_expired_ratchet_tree_invite`, and `0xF2E1` leaf capability registration (`#3516`).
- Added `MarmotApp` send-by-reference upload/fallback orchestration, mixed-capability sequential invite splitting and Decision 9 Option A founding creation, `SiblingWelcomeV4` device-group Adds, off-worker `Job::RatchetTreeCustody` 30-day repair/deletion sweeps, and `expired_invitations` / `dismiss_expired_invitation` accessors returning `AppExpiredInvitation` (`#3516`).
- Parse `limitation.min_pow_difficulty` from NIP-11 relay documents in `RelayCapsCache`, remember per-relay PoW difficulties learned from NIP-20 `pow:` rejections, and wire them through `AppRelayEventLimits` for outbound Welcome PoW pre-check and reactive retry.

### Changed

- Wired device-group history keys and `kind 473` deliveries to the active device group's ciphersuite, enforcing the `22 KiB` (`22,528`-byte) inline plaintext ceiling for `MLKEM768-X25519` and dynamically falling back to Blossom when oversized (`#3975`).
- Enforced device-group ciphersuite matching and `own_signature_key_for_ciphersuite` selection in device pairing and device-group creation so new device groups adopt the confirmed KeyPackage's ciphersuite when supported (`#3975`).
- Validated handed-over private KeyPackage device tags under the device group's active ciphersuite (`#3975`).

### Fixed

- Triggered external ratchet-tree Welcomes during founding group creation whenever inline Welcomes exceed a recipient relay's `max_event_bytes`, even when total size stays under the 64 KiB threshold (`#3975`).
- Resolved canonical primary KeyPackage slots during post-quantum device pairing and device-group founding via the completion-aware account slot inventory, retrying incomplete reads within the pairing deadline while preserving refusal on completed missing-primary reads (`#4116`).
- Durable batched invite plans now map unstarted caller-turn non-typed errors to per-member `StageFailed`, consolidate retry-cap handling across lookup/stage/drive errors, and re-queue rather than immediately failing with `EventTooLarge` when an interrupted multi-member size-refused batch shrinks to one invitee during roster reconciliation (`#3516`).

## 0.22.0 - 2026-12-06

### Fixed

- Latched one-time future-dated directory cache cleanup and legacy directory cache migration checks per `MarmotApp` and avoided redundant cleanup checks across multi-account `directory_caches()` loops (#4037).
- Preserve application tags in token-based media sends.

- Replay an admitted token-based media send with its original upload references and acceptance without uploading again.

## 0.21.0 - 2026-12-04

### Changed

- The account worker's published read state is now mark-driven: a worker turn that only wakes the loop publishes
  without reading SQLite, a broadcast of a sync summary publishes once instead of once per event, and a delivery of
  application messages for already-known groups rechecks the group entries in memory without rereading the account
  answers. Plain application messages for a known group no longer reload the group's context components (a group
  whose last projection failed still takes the full projection until one succeeds), plaintext retention is pruned once
  per group per batch, the group mirror is indexed by group id, and woken retained sends are saved in one transaction.
- Blossom uploads, downloads, redirects and an account's avatar fetches reuse one connection pool per account transport
  and timeout profile, behind a dial-safety DNS resolver that vets every address before it is dialed, instead of
  building an HTTP client per request. Account transports never share connections or TLS sessions; the account-less
  `download_profile_image` pools no connection and resumes no TLS session.
- NIP-46 requests are awaited on a Tokio oneshot with a Tokio timeout; the synchronous signer entry points (including
  the account-identity proof callback) and direct group archive, forget and delete writes no longer stall a
  multi-thread runtime's workers. Subscription setup reads and the stored-group wait run on the blocking pool.

## 0.20.0 - 2026-12-01

### Breaking changes

- `LocalSendStatus` gains `RefusedNewMembers`, and `Queued` and `EngineOwned` carry the send's `message_id_hex`, so a
  host that lost the acceptance learns the event by asking rather than by handing the send again.
- Kinds 1201 and 1202 take the shape of marmot-agents D-076, and the old shape is gone (D-051): an agent item
  (kind 1201) and an answer or a control (kind 1202) are sent with `submit_custom_event` or `send_custom_event`, which
  check their shape and refuse one over `AGENT_EVENT_MAX_BYTES` (64 KiB). MDK names a turn's starting message with a
  `started_by` tag, not `e`. `send_agent_activity`, `send_agent_operation_event`, `AgentOperationEventRequest` and the
  `AppMessageIntent::AgentActivity` and `AgentOperation` variants are removed, and kinds 1201 and 1202 are no longer
  reserved app event kinds.
- `NotificationTrafficClass::AgentActivity` is removed. An agent item notifies on the standard class only while its
  latest version is a waiting approval or question, or a failed turn; other items, every kind 1202 and a chat message
  tagged `["phase", "commentary"]` do not notify. Each alerting version is delivered once, live or after the subscription
  catches up, under the key of the item's first event, so the host replaces the earlier notification; a reaction to an unreadable item previews nothing.
- A message's `NotificationUpdate::notification_key` names its chat (`message:<account>:<group>:<message id>`). Event
  ids carry no chat, so one chat's alert no longer replaces another's for the same id.
- Whether a send wakes the group's members is read from the sent event, so a send resumed after a restart wakes them
  exactly as the first attempt would: a chat message tagged `["phase", "commentary"]`, also as a reply, wakes nobody,
  and an agent item or a new version of one wakes members only while it needs a person or its turn failed.
- `TimelineUpdateTrigger::AgentActivity` becomes `AgentItem`, and `AgentOperation` is removed: a kind 1202 has no
  timeline row.
- `TimelineMessageRecord::canonical_order_key` gains the agent item `seq` before the message id.
- `AppError` gains `IncompatibleKeyPackage(Box<EngineError>)`. When a complete lookup finds only KeyPackages incompatible
  with a new direct chat's founding requirements, the start returns this variant in place of `AppError::Session`.
  Handle it in exhaustive matches. `as_engine_error` still exposes the cause (#3604).
- `RecoveryWords` and `AppGroupImageComponent` now implement `Drop` and `ZeroizeOnDrop` to erase secret buffers on
  drop; callers taking ownership of fields should borrow or use `std::mem::take` (mdk#3796).

### Added

- `MarmotAppRuntime::account_relay_health` and `MarmotAppEvent::RelayHealthChanged`: the account's relay rows (roles,
  `RelayHealthState`, policy fault, liveness) and its inbox warnings, from held relay lists and the dial policy only.
  Only the `Unchecked` and `NotAllowed` states are produced yet.
- `submit_custom_event_to_members` and `submit_tagged_edit_for_local_send_to_members` send only to the listed member
  accounts: if the group has another member account when MDK encrypts the send, including one that joined while the
  send was queued, it is not sent, its local row is retracted, and `local_send_status` reports `RefusedNewMembers`.
- `submit_thread_message` and `submit_tagged_sticker` accept a client token and return before relay publication.
- `MarmotAppRuntime::invite_deliveries` and `MarmotAppEvent::InviteDeliveryChanged` (mdk#1706): one `InviteDelivery`
  per group and invited account, rolled up from the session's per-Welcome delivery records. `RelayAccepted` means a
  relay stored the Welcome, not that the recipient received it or joined.
- A later version of an agent item is a kind-1009 edit carrying the whole item with a higher `v`, sent crash-safely
  with `submit_tagged_edit_for_local_send` on the item's token. The row keeps the highest version, ignores an older
  one that arrives late, applies an edit that arrived before its item, and is not marked edited.
- `TimelineMessageRecord::agent_item` holds the parsed latest version of an agent item, and `timeline_order_seq` the
  first event's `seq`, which orders a turn's rows within one second. `AgentItem`, `AgentItemState`, `AgentRequest`
  and the agent kind constants are re-exported.
- Agent items join threads for subagents (marmot-agents D-121): a kind 1201 may carry NIP-22's `E`/`K`/`P` (root)
  and `e`/`k`/`p` (parent), and `submit_custom_event` and `send_custom_event` take its `e` only beside an `E`. An edit
  of an item still carries no `e` but its target's. A thread message answering an item in a thread names that item's
  root and the item as its parent.
- An agent item whose first event this device never gets, such as one sent before the member joined, is shown from
  its edits in its place in the timeline and its thread (marmot-agents D-124), with
  `TimelineMessageRecord::agent_item_first_event_missing` set, and an alerting edit of it alerts.
- The agent's own words in a thread under one of its items, a kind 1111 with an `E` whose `K` is 1201 and whose `P`
  is its author, neither notify nor wake members (D-122), and never count as unread or raise the @-badge. Items in a
  thread keep their own alert rule.
- `MarmotAppRuntime::check_account_relays`, the account worker's inbox check behind the `Healthy`, `Suspected` and
  `Failing` relay states. `RelayHealthRow` gains `checked_at_unix` and `checking`, `RelayHealthFault` gains the
  check's faults, and `RelayWarningKind` gains `InboxRelayFailing`.
- `AppError::RelayCheckRunning`: a check requested while one of the account runs.
- Add `OnboardingOptions::create_missing_inbox_list` and `OnboardingOptions::pass_device_notice_when_none_found` (both default `false`) plus `OnboardingSnapshot::created_inbox_list` (`OnboardingCreatedInboxList`) for existing-key onboarding (#3720, #3729).
- Onboarding reports `OnboardingIssue::RateLimited` when a relay answers a lookup or publication with a `rate-limited:` refusal (#3721, #3723).
- Let hosts disable background acquisition of public avatar URLs.
- `WelcomeDeliveryProblem::InboxLookupFailed`: no usable inbox relay is known for the recipient and the latest lookup
  of their inbox relay list failed. `invite_deliveries` reports it as `last_problem`, and as `Undeliverable`'s cause
  when it was the last attempt's problem.

### Changed

- Usage diagnostics count a Welcome naming another KeyPackage of this account (`NotAddressedToThisDevice`) as
  `mdk_welcome_summary` `process` `absent`, no longer `duplicate`: a device that sees only its siblings' Welcomes cannot
  join, and counting them as copies hid it. No outcome value is added, so saved consent stays accepted.
- Relay telemetry adds `app_runtime_member_key_package_read_*` and `app_runtime_member_key_package_relay_read_*`:
  for each member a create, invite or invite recovery selects, whether its KeyPackage read heard every relay it asked,
  and how many of those relays answered. `MemberKeyPackageResolutionStats::key_package_reads` carries the same counts.
  Selection is unchanged.
- Group creation, invites and direct-chat starts always discover the members' current relay routes after
  `prewarm_group_member_key_packages`; prewarmed outboxes only add hints to the KeyPackage read, so a prewarm no longer
  makes them skip discovery. An `IncompatibleKeyPackage` verdict needs that discovery to complete, and a completed read
  that finds no deletion request for the refused KeyPackage or its slot.
- A member lookup that finds no usable KeyPackage reports `DirectoryLookupIncomplete`, not a missing or incompatible
  KeyPackage, while this device's KeyPackage journal keeps a publication of that member that the lookup did not account
  for. The README's direct-chat section states what accounts for one and how long the journal keeps it.
- A member lookup that finds no KeyPackage reports `DirectoryLookupIncomplete`, not a missing KeyPackage, while a relay
  list tied with the member's named a usable outbox that no KeyPackage read covered.
- A member lookup treats a relay that the member's relay lists name twice, or with and without a trailing root slash, as
  one relay: it reads the relay once and counts it once toward a read's limit.
- Epoch-gap return visits now uncover a progressive lookback window on required relays only
  (`24h` -> `72h` -> `7d` -> full route goal, clamped by retention, route goal, and rejoined-copy
  floor) instead of wiping 30 days of proved coverage across all relays on visit 1, while still
  reaching older missing commits before parking.
- `AppError::GroupCatchingUp` now lifts after 24 hours or once automatic epoch-gap recovery has
  given up (parked or dismissed via `dismiss_history_notice`).
- `GroupRecoveryStatus::automatic_recovery_failed` is driven solely by non-terminal parked automatic
  rejoin (`GroupRejoinStatus::Parked`); dead Gen-1 fruitless-completion evidence persistence has been
  removed from `EpochStallDetector` and `AppClient`.
- `RelayWarningKind::NoAllowedInboxRelay` also fires when every inbox entry is refused or `Failing`, and names every
  entry. `RelayHealthChanged` also follows check results.
- The lone `removed` record a deciding device commits after a failed link's undo, and each `removed` record a device
  group move carries into its destination, keep no tag signature key (marmot#520). Neither Commit proves a key, so
  receivers that check `removed` records would refuse one that kept it. Devices that applied the slot's entry still
  clean up by the key they kept, and the lone record is still made once. Receivers are unchanged.

### Fixed

- Opening directory caches from several threads on an app root's first start (a new install, or the first start of a
  build that cleans up future-dated caches) no longer deletes a cache another thread had just opened (mdk#3895). That
  cache then failed with `SQLITE_READONLY_DBMOVED` until the app restarted. The one-time cleanup now finishes before
  any cache opens.
- An invite's Welcome past its delivery deadline (mdk#3589) reads `Undeliverable` in `invite_deliveries` for good once
  MDK has seen the deadline pass with the Welcome owed (its commit confirmed), even if the device clock is set back, with one `InviteDeliveryChanged`: on the next
  start when the deadline passed while the app was closed, sent before the account worker's first turn. A relay attempt that started before the deadline and fails
  after it no longer reports `WelcomeDeliveryPending`.
- Removing a linked device that rewrote or cleared its own roster entry's tag signature key removes its device-group
  leaf: removal and chat cleanup also find a committed leaf by a device tag that names the slot and verifies under that
  leaf's own key. A device that moved to another device group keeps its chat leaves whatever keys its slot had, and a
  removed device's leftover chat leaf is still counted past 30 days (mdk#3679).
- An invite's Welcome past its delivery deadline (mdk#3589) is no longer sent by the startup retry and leaves
  `pending_welcome_deliveries`; `invite_deliveries` reads it `Undeliverable`. The startup retry keeps relay backoff.
- A device removed from the account can no longer change its siblings' small state (mdk#3680). It kept its last
  device-group epoch's keys for the app-message window, so until the device group moved five more epochs it could
  still send updates and broadcast requests, and a decline or read position at the highest version could not be
  undone. A device now takes a small-state update or broadcast request only from a leaf whose device tag reads, at
  the message's epoch, as a device its roster lists, and sends its own only once its leaf is tagged: a newly linked
  device's first broadcast waits for its tag commit instead of going out untagged.
- When the app's account worker publishes a Welcome (an invite's, a new chat's, or a retry of either), the first pass
  now reaches every inbox relay of its recipient, not only the first relay that acknowledged it. Each relay is asked
  on its own. The Welcome is still marked delivered at the first acknowledgement, and the host and the account worker
  do not wait for the other relays. Their answers are recorded once all of them have answered. If the worker stops
  waiting first (at the shutdown bound, a reconnect, sign-out or unlink), nothing more is recorded: those relays stay
  owed and are retried after their backoff, and one that already stored the Welcome answers duplicate. A Welcome whose
  only acknowledgement came from a relay that accepts gift wraps but cannot serve them back no longer depends on a
  retry 30 seconds later, which a closed app never ran. `redeliver_welcome` and runtimes that publish Welcomes inline
  still stop at the first acknowledgement.
- An invite's Welcome whose recipient has no usable inbox relay no longer retries, and records a routing failure, on
  every maintenance pass while it is owed (mdk#2261, in part). Its recipient is retried 10 minutes later, then at
  doubling intervals up to 6 hours; the pacing is kept in memory, so each app start still makes one attempt. Each
  retry uses the recipient's inbox route as the account last loaded it from the local directory cache: MDK does not
  look the recipient's relay list up again, so such a Welcome still goes out only once a new list reaches the cache
  and the route table, in practice through a new invite to that person. The audit records why no route was found:
  `no_eligible_route` for an empty or unusable list, `route_resolution_failed` for no list known.
- A newly linked device no longer waits up to an hour for its siblings' small state, showing a chat the account already
  accepted as an invitation, with an "invited you" notification, when every sibling broadcast within the last hour
  (mdk#3556). A device whose trusted roster lists a device its last broadcast was not made for broadcasts at once, and
  adds that device to a chat only once it has sent the chat's invitation decision. A send that reaches no relay holds
  the Add for a later pass instead of letting the Welcome go first. Invitation decisions now go out before other small
  state, and a winning decision read from an update older than the last broadcast is sent again. While no relay
  acknowledges the decision's page, the Add can still go first and the chat shows as an invitation until the session's
  retry delivers it.
- An admin deleting their own chat message sends an author kind 5, so every client shows it as deleted by its author
  (`DeletionSource::Author`) rather than by an admin. Kind 4891 is for another account's content only.
- A member removed from a chat, or who left it, and then added back gets a kind-1210 "member added" row naming who
  added them, the same row the adder's timeline shows.
- The README now states that chat history imported from another device, and backups, leave out group system rows
  and deleted-message placeholders, and why.
- A locally deleted chat that a newer message brings back keeps the invitation standing it had (mdk#3555): an
  unanswered invitation comes back pending with its inviter, and a sibling Add forwards it as pending, instead of
  showing a chat the user never accepted. A sibling's accept or decline that arrived while the chat was deleted is
  re-applied when it comes back. A chat deleted before this release comes back accepted, as before.
- Automatic rejoin passes epoch-gap-held groups into `prepare_group_recovery_holding` so held device
  groups do not burn recipient rejoin attempts.
- Multi-route groups with an empty-required retained prior route still run epoch-gap visits on their
  servable routes.
- Epoch-gap visits whose required sources all become broken (without a probe), retired, or saturated
  finish with backoff and park visibly instead of staying locked `in_progress`.
- Leaving a stalled epoch onto a `ContestedForkDeferral` clears the superseded older `stalled_epoch`
  intent and pending handoff while still scheduling local convergence.
- `TransportDeferredCapacity` refusals present in both `GroupEvent` and `IngestOutcome` on one
  ingest are observed once instead of twice.
- Existing-key onboarding searches public records without prompting external signers. An inbox relay can request one authenticated check if anonymous checks fail. A stalled signer pauses for reconnection and retry, and repair signing has a deadline (#3725).
- Existing-key setup offers signer reconnection when an external signer cannot authorize an inbox check. If a signed inbox check fails at a relay, Retry can try another relay already listed in the account's inbox declaration.
- Preserve verified relay-list records returned before an incomplete, NIP-67, or `CLOSED` inspection end, classify persistent NIP-67 `auth` hints as `AuthenticationRequired`, classify `rate-limited:` and bare `error:` `CLOSED` reasons as transient, retry transient relay-list lookups once within `CHECK_WAIT`, and fail fast on bare `auth-required:` `CLOSED` replies without an `AUTH` challenge (#3721, #3724).
- Reuse completed kind-10002 EOSE answers on the `Relays` step without redialing declared endpoints, and prevent incomplete lookups from overwriting a newer checkpointed relay list with an older copy or `None` (#3721, #3728).
- Lossless one-click relay repair preserves invalid URLs, unknown markers, and long (>16) NIP-65 lists (marking long previews inconclusive), and copies allowed `r`-tag URLs into `relay` tags on kind-10050 inbox lists while keeping the 16-relay inbox cap (#3727).
- Preserve an unapproved relay repair proposal as `inconclusive` under a bumped revision when one source fails during approval while an authoritative source still confirms the basis is newest (#3722).
- Surface per-relay refusal findings on repair publication and initial KeyPackage publication; offer `CancelRepair` and `EditRelays` after definitive all-target repair refusals, and offer `EditRelays` to update NIP-65 write relays when initial KeyPackage publication is refused (#3723, #3747).
- History-bundle file keys and group-image upload/download records redact `Debug` output and erase key material on
  drop, and SQLCipher salt reads enforce a size cap and omit account paths from errors (mdk#3796).
- An invitation answer refused while the device group's epoch settles goes out on the worker turn after it settles
  also when a maintenance pass in between ends early on a failed read, instead of waiting for the 15 s maintenance
  retry (mdk#3573).
- An invitation answer that a linked device must send again after a fork between linked devices goes out on the
  worker turn after the device group's epoch settles, instead of waiting up to 15 s for the next maintenance pass
  (mdk#3573).
- When a live receive's state save fails, the worker's short retry still runs if a route sync succeeds in between.
  Before, an activity delivered once by that receive waited up to 15 s for the next maintenance pass.
- A device-group message pinned to an epoch is refused before it writes its withdrawal record while this device's
  own device-group commit is still unpublished. Before, each retry in that window wrote a record that could push
  older ones out of the bounded record table.
- An owed invite Welcome with no usable inbox route is delivered once the account worker's lookup of the recipient's
  inbox relay list finds one (mdk#2261): the worker looks the list up after each paced retry that found no route, and
  sends the Welcome without a re-invite.

## 0.19.0 - 2026-11-22

### Breaking changes

- The agent text stream over QUIC (live agent text previews) is removed. Gone: `MarmotAppRuntime::open_agent_publisher`,
  `start_agent_text_stream`, `start_agent_text_stream_with_parent`, `finish_agent_text_stream`,
  `watch_agent_text_stream`, `agent_text_stream_crypto_for_start_event`, `agent_text_stream_exporter_secret` and
  `agent_streams`; `AppClient::agent_text_stream_exporter_secret`; `AgentPublisher*`, `AgentStream*`,
  `AgentTextStreamCryptoContext`, `AgentTextStreamFinishRequest`, `RuntimeAgentStream*`, `StreamStartView` and
  `is_stream_final_event`; `MarmotAppEvent::AgentStreamStarted` and `RuntimeMessageUpdate::AgentStreamStarted`; the
  `AppError::AgentStream*` variants; `AppAgentTextStreamComponent`, `AppGroupRecord::agent_text_stream` and the
  `AGENT_TEXT_STREAM_COMPONENT(_ID)` re-exports.
- A kind-1200 stream start no longer reaches message subscribers and has no timeline row; a stream-final kind-9
  message is an ordinary chat message.
- New groups no longer include the retired agent text stream component (`0x8006`), and the retired `send` and
  `fanout` role capabilities are no longer advertised, so every account republishes its KeyPackage once. Groups that
  already require `0x8006` keep working: support for it and the `receive` role stays advertised, and their record
  carries `0x8006` in `unknown_components`. `AppError::InvalidAgentTextStreamPolicy` is gone.
- `save_message_draft_inputs_if_revision` keeps every attachment the draft holds that the save does not name,
  inline or file-backed, after the named ones in their stored order. Remove one with the new
  `MessageDraftAttachmentInput::Removed(id)`, which also unlinks its file; removing an id the draft no longer holds
  changes nothing. A save from a composer that has not loaded the draft, or that races a staging copy, no longer
  deletes a file it did not know about. Hosts that removed attachments by leaving them out must send `Removed`
  (#3586). `save_message_draft_if_revision` still replaces the whole list.

### Added

- `MarmotAppRuntime::send_thread_message` sends a NIP-22 thread message (kind 1111) with text, attachments or both,
  building the `E`/`K`/`P` root and `e`/`k` parent tags from the parent's row. `TimelineThreadRef` is re-exported.
- Crash-safe tagged sends: `MarmotAppRuntime::submit_tagged_text`, `submit_tagged_reply` and
  `submit_tagged_edit_for_local_send` admit kind-9 text, replies and pending edits that carry application tags inside
  the encrypted event, under `send_tagged_text`'s tag rules (`imeta` refused; a reply's `e`/`q` and an edit's `e` are
  its own). `submit_custom_event` does the same for `send_custom_event`. Each takes a client token like `submit_text`:
  an identical retry after restart returns the original message id while the same account-device and group retain
  the association and its status is not rejected. A retry on another device or after the source expires can create
  another message. `local_send_status` reports its progress,
  and the tags (and a custom event's kind) are part of the request, so a token reused with other tags is refused.
  Untagged submissions keep their existing request hashes.

### Changed

- Thread messages notify like kind 9 (live, background wake and push to other members, also when sent through
  `send_custom_event` or published later from the queue), count as mentions when they mention the account, bring back
  a locally deleted chat like kind 9, advance the sender's read position like a chat send, and carry mention
  identities in conversation presentation. See `docs/marmot-architecture/overview/thread-messages.md`.

### Fixed

- An account whose sign-out a device removal holds no longer retries maintenance every 15 s until the hold lifts.
  Maintenance, the invitation step and device-group due times share one check of whether passes run.
- An invitation answer whose device-group update lost a fork between linked devices is sent again on the worker's
  next turn, not at the next maintenance pass, so the other device shows it within seconds instead of after up to
  15 s (mdk#3573).
- An invitation answer sent in a device-group update on a commit that then lost a fork reaches the other linked
  device again. Branch selection parks such an update with its branch instead of withdrawing it, so it was never sent
  again and the other device kept showing the invitation as pending. A withdrawn device-group commit now owes the
  small state again, and its answers go out on the worker's next turn (mdk#3594).

## 0.18.0 - 2026-11-20

### Breaking changes

- DeviceLinkSnapshot gains `chat_progress`. It reports remaining eligible Adds on the approver and remaining local joins on the new device (#3532). Update Rust struct literals.

- Every build includes multi-device (mdk#2628). The `dev-device-groups` and `unreleased-device-pairing` Cargo
  features are gone: `marmot-pairing` is always linked and the engine may always advertise the device roster.
  `MarmotAppConfig::dev_device_groups` / `with_dev_device_groups` are renamed `device_groups` / `with_device_groups`
  and take effect in every build. Struct literals and builder calls need the new name.
- Device groups are on by default (`MarmotAppConfig::device_groups` defaults to true): the device roster is
  advertised, device linking, linked devices and backups work, and Leave steps a nonlast admin down itself. A host
  that must stay off sets `with_device_groups(false)` in every opener of a root.

### Added

- `AppError::NoUsableRelay` reports a group send none of whose relays MDK may send to, such as relays at
  private-network addresses, in place of `AppError::Publish`; `marmot_session::PublishFailure` gains
  `no_usable_relay`, set when the transport refused every target of a group send before sending (#3305).
- `MarmotAppRuntime::follow_availability_page`, `refresh_follow_availability`,
  `follow_availability_status`, and `cancel_follow_availability` expose bounded direct-follow
  availability (mdk#1996). The account-local projection persists freshness and publication metadata without raw
  KeyPackages; offline pages report `ready`, `unknown`, or a temporary `not_found` and refresh reports aggregate
  partial progress with operation-matched cancellation.
- Opt-in relay telemetry exports `relay_read_back_requests` and `relay_read_back_found`: device-wide, unlabeled
  counts of the read-back REQs sent for pending commits and of the relays that returned the exact event (mdk#2332).
  `RelayTelemetryRollup` gains the matching fields; struct literals need them or `..Default::default()`.
- `MarmotAppRuntime::group_pending_commit` (and `AppClient`) returns `GroupPendingCommit` for the group's own commit
  that has not confirmed yet, `GroupPendingCommitState::Sending` or `Stuck`, with its relays (mdk#2332).
  `AccountDeviceRuntime::pending_commit` in `marmot-session` is its source.
- `MarmotAppRuntime::group_changes_not_delivered` and `acknowledge_change_not_delivered` read and clear
  `GroupChangeNotDelivered` records (mdk#2332); `AppClient` has both too. Host group-change commands name their
  commits, so a rollback after the command returned is recorded.
- Interactive onboarding suggests removing declared relays its check showed can't serve their role (#3449). A
  relay that refused the declared-route check with `auth-required` or `payment-required` while the inspection held
  the account's local key joins retired relays as a removal candidate in `propose_onboarding_relay_repair`.
  Timeouts, unreachable relays, `AccessRestricted`, external-signer refusals and `Unsafe`/`Invalid` entries never
  qualify. On a passed step the preview is strictly `RemovalOnly` and keeps an entry that is the list's last
  allowed route for one of its roles. On a failing step it joins the existing minimal repair, which adds a default
  when a role is left empty. `OnboardingAction::RemoveUnusableRelays` is offered exactly when that preview is
  approvable and removes an entry, including the existing retired-relay cleanup. Every `Removed`
  `OnboardingRelayTagChange` carries `removal_reason` (`OnboardingRelayRemovalReason`). It is advice:
  readiness never depends on it, and cancelling keeps the step's status and the action. A retired-relay preview
  saved by an earlier build has no reasons and still approves.
- Interactive onboarding records an `mdk_onboarding_summary` usage-diagnostics aggregate when a saved checkpoint
  leaves a step in a blocking status (#3440). `ProductFamily::Onboarding` is the new family. Its rows carry only the
  step, status, issue classes, finding context and a bucketed failing-source count. Each attempt counts a distinct
  step, status and issue once, durably and only under consent. The registry revision changes, so a granted receipt
  requires acceptance again.
- `MarmotAppRuntime::start_direct_conversation_with_options` takes `DirectConversationOptions` with a founding
  `disappearing_message_secs`. A new direct conversation carries it in its founding MLS state and Welcome; reuse,
  retry and same-account concurrent starts keep the existing group's duration and roles. `start_direct_conversation`
  is unchanged (#3365).
- File-backed composer-draft attachments up to the encrypted-media blob limit
  (#3431): `stage_message_draft_attachment_file`,
  `read_message_draft_attachment`, `open_message_draft_attachment_handoff` and
  `upload_message_draft_attachments` on `MarmotAppRuntime`, and
  `save_message_draft_inputs_if_revision`, which keeps attachments by id
  (`MessageDraftAttachmentInput::Retained`). Every draft save, clear and delete
  unlinks the files it released before returning.
- `OnboardingDevicePackage::client` carries the sanitized app label from an
  other-installation package's `client` tag (first value only; control, bidi and
  invisible characters removed; at most 64 grapheme clusters and 1024 bytes). It is
  peer-controlled display text, not evidence of which app published the package.
  Older checkpoints read it as `None` (#3438).

### Changed

- The prepared group image status and list (an upload in flight reads `Uploading`), the fresh-start flag and chat
  history imports answer from the published read state, as the 0.17.0 account and group reads do (mdk#3273, #3468).
  History notices and account recovery status follow (#3428), and reads that could answer before the worker would
  (`group_commit_delivery` and `maintenance_status` for an unhydrated group, `quarantined_groups` after a reconnect,
  history notices for an unrecoverable group, the backup-restore watch) now wait for the state the worker would
  give (#3533).
- WN Agent and every other host that opens with `MarmotAppConfig::white_noise()` or `default()` runs with device
  groups on (mdk#2628).
- Runtime shutdown gives Welcome waves still publishing one bound, 2 s after shutdown begins, shared by the runtime and
  every account worker, before it cancels them (#3488). A wave a create or invite started counts from before the host
  hears of it. `shutdown_and_close` still closes storage first, so a wave that settles after the close leaves its
  Welcome owed and the next start sends it once more. Sign-out, unlink and client replacement still cancel at once.
- Destructive sign-out reports a member Leave it could only queue in `group_leave_failures` instead of counting the
  group as left (#3539).
- Background history drains without a standing live tail owe history only through where the drain first saw the
  route, so a drain over slow relays ends instead of polling them continuously; epoch-gap visits are bounded in time
  and passive polling per gap unit is limited (#3541, #3548). `RecoveryStatusChanged` is published when a route's
  catching-up state changes, not a relay's.
- Commit-preparing group commands fail with `AppError::GroupCommitPending` while the group's own commit is pending,
  before the catching-up and undelivered checks and without spending their acknowledgements (mdk#2332). So do a
  member's `leave_group` and `decline_group_invite`. They failed with the engine's untyped refusal before.
  `disband_group` and an admin's leave keep the advisory checks alone.
- `send_message_draft` and captured-media admission match prepared media to
  the draft's attachments after an upload's version normalization (a V1
  upload trims the file name; both versions canonicalize the media type)
  instead of comparing the strings literally (#3431).

- Every job the 15 s maintenance tick ran, other than session maintenance (`run_due_maintenance`), now runs on the
  account worker's own schedule (mdk#2923 step B): local-submission retries, the content-report backfill, legacy message
  promotion, device pairing timers, the compaction and housekeeping batch, the KeyPackage catch-up, push join windows
  and announce/repair retries, and history dispatch. Each runs when an event wakes it and at the deadline its data
  gives; the sweeps that finish (backfill, promotion) run batch after batch until done; pairing runs every 15 s only
  while pairing state exists, and push only while a join window is open, an announce is owed or a repair ask is held.
  History dispatch counts backup deadlines only while backups are configured, so with device groups on and no recovery
  key it runs once at startup and then rests until a history transfer, a restore, or a change to backup eligibility (a
  kept recovery key or a commit to the trusted device group) wakes it. An idle device no longer samples the push fetch
  clock, so its push token change goes out at once as a plain `PushTokenUpdate`, and the announce it owes follows once
  the clock settles: two group messages per group instead of one. A slot withdrawal, a sign-in check that finds the slot
  superseded or emptied, and every maintenance pass wake the KeyPackage catch-up. The tick runs session maintenance and
  the watchdog, which counts a missed wake for each job (`watchdog_missed_wake_*`).
- The attachment, avatar and presentation passes no longer run on every maintenance tick (mdk#2923 step B). Each runs
  when an event wakes it and at the deadline its data gives: the attachment pass at the earliest acquisition `due` among
  its candidates (a request, a lease end, a retry, a deferral or a readmission backoff), an acquisition or partial
  expiry, and at least hourly; the avatar pass at the earliest avatar acquisition `due`. Work no column announces is
  still polled every 15 s while it exists: a staged upload, a row parked for free disk space, a running media sweep
  batch, and presentation rows that cannot be applied yet. An idle account runs none of them. The tick's watchdog also
  checks the passes (`watchdog_missed_wake_attachment_pass`, `_avatar_pass`, `_presentation_pass`).
- Recovery and post-join work run on the account worker's own schedule, not on every maintenance tick (mdk#2923 step B).
  Each runs once when the worker opens, then when an event wakes it (a receive, a convergence pass, a new replay
  generation, a join, maintenance pausing or resuming) and again 15 s later while it still has work. An account with
  nothing owed runs neither. While the adapter is inactive (offline, or no relays) the replay generation never
  authorizes, so recovery keeps its 15 s cadence; since mdk#3238 a repeat pass writes nothing. The tick checks as a
  watchdog that no job with work lacks a wake or deadline; a miss is counted as `watchdog_missed_wake_recovery` or
  `watchdog_missed_wake_post_join`, logged once per job per worker, and the job runs. A rolled-back compaction now waits
  1 minute, then 10 minutes, before its next attempt, instead of retrying on the next tick.
- Account-scoped work wakes only that account's worker (mdk#2923 step B). A chat-list, message, avatar or attachment
  change for one account no longer runs every other account's presentation, avatar and attachment passes; shared profile
  and directory changes and attachment controls still wake every account. The expired private KeyPackage discard reads
  first and opens no writer transaction when nothing has expired, so an idle tick no longer writes the session database.
  New runtime operation `storage_session_write_begin` counts writer transactions on the engine's session connection.

- Session maintenance (`run_due_maintenance`) no longer runs on every 15 s maintenance tick (mdk#3265). The account
  worker runs it at the earliest time its data gives: a periodic rotation or leaf refresh deadline, a self-update
  obligation's phase deadline, a KeyPackage refresh, expiry or relay backoff, a transport fanout's backoff or bound, a
  private KeyPackage expiry, a reinvite retry, or the 10-minute component recheck. A self-update held by an epoch gap is
  due when its 24 h hold ends, and one held by an undelivered commit an hour after that commit's first acknowledgement.
  Work with no stored time (a send failure, an in-memory retry, a rejoin offer, an unrecoverable group, an overdue
  component recheck) retries 15 s after the last run while it lasts, as before; device-group passes have their own
  times (below). KeyPackage
  publication retries now follow their stored backoff (30 s doubling to 1 h) instead of every tick. The due time is
  re-read at most once a second, after a command, a receive, a convergence pass, a recovery turn or a maintenance run,
  and timed as `worker_maintenance_next_due`. The watchdog's own read on each tick is timed apart, as
  `watchdog_maintenance_next_due`. A maintenance run wakes the KeyPackage catch-up only when it changed whether the
  catch-up is due or when it next comes due, so the catch-up's own deadline decides otherwise. The relay-config retry
  after an inactive account (mdk#3263) moves from the tick to the same schedule. The tick's watchdog counts session
  maintenance found due before its deadline (`watchdog_missed_wake_session_maintenance`) and a relay-config retry with
  no deadline (`watchdog_missed_wake_relay_config`).

- With device groups on, an idle account no longer runs session maintenance every 15 s (mdk#3265, after mdk#3361).
  Device-group passes run at their own times: the sign-in check, and once linked the hourly heartbeat, the small-state
  broadcast, private KeyPackage request pacing, a leaving sibling's decision, gap filling and inventory pages. They
  retry 15 s after the last run only while they owe work with no time: something left unsent, held invitation work, a
  device-group event, a small-state edit or a pass that failed. Device pairing runs only while linking is under way,
  not for every settled device group. Deadlines a week or more out (history expiry, inactivity, takeover) ride the
  run the hourly heartbeat brings, so they can be up to an hour late, and a sibling's decline this device cannot
  apply as the chat's last admin waits for the next maintenance run, up to an hour.

### Fixed

- A newly linked device no longer reads traffic stamped up to five minutes after its Welcome as stall evidence
  (#3552). Such pre-join history armed a false epoch gap, which offered a needless Reset Device List (mdk#3536) and held
  device-group work, so the approver added the device to no chats until an unrelated commit (mdk#3535).
- A fresh account no longer fails KeyPackage rotation with "legacy key package replacement is pending" or reports
  `RecoveryRequired` because an early read created its database (#3483, #3509). The account database records that it
  was created empty, and the cutover and the legacy recovery check read that record instead of the file's existence.
  The device-group removal look no longer opens a database that does not exist.
- A linked and then removed device's slot no longer shows as "Rejected on another of your devices" (#3482).
- An invitation answered on one linked device shows as answered on the other within seconds (mdk#3566). The answer is
  sent on the worker's next turn, a sibling's winning answer is applied when it arrives, and the chat then reports
  `GroupStateUpdated`, as a host accept does. Before, each device waited for a maintenance pass, and the receiving device's chat
  list changed only with the chat's next event.

- A sibling Add forwards how this device holds the chat, and the new device's copy shows it the same way (mdk#3546).
  A copy with no invitation generation that is confirmed here arrives confirmed; one with a generation settles through
  its shared decision and can stay pending until that decision arrives (mdk#3556). An unanswered invitation arrives
  pending with the original inviter as `welcomer_account_id_hex` instead of the account itself.

- When a device is linked to an account that already has two or more devices, its approver and the other devices
  no longer both add it to the same chat in the usual case, which forked chats (mdk#3537). While the approver is active
  (heard from, or approving the link, within the last two hours) and the link is under a week old, other devices leave
  the new device to the approver in the chats the approver is in, and gap-fill it there only once the approver goes
  quiet. The approver's direct post-link pass publishes no gap-fill claim, and neither it nor the approver's own gap
  filling adds the device to a chat another device holds a live claim for, whatever that device's slot. No wire
  change. A residual race remains at the hand-off edges, where claims arrive late, and with a sibling running an
  older version, which still gap-fills at once. An approver that keeps sending heartbeats while it cannot add the
  device holds the others back for up to a week.

- A device the user linked and then removed no longer comes back as a new sign-in once its `removed` roster record
  expires. Every device that trusts the device group records the removal when its roster shows the record, drops the
  slot's sign-in, and keeps any publication from before the removal (allowing the directory's future skew) from
  listing it again, a restart included. A later publication in that slot is still a new sign-in. Rejections are unchanged.
- With device groups on, an idle maintenance tick takes no writer transaction again (mdk#3479), whether the account
  holds no device group or a settled one: the history-delivery expiry, small-state pass, private KeyPackage upkeep
  and device-inactivity coverage read first and write only when they have work.
- Reassess retained current-epoch ciphertext after local replay settles before retiring an advanced epoch gap.
  When enough failures remain, persist the successor request before deleting the old request. Failed writes keep
  recovery demand, and secondary outbound retries do not block the handoff. Successive missing commits can recover
  without reopening the account or receiving fresh traffic.
- Emoji discovery applies its 60-set limit after deduplicating coordinates, so overlapping revisions from additional
  relays no longer hide older sets below that limit (#3492).
- The compaction and housekeeping batch looks again 15 s after the account's storage fails to open, instead of resting
  until an unrelated wake. This closes a gap left by mdk#2923 step B.
- Reinstalling the installed version of an emoji set no longer deletes images it already holds (#3464). A verified
  image whose refresh fails or does not fit the byte budget is kept, counts in `installed_count` and is not in
  `skipped`. Newly downloaded images are added, successful refreshes replace the old bytes, and a stored image that
  fails its hash check is fetched again. Installing a different version still replaces the whole set.
- Sticker pack reads (discovery and installed-pack refresh in `sync_sticker_packs`, `fetch_sticker_pack`,
  `install_sticker_pack`, and `fetch_sticker_asset`'s on-demand pack fetch) query the runtime's configured relays as
  well as the account's NIP-65 relays, deduplicated and filtered by the host-safety rule, so a pack only the host's
  relays hold is found. The newest version of a pack among the relays that answered wins; a read that misses a relay
  can keep an older version until a later read reaches it. The installed list (kind 10031) is still read from and
  published to the account's relays only. Emoji set reads (`sync_emoji_sets`, `fetch_emoji_set` and the sets
  `user_emoji_list` points to) use the same relays; the kind-10030 emoji list itself, including through
  `fetch_emoji_set`, is still read from the account's relays only. Share-link hints are the relays that sent the
  stored version of the pack: a relay that was only queried, or sent only a version that lost NIP-01 replacement, is
  never a hint. `transport_nostr::PublicEventFetch` gains `sources` (the relays that sent each verified event); public
  reads verify each event before deduplicating it, so a relay's forged copy can no longer displace the genuine copy
  another relay sent.
- Interactive onboarding keeps a single-device acknowledgment when Continue follows a pause of more than five
  minutes. The stale prerequisite checks and device discovery still run again, but the notice returns only when
  discovery shows another slot, a slot newly carrying a usable package, a new finding or a less complete result
  (#3442).
- Onboarding relay inspections classify a CLOSED `ERROR: auth-required: ...` as `AuthenticationRequired` (not
  `AccessRestricted`), retry the REQ once after NIP-42 authentication when the account can sign, and wait up to 8 s
  for EOSE instead of 3 s. `CHECK_WAIT` is checked at compile time to outlast an inspection (#3439).
- Custom sends of NIP-22 comments (kind 1111 with a numeric lowercase `k` tag) derive mention `p` tags without
  duplicating an existing pubkey tag, including one carrying a relay hint. Author edits of these comments pass
  send admission (#3409).
- Imported-account onboarding no longer strands a relay or inbox list whose check is inconclusive (#3441). Examples
  are a list whose only relay refuses the declared-route probe, or a missing list next to one dead declared relay.
  The step's `RetryableFailure` now offers `EditRelays` and, where defaults can change the list,
  `UseRecommendedRelays`. `propose_onboarding_relays` and `propose_onboarding_relay_repair` accept it, and a lookup
  that found nothing while a source failed adds `DiscoveryIncomplete`. `OnboardingRepairProposal::inconclusive`
  marks a proposal built on an inconclusive check. Approving it no longer needs every source to answer. A declared
  relay or public indexer must answer (the host's discovery relays only when no indexer is searched), and the
  proposal's record must still be the newest any answering source holds. The failed sources stay in the findings.
  Proposals from complete checks keep the all-sources rule, and cancelling a relay proposal keeps the step's
  status.
- Received NIP-22 comments cache their source-epoch media keys, and history bundles carry their attachment file keys
  so comment media remains decryptable after epoch advancement and on devices importing that history (#3409).

## 0.17.0 - 2026-11-15

### Breaking changes

- A download the worker cannot start for lack of free disk now parks as
  `StorageBlocked` with what it needs as its target, instead of retrying
  every 15 seconds as `RetryScheduled`; it is readmitted once free space
  covers that target. Readmission releases parked downloads only while free
  space funds them together, in priority order, so the rest stay
  `StorageBlocked` instead of falling back to a retry timer (#3414). Hosts
  already render `StorageBlocked` as a storage prompt.
- Remove the legacy v4 whole-file audit upload, whose only receiver (the
  retired Goggles service) no longer exists. `post_audit_log_file`,
  `AuditLogUploadResult`, `AuditLogTrackerConfig`,
  `MarmotServiceEndpoints::audit_log_tracker_endpoint` and the upload
  checkpoint are removed. Set recorder source metadata with
  `MarmotAppRuntime::set_audit_log_source(AuditLogSource)`.
  `post_audit_log_tracker_update` now runs only the v5 OTLP pass, and
  `AuditLogTrackerUpdateResult` keeps only `enabled` and `v5`. Startup cleanup
  deletes the orphaned `audit-upload-checkpoint.json`.
- Group creates (`create_group`, `create_group_detailed`, `create_group_with_options*` and the initial-image
  creates) and invites (`invite_members*`) return `GroupMemberResult<T>`: an optional `operation` (the group id,
  `CreatedGroup` or `SendSummary` they returned before) and ordered `member_outcomes` (#1813, #3375).
  `invite_members_with_initial_admins` takes a `MemberResolutionPolicy` and `AppCreateGroupOptions` gains
  `member_resolution`: `Partial`, the default, proceeds with the available members; `Atomic` keeps the
  all-or-nothing behavior and fails with the directory error when any member is unavailable.
  `AppError` gains `CreatedGroupMemberReportUnavailable(group_id_hex)` for a prepared-image create retried
  against an upload consumed before member reports were retained.
- `AppPerformanceSnapshot` drops `account_group_read_snapshot`, and `MarmotAppConfig` drops
  `dev_force_group_read_snapshot_failure` and its builder (#3421): group reads answer from the published read
  state, so the startup group-read snapshot no longer exists.

### Added

- `GroupCommitDelivery::refused_relays` lists the group relays that refused
  the change for good, each a `GroupCommitRefusedRelay` with a
  `GroupCommitRefusalCause`: `TooLarge { size_class }` (the relay's size
  answer, its known limit, or the 64 KiB commit floor) or `Rejected` (any
  other final answer) (mdk#2333). MDK will not deliver the change there, and
  members who read only that relay may not have it.
- `MarmotAppRuntime::discard_failed_send(account_ref, group_id, message_id_hex)`
  securely drops a failed own send from this device without publishing. It
  returns `StillSending` while the group has a send the engine may still
  publish, and `NotFailedSend` for any row that is not a failed own send.
- `MarmotAppRuntime::create_tagged_poll` and `send_tagged_sticker` accept
  reply, NIP-22 thread, and effect tags without changing existing send
  signatures. Poll context cannot override poll fields or exceed 32 total
  tags. Sticker context cannot add a second sticker. Both reject `imeta`
  (mdk#3408).
- `MarmotApp::sticker_pack_share_link(account_ref, coordinate)` builds a
  canonical Sonar viewer link offline with up to eight retained relay
  candidates. New fetch candidates displace older hints; retention and
  sharing apply the current relay safety policy. Packs without usable
  hints use account relays. Hints that exceed the parser's link size limit
  are omitted (mdk#3283).
- The v5 forensic audit log records what the recovery runner does for each group (mdk#2660 phase 4), so an exported
  log shows whether a group keeps trying to catch up, what it thinks it owes, and whether it stopped trying.
  `recovery_runner_fetched` is one row per fetch the runner settles: the group, route and relay (hashed), sweep or
  NIP-77 comparison, its purpose (debt, held capture, epoch-gap visit, post-join collection, repair, re-check), the
  owed window and seconds, the outcome and how the relay call ended, its duration, and what it covered, fetched and
  staged. `recovery_runner_raced` coalesces begins that found nothing owed to at most one row per route per minute,
  and `recovery_runner_changed` records each unit break, failed probe and re-arm, a route suspended or resumed,
  relays retired as gone or reopened, and each remainder the retention floor parks or widens. marmot-forensics adds
  the three v5-only `AuditEventKind` variants, their closed vocabularies (`RecoveryRunnerRoute`,
  `RecoveryRunnerFetch`, `RecoveryRunnerPurpose`, `RecoveryRunnerOutcome`, `RecoveryRunnerFetchEnd`,
  `RecoveryRunnerChange`, `RecoveryRunnerBreak`), `RECOVERY_RUNNER_RACED_WINDOW_SECS`, and their v5 schema and
  validation. Surveys write no rows, and the runner's behavior is unchanged.

### Changed

- A group relay's refusal of a confirmed own change now warns until the user
  acknowledges it, and survives restarts (mdk#2333). `group_commit_delivery`
  names the oldest refused change ahead of any owed one, and returns `None`
  only once no relay is owed a change of yours and every refusal has been
  acknowledged. A refusal makes group changes fail with
  `GroupCommitUndelivered` at once, without the two-minute grace.
  `acknowledge_group_commit_undelivered` now also dismisses the group's
  refusals for good, and the one attempt it admits covers every change owed
  or refused when it was called. A relay's size answer after an earlier
  attempt that may have reached it now ends its retries once the change is
  confirmed, reported as `TooLarge` with no size class, instead of retrying
  it with backoff indefinitely. A relay the host-safety rule refuses is not reported.
- Attachment downloads run four at a time across a runtime's accounts instead
  of one, and each account's media HTTP lane grows from four slots to five so
  one slot stays free for foreground work. A screen of images no longer
  downloads one by one behind a single slot. While free space cannot cover
  four transfers at the largest account limit, they run one at a time as
  before, with the rest left queued.
- `request_automatic_attachment` for queued work moves it ahead of other
  automatic downloads, most recent request first, so what a screen shows
  downloads before background backlog. Taps still go first; state, backoff
  and budgets are unchanged.
- The White Noise deployment drops `https://cdn.hzrd149.com` from new groups'
  media endpoints: it now refuses uploads from unlisted pubkeys. Existing
  groups keep their signed endpoint list until an admin replaces it.
- The coverage ledger no longer raises "history may be incomplete" notices (mdk#3308). Users see a notice only when
  MDK has evidence that messages are missing (an epoch gap the runner's visits exhausted, a maintenance or known-event
  park an upgrade kept) or after a rejoin. `HistoryNoticeCause::UnprovenHistory` stays in the enum for compatibility
  but is no longer emitted; keep exhaustive matches. Notices shown for it before the upgrade leave the list, and
  `dismiss_history_notice` with one of their ids returns `false` and changes nothing. No `recovery_need_changed`
  audit row carries `unproven_history` any more.
- A broken recovery unit (a relay that refused the runner or could not prove a route's history) now probes quietly
  on a timer instead of waiting for the user to dismiss its notice: an hour after it breaks, then on an interval that
  doubles to a day. A probe goes through the runner's ordinary scheduling, budgets, relay cooldowns and account
  breaker, raises no notice and never shows as catching up. Units broken before the upgrade have a probe time in the
  past, so each probes once right after the upgrade. If that probe fails, the wait follows the unit's stored backoff
  step: a unit that broke for lack of progress under 0.16.0 keeps its earlier retry step and usually waits the full
  day, while one that broke on a relay refusal, or a park from the coverage-ledger conversion, starts at step 0 and
  waits an hour, then doubles up to a day.
- Account and group reads answer from the read state the account worker publishes at each quiescent point, on the
  caller's task, instead of waiting in the worker's queue (mdk#3273, #3415, #3421). Each answer is what the worker
  would have given at that publish. The account reads are quarantined groups, KeyPackage status and the owned list,
  maintenance policy and per-group status, commit delivery, and backup restore status and watch; the group reads
  are members, member-id pages, MLS state and its diagnostic form, roster and conversation snapshot, and app
  components. A group read that names a group still awaiting startup hydration asks the worker to hydrate it and
  answers once it has. A forget sent during startup hydration now runs at its place in the worker's command order.

### Fixed

- Outgoing attachment promotion resumes when a running batch finishes after
  an attachment pass skipped it. Productive batches, unfinished pages and
  skipped batches that promoted nothing trigger another pass without waiting
  for the maintenance tick (mdk#3366, mdk#3378).
- `NotificationUpdate.is_dm` follows the chat-list conversation kind for
  messages, group-state notices, and invitations, including pending DM
  Welcomes. Named chats and unknown roster projections remain non-DM
  (mdk#2773).
- Create and invite abort on directory fetch-resource failures instead of
  reporting recipients as `Incomplete` in a successful result (#1813).
  Incomplete relay reads still use per-member recovery. Over-budget published
  member routes stay account-local and do not renew prewarm readiness.
- An inbox relay that refuses NIP-77 comparison (`auth-required` or no NIP-77 support) no longer brings back a
  "history may be incomplete" notice about a second after every dismissal and on every app open (mdk#3308). The inbox
  owes history up to the current second on such a relay, so each quantum after a dismissal was refused again and
  parked under a new revision.
- History the 30-day retention window passed before the runner proved it (a route's parked remainder) no longer
  raises a notice. After the upgrade to the coverage ledger, nearly every chat showed "history may be incomplete" for
  this alone, and busy groups flashed the notice about once a second as live input moved their live edge.
- Archive, forget and delete an external-signer account's chat through its running account worker, as for a
  local-signing account (#3318, #3393). The worker's next save of the chat's record no longer unarchives it, and
  after a forget or delete it no longer answers for the removed group.
- A foreground send no longer waits behind a scheduled retry to an optional relay that withholds its
  acknowledgement: secondary retries now yield to queued direct sends as well as durable admissions (#3368).

## 0.16.0 - 2026-11-12

### Breaking changes

- `AppGroupHydrationQuarantineReason` adds `RewindRestoreFailed` (mdk#3272), reported by the quarantined-groups read and
  the `GroupHydrationQuarantined` group event: a read of past group state could not restore the live group. Neither a
  retry nor a re-join clears it: `retry_hydrate_quarantined_group` returns `false`, `group_recovery_status` omits the
  group's `rejoin_invitations`, and `confirm_group_rejoin` fails as `UnknownGroup` for them. The next account open tries
  to restore the live state. A group with two interrupted rewinds, which reported `GroupRecordLoadFailed`, now reports
  this reason. Exhaustive matches must add it.

- `marmot_app::AppClient` and `MarmotApp::client` are public only under the
  `test-support` feature (mdk#2782). Hosts reach accounts through
  `MarmotAppRuntime`. The new `MarmotApp::sync_account` runs the one-shot sync
  `wn sync` runs: it opens the account's own client, runs one pass and drops
  it. It returns `Err(AppError)` when the open fails and `Ok(Err(SyncFailure))`,
  with the durably applied prefix, when the pass fails.

- `AppClient` (`test-support`) drops eleven methods no build called (mdk#2782): `prewarm_group_member_key_packages`,
  `reply_to_message`, `unreact_from_message`, `unreact_from_message_matching`, `download_group_blossom_image`,
  `start_agent_text_stream`, `start_agent_text_stream_with_parent`, `finish_agent_text_stream`, `send_agent_activity`,
  `send_agent_operation_event` and `send_group_system_event`. Call the `MarmotAppRuntime` method of the same name.

- Rust hosts reach onboarding through `MarmotAppRuntime::account_setup()`, which returns the new `AccountSetup`
  (mdk#2782). `AccountManager`'s twenty onboarding methods moved there with unchanged signatures:
  `onboarding_snapshot`, `subscribe_onboarding`, `begin_onboarding`, `begin_external_signer_onboarding`,
  `run_onboarding`, `retry_onboarding_step`, `set_onboarding_discovery_relays`, `continue_onboarding_without`,
  `propose_onboarding_relays`, `propose_onboarding_profile`, `propose_onboarding_follows`,
  `cancel_onboarding_repair`, `approve_onboarding_repair`, `approve_onboarding_repair_in_epoch`,
  `cancel_onboarding`, `onboarding_recovery_required`, `recover_onboarding`, `propose_onboarding_relay_repair`,
  `acknowledge_onboarding_single_device` and `acknowledge_onboarding_single_device_in_epoch`. Replace
  `runtime.accounts().begin_onboarding(..)` with `runtime.account_setup().begin_onboarding(..)`. The UniFFI and C
  bindings do not change. `AccountSetup<'_>` borrows the runtime; a spawned task clones
  `MarmotAppRuntime` and calls `account_setup()` inside it.

- `MarmotDeployment` adds `relay_event_limits`, a list of `RelayEventLimit { relay, max_event_bytes }` for relays that
  do not advertise their event limit (mdk#2334). MDK sends no group event, Welcome or account-signed event over a
  relay's known limit, which for events over 64 KiB also counts the WebSocket message size a relay's NIP-11 document
  advertises, under any deployment. A send that fits none of its relays fails as `AppError::EventTooLarge`, rolled
  back with nothing sent: a commit, and an invite staged at once whose Welcome fits none of the invitee's inbox
  relays. A group create whose founding Welcome fits none of an invitee's inbox relays fails as
  `EventTooLarge { artifact: Welcome }` before anything is created or sent. A send queued behind an unsettled group
  whose commit every group relay refuses for size, or whose Welcome fits none of the invitee's inbox relays, is
  retired when the group settles, not re-drained, and announced as `QueuedIntentRefused` with reason
  `event_too_large`, the artifact and its size class. Every other event an account publishes (profile, follow and
  relay lists, KeyPackages, the block list, stickers, the backup pointer) goes only to the relays it fits, and nowhere
  when it fits none. The profile, follow-list, relay-list, KeyPackage, block-list and sticker-sync calls then fail as
  `EventTooLarge { artifact: Other }`, and so they do when every relay refuses the event for size itself: a KeyPackage
  publish no longer fails as an `Account` error, `block_user` and `unblock_user` as `BlockListUnavailable`, or
  `sync_sticker_packs` as `StickerRelay`. A block edit retried after an uncertain attempt stays
  `BlockPublicationUncertain`, and a sticker install or uninstall still succeeds, its list owed to the next sync. The
  background backup pass and KeyPackage maintenance log such a refusal as `event_too_large`. A relay with no known
  limit is sent to as before. `MarmotDeployment::white_noise()` sets 2 MiB on White Noise's two relays; `neutral()`
  sets none. Struct literals add the field, and those of `marmot_session::KeyPackagePublishError`, which is not
  `#[non_exhaustive]`, add `event_size_class`; exhaustive patterns add it too.

- `marmot_session::PreparedSessionSend` adds `Refused(Box<AccountDeviceEffects>)` (mdk#2334): an invite whose commit
  fits none of its group relays' known limits, or whose Welcome fits none of its invitee's inbox relays', rolled back
  by `confirm_commit_without_publish_with_audit_context` with nothing sent. Its effects carry the rollback and one
  `PublishFailure` whose `oversized` names the artifact. The enum is not `#[non_exhaustive]`; exhaustive matches add it.

- Runtime performance snapshots time each host read's wait on its account worker, per read class
  (`read_queue_r1` … `read_queue_r9`), and again by the long unit it waited behind (`read_queue_behind_startup_sync`,
  `_catch_up`, `_convergence`, `_welcome_fanout`, `_repair`, `_send`, `_invite_or_create`, `_maintenance`)
  (mdk#3273). `RuntimePerformanceOperation` gains these 17 operations; exhaustive matches add the arms.

- `audit_otlp_sender::AuditOtlpSendResult`, which `MarmotAppRuntime::send_audit_otlp_once` returns in
  `AuditOtlpAttemptOutcome::Sent { receiver, .. }`, drops `Partial` and adds `Rejected { http_status: u16 }`
  (mdk#3300). `Retryable` becomes `Retryable { http_status: u16 }` and `Blocked` becomes
  `Blocked { http_status: Option<u16> }`. marmot-forensics `DeliveryStep` adds `Split`, and `GapReason` adds
  `ReceiverRejected`, `ExpiredUndelivered` and `CursorOverflow`. Exhaustive matches add them.

- `AppError` adds `Nip46(Nip46Error)` (mdk#828), the typed failure of the runtime-owned NIP-46 sessions that
  `nip46_new`, `nip46_login`, `nip46_register`, `nip46_resume` and `nip46_remove` manage. Exhaustive matches must add
  it.

- `MarmotAppRuntime::submit_media_attachments` takes `reply_to_message_id: Option<String>` before its client token
  (mdk#859). Pass `None` for an ordinary media message. A target must be 32 bytes of hexadecimal and is stored in
  lowercase; the composer draft is not read or changed. `upload_media_with_client_token` and
  `upload_media_files_with_client_token` now keep the reply target from a sending request's `e` or `q` tags, and
  reply references with a missing, malformed or conflicting target fail before any upload.

### Added

- `MarmotAppRuntime::start_direct_conversation(account_ref, peer_account_id) -> Result<GroupId, AppError>` reuses
  this account's direct conversation with a hex or npub peer, or creates an unnamed group in which both accounts are
  founding admins (mdk#464). Lookup and creation run together on the account worker, so a retry after a lost response
  or projection failure reuses the canonical group. It restores only that peer's missing direct projection and
  announces the restored row. A matching canonical group that cannot be hydrated fails the call rather than being
  duplicated. Removed or disbanded copies do not block a new one. Starting a chat with yourself fails as
  `GroupCreateIncludesCreator`. The returned id is not a Welcome delivery acknowledgement. `create_group*` and the
  admin roles of existing conversations are unchanged.

- `MarmotAppRuntime::account_relay_liveness(account_ref) -> Result<Vec<RelayLiveness>, AppError>`,
  `subscribe_relay_liveness(account_ref) -> Result<RuntimeRelayLivenessSubscription, AppError>` and
  `reconnect_relay(account_ref, url) -> Result<RelayLiveness, AppError>` show each relay configured for an account
  (default, bootstrap, NIP-65 and inbox relays, canonicalized) with its own pool's state (mdk#329). `RelayLiveness` has
  `url`, `status` (`RelayLivenessStatus::{Unknown, Connecting, Connected, Offline}`), `last_attempt_unix: Option<u64>`
  and `last_error: Option<String>`, the SDK's connection-error category. Reads never dial. A relay not yet observed is
  `Unknown`. The subscription's `snapshot` comes first; `recv()` yields later complete lists, may skip intermediate
  ones, and returns `Ok(None)` after `close()` or runtime shutdown. `close()` does not disconnect relays.
  `reconnect_relay` dials only a configured relay through the account pool's dial checks, keeping that relay's roles and
  owners, and fails for any other URL. Aggregate relay health and diagnostics are unchanged.

- `MarmotAppRuntime::audit_delivery_status()` returns one `AuditDeliveryStatus` per account (mdk#3300): last success,
  `last_failure: Option<AuditDeliveryFailure>` (`AuditDeliveryFailureKind` and the receiver's `http_status`),
  `consecutive_failures`, `rejected_batches`, `paused` and `backlog: Option<AuditDeliveryBacklog>`. It reads small
  local files and never dials. A receiver block pauses automatic delivery for that account, across restarts with the
  same configuration; a changed destination, endpoint or token, or `post_audit_log_tracker_update`, lifts it.

- `MarmotAppRuntime::audit_log_retention` and `set_audit_log_retention(AuditLogRetention)` (also on `MarmotApp`) read
  and persist local audit retention (mdk#3300): `max_age_days` clamped to 1-30 and `max_bytes_per_account` to at
  least `AUDIT_LOG_MIN_MAX_BYTES_PER_ACCOUNT` (16 MiB). The setter returns the stored, clamped value and requests a
  sweep. Also new: `AUDIT_LOG_MAX_AGE_DAYS` and `AUDIT_LOG_DEFAULT_MAX_BYTES_PER_ACCOUNT`.

### Changed

- Local audit files have a per-account size budget, 256 MiB by default (mdk#3300). Above it, retention deletes the
  oldest sealed segments that v5 delivery accepted or will never send (no v5 cursor, v4 or another identity's
  files, or lost to cursor overflow); undelivered data is deleted only by age or an explicit clear. Checks run at
  startup, hourly, and after recording activity and delivery passes, at most every 30 seconds.
- v5 audit delivery treats `409` as retryable and `400`, `413` or `422` as a rejection that bisects the batch and
  skips only the isolated record with a `ReceiverRejected` gap (mdk#3300). Automatic passes skip a paused account and
  count it in `blocked_accounts`.

### Fixed

- `decline_group_invite` no longer leaves the group after its caller stopped waiting (#3031). A decline still queued
  on the account worker when the call returned `AppError::AccountWorkerResponseTimedOut`, or was cancelled, used to
  run later, and an accept sent in the meantime then failed with `GroupInviteNotPending`. Such a decline is now
  dropped unrun. A decline the worker has already started still completes.

- Wiping or removing a generated identity whose setup was still publishing in the background no longer mints a new,
  unrequested account (whitenoise-ios#1302). Each background retry now continues only its own account. It stops once
  that account is removed, signed out or set up. `sign_out`, `sign_out_and_wipe` and `remove_account` stop the
  attempt in flight before their first stage, so nothing publishes after the KeyPackage withdrawal. A teardown that
  fails or is cancelled leaves the setup to resume. `sign_in_account` resumes a generated setup that its sign-out
  stopped.

## 0.15.0 - 2026-11-09

Multi-device accounts in groups, automatic rejoin, recovery-owned account history, typed chat-list queries, advanced
timeline search, Sonar-compatible stickers and NIP-51 emoji sets. See the [release
notes](../../docs/release/0.15.0.md) and the [0.14.0 → 0.15.0 upgrade guide](../../docs/integration/0.15.0.md).

Rust hosts: `cgka-session` is now `marmot-session`, which also takes the runtime half of `marmot-account`
(`AccountDeviceRuntime`, `AccountError`, `MaintenanceTiming` and the KeyPackage publisher, routing and effect types).
Many exhaustive enums and structs gain variants and fields (`AppError`, `MarmotAppEvent`, `HistoryNoticeCause`,
`RuntimePerformanceOperation`, `MarmotAppConfig`, and group, timeline and chat-list records), so exhaustive matches
and struct literals must adopt them. Account storage migrates from schema 116 to 201 on first open; downgrade is
unsupported. New groups founded by 0.15 devices require the account-devices component, so pre-0.15 clients cannot be
invited into them. Building from source needs the Odin compiler (mdk#3214).

### Breaking changes

- Account storage migrates from schema 116 to 201 on first open. A 0.14 build cannot open the migrated database, so
  downgrade is unsupported; keep a device-local copy of the account directory before upgrading.

- MDK now advertises `marmot.group.account-devices.v1` (0x800d) (mdk#2628).
  New KeyPackages list it. A device whose published KeyPackage does not
  replaces it in the same slot at its next maintenance, holding the old one's
  key for 24 hours as after any refresh. Its leaf in each group it is already
  in gains the component through the randomized refresh of stale leaves: each
  group draws its own time within five days, and the refresh is an ordinary
  self-update that keeps every component the group requires. Under the
  engine's creation rule, a group founded only by devices that advertise
  0x800d now requires it, so a device on an older build can't be invited into
  it. Upgrades never add it to an existing group, and the same-account send
  intents stay out of the app API. A device that advertises it can join a
  group that requires it, and a device that does not can still be invited into
  any group that does not.

- Building `marmot-app` (and anything that depends on it) from source now needs the Odin compiler: `marmot-markdown`
  parses Markdown in Odin, and Rust keeps only the AST and the bridge (mdk#3214). `scripts/install-odin.sh` installs
  the pinned version, or set `ODIN`. Public module paths and serialized ASTs are unchanged.

- `cgka-session` is now `marmot-session`, which also takes the account-device
  runtime from `marmot-account` (mdk#2602). `cgka_session::*` and the
  runtime's `marmot_account::*` paths, such as `AccountDeviceRuntime`,
  `AccountError` and `MaintenanceTiming`, move to `marmot_session::`;
  `marmot-account` keeps account homes and secret storage. Types keep their
  names, and the `marmot_app` re-exports are unchanged.

- `marmot_session::AccountDeviceSession` and `IngestEffects` are public only under `marmot-session`'s `test-support`
  feature (mdk#2602). `AccountDeviceRuntime::open(config, transport)` is now the only production way to open an
  account-device runtime: `AccountDeviceRuntime::new`, `session()` and `session_mut()`, public in 0.14, now compile
  only under that feature. Session reads go through runtime methods with the same signatures, and snapshot reads
  through `GroupAuthorityView::with_group_authority_snapshot`. Three session methods that nothing called are gone from
  the session: `set_message_draft_commit_observer`, `delete_key_package` and `create_group_with_audit_context`; the
  runtime keeps its own `create_group_with_audit_context`. `SessionError::Storage` is removed; that failure is now
  `SessionError::Engine(EngineError::Storage)`.

- `marmot_session` effect types add fields; they are not `#[non_exhaustive]`, so struct literals and exhaustive
  patterns add them: `PublishWork::AutoPublish` adds `welcomes` (mdk#2683), `PublishedApplicationMessage` adds
  `publication_observation` (mdk#2905), `PublishFailure` adds `oversized` (mdk#2993), `WelcomeDeliveryFailure` adds
  `size_class` (mdk#2993, mdk#2999) and `KeyPackagePublishError` adds `artifact_unusable` (mdk#2643).

- `KeyPackagePublisher` adds `delete_key_package_event` with `KeyPackageEventDeletion` (mdk#2748). Its default, like
  the default `withdraw_key_package_slot`, returns an unexposed error, so a host's own publisher must implement both
  for sign-out and foreign-slot cleanup to reach relays.

- `transport_nostr_adapter` drops owner-granted replay capture: `capture_replay` on `NostrTransportAdapter` and
  `MarmotRelayPlaneAccountAdapter`, `ReplayCapturePlan`, `ReplayCaptureOutcome`, `ReplayCaptureToken` and
  `ReplayEndpointView::capture_token` are removed. Account history belongs to the recovery runner (mdk#2660), fenced
  through `fence_replay` with `ReplayFencePlan`.

- `NostrSdkNotification` adds `Disconnected`, and its `Replay` adds `connected_at` (mdk#2660). `DirectoryFetchOutcome`
  adds `complete_endpoints` (mdk#2628). Exhaustive matches and struct literals add them.

- `AppError` adds 19 variants; update exhaustive matches: `GroupCreateAdminNotMember` for founding admin references
  outside the founding membership; `GroupInviteIncludesInviter` for an invite that names the inviter's own account,
  refused before anything is sent, since MDK adds the account's own devices itself (mdk#2628); `EventTooLarge` (see
  below); `InvalidChatListQuery` (mdk#2983); `ExperimentalDeviceGroupsRequired` (see below) and
  `DeviceGroupRefused(code)`, a refused device-group action with a fixed, identity-free code (mdk#2628); the sticker
  errors `InvalidSticker`, `StickerNotFound`, `StickerRelay`, `StickerImport` and
  `StickerExternalSignerImportUnsupported` (mdk#875); and the emoji-set errors `InvalidEmojiSet`, `EmojiSetNotFound`,
  `EmojiSetNetwork`, `EmojiImageTooLarge`, `EmojiImageUnsupported`, `EmojiSetLimit`,
  `EmojiSetChanged { current_event_id_hex }` and `EmojiSetInstallCancelled`.

- Surface conclusive all-target event-size refusals as `AppError::EventTooLarge` with a coarse artifact and size class
  (mdk#2993). Transport and account errors that are such refusals now arrive as this variant. Mixed, ambiguous and
  message-only KeyPackage failures remain generic; publication/Welcome lifecycle is unchanged.

- Retain a best-effort coarse size diagnosis on canonical creates or confirmed Adds whose Welcome remains owed, in
  pending queries and the existing once-per-process notice. Legacy size reasons, including `EventTooLarge`, explain
  the observed attempt; earlier exposure can be unknown after a crash or expired bookkeeping. Later coarse retries may
  replace the cause with Unknown without changing membership or debt. `PendingWelcomeDelivery` and
  `MarmotAppEvent::WelcomeDeliveryPending` gain an optional `size_class` (mdk#2999) and the account index gains
  nullable migration 0177; retry/rollback policy and wire formats stay unchanged.

- With device groups off, opening an account that holds or is joining a device group now fails with
  `AppError::ExperimentalDeviceGroupsRequired` before its session hydrates, drains, subscribes or sends (mdk#3012).
  An ordinary opener of an experimental root, such as a push extension, used to read that group's messages and lose
  them for every opener; an app built with the `dev-device-groups` feature and
  `MarmotAppConfig::with_dev_device_groups(true)` opens such an account. Accounts without a device group are
  unchanged.

- `HistoryNoticeCause` adds `UnprovenHistory` and `BeforeRejoin`, and `MarmotAppEvent` adds
  `RecoveryStatusChanged { account_id_hex, account_label }` (mdk#2660). Exhaustive matches add arms for them.

- `MarmotAppEvent` adds `LinkedDevicesChanged`, `KeyPackageRefreshOverdueChanged`, `UnrecognizedSignInsChanged`,
  `CompromiseWarningChanged`, `DeviceLinkChanged`, `ChatHistoryImportsChanged` and `DeviceUnlinked`, each
  `{ account_id_hex, account_label }` (mdk#2628). They serve experimental device groups (below). Exhaustive matches
  add an arm for each.

- `GroupEvent` adds `QueuedIntentRefused { group_id, intent_id, intent_kind,
  reason }` (mdk#2694), forwarded to hosts as `MarmotAppEvent::GroupEvent`.
  Exhaustive matches add an arm for it.

- `GroupEvent::MessageReceived` adds `sender_leaf_index` (mdk#2611), which push repair ranking needs; hosts always
  receive `None`. Patterns that name every field add it or `..`.

- `SelfMembership` adds `DeviceRemoved` and `ConversationParticipation` adds
  `DeviceRemoved` (mdk#2628 item 3.6b): this device's leaf was removed from a
  chat the account stays in through another of its devices. It is not a
  removal of the account from the chat, so hosts show no "removed from group"
  notice; the chat lists with the departed chats and takes no sends.
  Exhaustive matches add an arm for each. `AppGroupRoster::roster_revision`
  now steps by four per epoch, so each membership changes it.

- Runtime performance snapshots time each phase of a maintenance tick (`worker_maintenance_*`), the passes and
  blocking batches a tick sets off (`worker_presentation_pass`, `worker_avatar_pass`, `worker_attachment_pass`,
  `worker_media_sweep`, `worker_upload_promotion`), and each full native replay synchronization by its trigger
  (`replay_sync_*`), and skipped projection checkpoints (`projection_checkpoint_skipped*`), so a profile of an idle
  account can name where its CPU goes (mdk#2923). `RuntimePerformanceOperation` gains these 24 operations; exhaustive
  matches add the arms.

- `MarmotAppConfig` adds `dev_device_groups` (`with_dev_device_groups`, mdk#2628) and `device_platform`
  (`with_device_platform`); struct literals add them or use `..Default::default()`. `dev_device_groups` takes effect
  only in builds with the `dev-device-groups` feature. The test-policy field `dev_fail_invite_welcome_intent` and its
  builder are removed (mdk#2628).

- Remove `MarmotAppConfig::dev_epoch_backfill_retry_backoff_ms` and its builder, which paced the deleted old
  recovery owner's retries (mdk#2660). No binding exposed it.

- `MarmotDeployment::key_package_client_preference` and `KeyPackageClientPreference` are removed (mdk#2628), as is
  `nostr_directory::DirectoryConfig::key_package_client_preference`. `MarmotDeployment::white_noise()` no longer ranks
  White Noise clients first and Amethyst last. The KeyPackage `client` tag no longer ranks invite candidates; it is
  still published when `key_package_client_name` is set.

- `AppCreateGroupOptions` adds `initial_admins` for founding co-admin selection.
  Add the field to exhaustive struct literals, or use `..Default::default()`
  to retain creator-only admin defaults.

- A leave that the selected branch blocks (this account is the last active admin) is shown and can be cancelled
  (mdk#3014, D116). `AppGroupRecord` and `ChatListRow` gain `leave_blocked`; the chat still reads as `Leaving`.
  `ConversationAuthority` gains `leave_blocked` and `ConversationCapabilities` gains `can_cancel_leave`; struct
  literals need them. New `MarmotAppRuntime::cancel_leave` cancels the leave on this device only, refused with
  `LeaveNotBlocked` otherwise; the chat reads as joined again and queued work drains. A shared Decline is untouched.

- An admin account's User Leave, including declining an invitation that made it an admin, is refused with
  `AdminCannotSelfRemove` before anything is written or sent, until the host demotes it (`self_demote_admin`), as in
  0.14 (mdk#3014). Only with experimental device groups on does Leave take a nonlast admin account off the admin list
  itself before its SelfRemove, refusing the last admin on every device (mdk#2628 D99, mdk#2925).
  `ConversationAuthority` gains `admin_leave_steps_down`, filled from the new `MarmotApp::admin_leave_steps_down`;
  struct literals need the field. Without it, `requires_self_demote_before_leave` is true for an admin and `can_leave`
  false, as in 0.14.

- Uploaded media references carry local `source_epoch_identity` provenance.
  Preserve it through host storage and reference round trips. Media and custom
  reaction sends require that exact upload branch, including a branch switch at
  the same epoch number, and refuse missing or stale provenance with
  `MediaReferenceStaleEpoch`. Older and received references remain downloadable;
  upload their verified bytes again before sending. The `imeta` wire format is
  unchanged. Attachment-bearing reactions receive the same engine pin and
  no-retention guarantee as media messages (mdk#2840, mdk#2151). Rust callers
  constructing `MediaAttachmentOutcome::Accepted` box its `reference`; the
  Swift, Kotlin, and C outcome shapes are unchanged.

- A peer's reaction settles a send whose publish was judged to have reached
  no one (mdk#1291). `TimelineMessageRecord` adds `recipient_confirmed`; a
  confirmed row is delivered, with no `invalidation_status`, and its change
  arrives with `TimelineUpdateTrigger::DeliveryOrSendStateChanged`.

- Advanced timeline search (mdk#3245): `TimelineMessageQuery` adds `sender`, `since` (inclusive), `until` (exclusive),
  `attachment_type` (`TimelineAttachmentType`, read per `imeta` tag), `search_wall_clock` and `cursor_group_id`,
  applied before the page limit. An account-wide wall-clock search pages by time with a group tie-breaker. Struct
  literals add the fields or use `..Default::default()`.

- Remove the `first`/`last` storage cursor fields from `ChatListWindowSnapshot` (mdk#2983). No binding exposed them and
  no command consumed them; a window keeps its place by anchor chat ID.

- More records gain fields; struct literals add them: `AppGroupMemberRecord` and `AppGroupRosterMember` add
  `device_count` (mdk#2628, see Changed), `AppGroupMlsState` adds `convergence_parked` (mdk#2684, see Added),
  `ChatListMessagePreview` and `TimelineReplyPreview` add `tags`, and `NotificationUpdate` adds `sticker` (mdk#875,
  see Added).

- Experimental device groups change some types in every build (the behavior is described under Experimental device
  groups below): `WipeOutcome` adds `groups_left_to_siblings` and `siblings_not_reached`, `ManagedAccount` and
  `marmot_account`'s `AccountSummary` add `unlinked`, `AccountHomeError` adds `AccountUnlinked`, and
  `TimelineMessageRecord` adds `imported_from` and `history_import_provenance` (`HistoryImportProvenance`, set on rows
  a history transfer or backup restore imported). Exhaustive matches and struct literals add them.

- `marmot_app::product_analytics::configure_product_analytics_from_environment`
  no longer resolves (mdk#2627). Hosts call the same function as
  `marmot_app::configure_product_analytics_from_environment`, as before.

- `MarmotApp`'s `DirectoryObserver` implementation records directory
  operations through a `marmot-app` type that wraps `ProductObservation`, so
  the impl survives the collector's move to its own crate (mdk#2627). Its
  `Observation` associated type is that wrapper, and `ProductObservation` no
  longer implements `DirectoryObservation`. Directory operations record
  exactly as before.

- `MarmotApp::group_push_debug_info` is now crate-private (mdk#2622); hosts read the view through
  `MarmotAppRuntime::group_push_debug_info` or the bindings, whose fields keep their shape.

### Added

- Sonar-compatible stickers (mdk#875): `MarmotApp::sticker_packs`, `sticker_pack`, `fetch_sticker_pack`,
  `sync_sticker_packs`, `install_sticker_pack`, `uninstall_sticker_pack` and `fetch_sticker_asset` discover, sync,
  install and uninstall sticker packs and fetch sticker images, and `MarmotAppRuntime::send_sticker` sends one.
  `sticker_ref_from_message` and `sticker_ref_from_tags` read a typed kind-9 sticker reference from a received
  message, and the `AppSticker*` types are re-exported. Public pack fetches need no registered signer. Sync continues
  public pack refreshes when the installed-list read is incomplete, and refreshes cached installed packs whose
  replacements fall outside the recent discovery window; publishing the installed list still requires a complete read
  from every account relay. External-signer installs and uninstalls prepare event IDs and finish signing before
  changing local intent, so a refused signature leaves pending changes untouched. Downloads check nested WebP
  bitstream dimensions against each animation frame before returning bytes. `import_signal_sticker_pack` validates a
  Signal pack link and then refuses it with `StickerImport`, without dialing, until its fetch can be pinned.
  `NotificationUpdate.sticker` carries the reference of a sticker notification, and chat-list and reply previews carry
  their message's `tags` so hosts can read one there too.

- Add NIP-51 emoji sets (kind 30030, mdk#3022): text-only discovery and `naddr`/coordinate fetch, a read-only view of
  the account's kind-10030 list, and local install snapshots that pin one set version and store each emoji's validated
  bytes and SHA-256. Image bytes come only from `install_emoji_set` and `fetch_emoji_set_asset`, over the hardened
  public-host fetch. Sticker image inspection moves to a shared inspector that also reads JPEG; stickers still refuse
  JPEG.

- Emoji set image downloads are bound to the version the user was shown (mdk#3043). `install_emoji_set` takes
  `expected_event_id_hex` and an `&EmojiSetInstallControl`; `fetch_emoji_set_asset` takes `expected_event_id_hex`.
  Another stored version fails with `AppError::EmojiSetChanged { current_event_id_hex }` before any download, and
  install no longer fetches a set that is not stored (`EmojiSetNotFound`). The control reports progress and cancels; a
  cancelled install, or one stopped by runtime shutdown or storage close, fails with
  `AppError::EmojiSetInstallCancelled` and stores nothing. Add `fetch_emoji_set_cover` for a set's cover image. Any
  `image/*` response type is now accepted and the bytes decide the format; only non-image types (`MimeMismatch`) are
  refused. `emoji_sets`, `emoji_set`, `installed_custom_emoji` and `read_installed_custom_emoji` are async and read on
  the blocking pool, as do the account and storage reads before and after install, preview and cover downloads.

- Custom emoji reaction artwork is available through the bounded local
  `MarmotAppRuntime::reaction_attachment` lookup (mdk#2151). Pass its original
  message/source/slot to host-managed acquisition and opaque local reads.
  Reaction-only media preserves its authenticated source-epoch key; deletion,
  retraction and convergence withdrawal revoke its acquisition source.

- Add typed chat-list queries (mdk#2983): a `ChatListView` plus an optional `ChatListFilter` (`All`/`Any`/`Not` over
  scope, unread, manual unread, mention, pinned, pending leave, disbanding, draft, pending/failed send and group-ID
  conditions), matched in SQL before paging. `open_chat_list_window`, `chat_list_ids` and `revalidate_chat_list_ids`
  now take `impl Into<ChatListViewQuery>`, so fixed-view callers compile unchanged and list, count and select all
  agree. Bounds (8 levels, 64 nodes, 500 group IDs) and malformed node lists return
  `AppError::InvalidChatListQuery` before any read. A draft-filtered window re-reads on any draft change in the
  account. No schema or wire change.

- Add select all for the native chat-list views (mdk#2983): `MarmotAppRuntime::chat_list_ids(account, view)` returns
  every chat ID in the view in display order, beyond any open window, and `revalidate_chat_list_ids(account, view,
  ids)` returns the still-eligible subset in the caller's order, never adding chats. Pending base rows return
  `ChatPresentationNotReady` instead of a partial list. No schema or wire change.

- Chat-list queries can filter by conversation kind (`ChatListCondition::Direct`, `Group`) and mute (`Muted`)
  (mdk#2983). A window whose filter tests mute re-reads at the next mute expiry among the chats in its view, so a
  chat leaves or enters it at its expiry even when it is off screen. Windows and select-all read mute at the same
  time as each row's `muted`. Additive.

- Chat-list queries can search chat text with `ChatListFilter::Text` (mdk#2983): title, group name, description and a
  direct chat's peer profile names, trimmed and lowercased like user directory search, as a literal substring.
  Localized fallback titles are not searchable. While any chat in the query's view has pending presentation, or the
  account's profile catch-up is behind the shared directory, a text query is not ready (`ChatPresentationNotReady`,
  never a partial set); each read first runs a few bounded steps of the profile catch-up and prepares one batch of
  those chats, so no running account worker is needed, and a text window re-reads on any profile change. Presentation
  preparation now passes the peer's profile names to storage, and an upgraded account re-prepares every chat's
  presentation once in the background. Additive.
  Window preparation stores a chat's presentation only if the account's profile catch-up did not move while it was
  prepared, so a peer's profile change made during that preparation is no longer lost for that chat.

- Chat-list select-all can search message text with `ChatListFilter::MessageText` (mdk#2983): chats with a visible
  chat message or poll question containing the text, by the chat-text rule. `chat_list_ids` and
  `revalidate_chat_list_ids` accept it; `open_chat_list_window` refuses it with
  `InvalidChatListQuery(MessageTextInWindow)`, since its cost grows with history. It is not ready
  (`ChatPresentationNotReady`) while the account's content-report backfill is owed. Timeline search now lowercases
  by Unicode rules too, so it finds the messages that made a chat match. Additive.

- Account workers automatically rejoin durably and natively `Unrecoverable`
  group copies through an authenticated account-inbox handshake. A healthy
  current admin device replaces only the authorized device leaf and sends a fresh
  Welcome after Commit confirmation. Retry state survives interruption;
  stored history remains. Each grant binds one coordinating device, even on
  a shared account inbox. Usable forks still require explicit consent, and
  removed members cannot use this path to reenter.
  Explicit Repair rearms eligible parked episodes through the runtime's
  authorization and budget checks. Hosts receive the status change before
  Repair returns, even when history coverage remains unproven.
  Linked-device recovery sets the device's tag signature key and announces
  the replacement KeyPackage before publishing it. Host-held device groups
  defer those writes. Roster and replacement-Commit effects reach the app even
  if a later recovery control publication or journal write fails.
  Confirmed Commits retain independent Welcome retry deadlines while secondary
  relay targets retry, without letting later outbound work overtake them.
  Recovery Welcomes stay scheduled in a live runtime after an expired transport
  attempt, rather than waiting for reopen.
  Authenticated recovery and pairing controls retain their private classification through runtime ingest.
  Completed processing and runtime errors produce neither invitation metrics
  nor Welcome audit observations for those controls.
  Automatic rejoin announces committed recovery-status changes even when preparing a later group fails
  (mdk#3219). Unreadable statuses also queue a host refresh. The preparation error is preserved, and retry
  budgets are unchanged.

- A rejoin settles the recovery ledger once (mdk#2660 row 11). When a replacement Welcome installs a new copy of a
  group (its install epoch moved and its join epoch was reset), the recovery runner's next debt turn retires what the
  group's routes owed or parked below the new copy's standing floor as before this copy, never as coverage, and the
  group gets one `HistoryNoticeCause::BeforeRejoin` notice. A restart raises no second one; dismissing it retires
  nothing further. Retired spans stay in the relay re-check, loss inside them reopens them and explicit repair re-arms
  them. A relay first carried after the rejoin owes only from the floor too. Nothing else makes the rejoined group owe
  below the floor again: goal widening, the post-join collection and every epoch-gap visit stop there, and only loss,
  explicit repair, or a released or given-back event's own second reach below it. The Welcome time alone still retires
  nothing. A group's history proof (the device-group inactivity clock's "caught up") no longer counts what a rejoin
  retired. Rejoin notices are not written to the forensic audit.

- `MarmotAppRuntime::account_recovery_status(account_ref)` returns an
  `AccountRecoveryStatus`: the groups whose history is still being fetched,
  whether the inbox's is, and every notice as `history_notices` lists them
  (mdk#2660). Re-read it on `RecoveryStatusChanged`.

- Audit v5 `recovery_need_changed` rows gain cause `unproven_history`: a
  coverage-ledger route's notice, shown and dismissed, with the route's
  one-way tag as `obligation_ref` (mdk#2660). Strict v5 receivers must accept it.

- An admin can turn on `marmot.group.account-devices.v1` in an existing group
  (mdk#2628). `AppClient::enable_account_devices` and
  `MarmotAppRuntime::enable_account_devices` send one admin Commit, only when
  the user asks; MDK never turns it on by itself and no member can turn it
  off. `account_devices_activation` answers whether the group is eligible
  with an `AppAccountDevicesActivation`, aggregate only: it never says which
  members or devices hold the group back.

- `AppGroupMlsState.convergence_parked` reports a group whose convergence
  pass spent its failure budget (mdk#2684). Show it as stuck syncing until
  new group activity arrives or the user retries;
  `retry_group_convergence` grants the parked pass one more attempt, and a
  `GroupStateUpdated` follows a scheduled pass that parks.

- The crate root re-exports `AccountError`, `SessionError`,
  `AccountIdentityProofRequest`, `AccountIdentityProofSigner`,
  `OversizedArtifact`, `OversizedEvent` and `EventSizeClass`, so hosts
  reach the lower stack's error and signer types through `marmot_app`
  (mdk#2602).

- `AccountError` adds `KeyPackageAnnouncementPending` (mdk#2628), and `AccountError::as_engine_error` and
  `SessionError::as_engine_error` are new (mdk#2602). `AccountError` is `#[non_exhaustive]`, so this is additive.

- A device whose invite adds members now sends the group a push snapshot
  once the Commit merges (mdk#2611): kind 448 lists of every token record it
  holds, other members' included, and kind 449 lists of every tombstone that
  kept its owner-signed removal. Entries go out exactly as their owners signed
  them, so a new member learns the tokens of members who are offline. Lists
  are split so each published group message fits 64 KiB with at most 32
  entries. A device that holds neither sends nothing. The owed snapshot is
  recorded before the invite's Commit is staged or queued, so a restart still
  sends it once the Commit merges, and a Commit that rolls back owes none.

- Devices now send push announces (mdk#2611): a kind 447 whose `have` names,
  by the first 8 bytes of each record digest, every token record and tombstone
  the device holds in the group, so members can later send it what it lacks.
  An announce carries the device's own current records, or `tokens: []`, and
  `have` lists as many as fit 4,096 elements and the 64 KiB message size, own
  records first. Records whose stored digest does not verify are left out.
  A device announces:
  - once its join window in a group ends, when two minutes during which it
    could fetch have passed since its join completed (the group stable and
    its post-join history fetch ended), whether or not a snapshot came;
  - instead of a plain self-update when it shares a new or changed record of
    its own after the window, which a group's creator never has; and
  - with the next group message it sends there once seven days have passed
    since its last announce, or when it has never announced there.

  A device can fetch while a relay is connected and its client's catch-up has
  run: every endpoint of the account's live subscriptions has served its
  stored history, or, five minutes after the client opened, any subscription
  has been served by one. No announce goes out until the client has watched
  the device able to fetch for 15 seconds; a record changed before then is
  shared in a plain self-update and announced after. Inside the window, and
  when re-sharing an unchanged record after a member add, a device shares in
  plain self-updates, with no `have`. The window opens when a Welcome
  installs the group and survives a restart. Every other announce owed is
  stored before it is sent, so one the outbox drops, or one deferred until
  the catch-up has run, is still sent after a restart; a published announce
  built since settles it, and a new Welcome drops it. When the join window
  or the device's stored records cannot be read, or the announce a new or
  changed record owes cannot be recorded, nothing is sent in that group: the
  share stays pending and its retry decides again. Only a published announce
  counts: one left in the outbox counts once the outbox publishes it, and no
  other is sent in that group meanwhile. Incoming announces are
  applied as before, as a self-update or a request.

  Known limits, each costing at most a stale or repeated announce:
  - whether a device can fetch is judged for the whole account, not per
    group, so a group whose relays are unreachable still counts window time;
  - after the five-minute timeout, the catch-up counts as run once any
    subscription was served, so an announce may name less than a slow relay
    would have brought;
  - an announce held in the outbox when the client restarts is owed again,
    so the outbox may publish it as well as its replacement.

- Members now repair what an announce lacks (mdk#2611). A device that
  receives an announce, or a request (a kind 447 with an empty or missing
  `tokens` and no `have`, taken as an announce whose `have` is empty), works
  out which records and tombstones it can relay that the announce does not
  name, once the announce's own entries are applied. Every leaf but the announcer's is
  ranked by SHA-256 of the announce's event id and the leaf index; only the
  top three reply, rank `r` after `r` × 30 seconds, with kind 448 and 449
  lists of just the missing entries, exactly as their owners signed them.
  Before sending, a device drops whatever kind 448 and 449 entries carried at
  the announce's epoch or later already cover, sends what it now holds for
  the rest (a newer entry than a cover still goes), and sends nothing when
  none is left. A device decides only once its catch-up has run, so replies it
  catches up on can cancel its own, and replies to each announcer's leaf at
  most once per 24 hours in a group; every 447's entries are still applied.
  A `have` that is not an array or holds more than 4,096 elements draws no
  reply. A repair reply is not an announce: it settles no announce owed and
  ends no join window. `GroupEvent::MessageReceived` now records the MLS leaf
  that sent the message (`sender_leaf_index`), which ranking needs; it is
  cleared before hosts receive the event.

  Known limits, each costing at most an extra reply or a reply left to the
  announcer's next announce:
  - repair state lives in memory, so a reply a restart interrupts waits for
    the announcer's next announce;
  - a device ranks over the group's leaves as it processes the announce, so
    when a Commit lands in the same batch, or the announce arrives late,
    devices can disagree on the top three;
  - the catch-up limits of announces apply: whether a device can fetch is
    judged for the whole account, and after the five-minute timeout the
    catch-up counts as run once any subscription was served;
  - a 447 carried on the moderation-authority retry rail has no sender leaf
    and draws no reply.

### Changed

- Signing out leaves a chat its account administers with another account (mdk#2818). Where none of the account's other
  devices is in the chat, `sign_out_and_wipe` sends the engine's `StepDownAndLeave`, whether or not device groups are
  on: the leave is recorded, then the engine steps the account down and leaves. One wait of about 30 seconds covers all
  such chats, and each counts in `groups_left` only once this device sees the commit that removes it. Otherwise
  `group_leave_failures` reports why: the step-down was not accepted in time, the removal was not seen in time, or the
  account became the last admin. A blocked leave ends that chat's wait. A chat this device was already leaving gets
  nothing new and joins the same wait. Such a chat reads as `Left` only once its removal is seen. A chat the account is
  the last admin of, one another of its devices stays in, and every admin chat of a device removed during the sign-out
  keep its leaf and are reported with that reason.

- An admin's Leave completes when its step-down loses to another branch (mdk#3014). The device steps down again from
  the winning branch's admin list, keeping any admin that branch promoted, and then sends its SelfRemove; the
  convergence scheduler keeps a leaving group awake until that is done. The lost step-down is no longer reported as
  `GroupChangeSuperseded`. A last admin's leave is shown blocked and can be cancelled (see `cancel_leave`).

- The coverage-ledger recovery runner now owns account history by default (mdk#2660 phase 4). Restart and reconnect
  gaps, post-join history and unresolved epoch gaps are fetched as bounded, paced runner work; the native backward
  pagers no longer run. A stalled or failing relay is retried on a backoff instead of being re-paged, so recovery
  stays fast and bounded when one relay is unhealthy. Newer live messages in a group wait until that group's fetched
  backlog is admitted, so history appears in order and none of it is lost to a newer message opened first; an empty
  reply holds nothing. Held live messages, and live messages still waiting to be admitted, carry over when joining
  a group restarts the subscription. Held ones stay held
  while the account's hourly recovery budget pauses the runner or while no relay serves the group and one may still
  return its history. A subscription whose relay sends nothing before its end of stored events now proves its whole
  window, read off the wire, so a burst of group joins no longer owes every quiet group a few seconds of history
  and spends that budget. A relay that publishes no limit and no negentropy cannot prove a busy second, and releases the
  group instead of holding it; a relay whose information document cannot be read holds the group until its unit
  gives up, since it may still prove that second, and so does a relay that lists a second's messages and then
  withholds one, sends a malformed negentropy message, or repeats an event until a fetch is cut short. Notification
  wakes (`CursorPersistence::Frozen`) fetch only the history their newly delivered messages wait on, and nothing
  older unless the host asks for full-history repair; history older than the 30-day window stops holding live
  messages. A directly owned client's `sync()` now also reads the live messages its
  in-place recovery pass releases.
  `account_recovery_status` now reports groups catching up, and audit `unproven_history` rows are now produced.

- Creating a group or inviting adds every device of each recipient account
  (mdk#2628, mdk#1696). The directory reads an account's KeyPackages together
  with its KeyPackage deletion requests, then selects every valid, compatible
  KeyPackage published in the last 30 days, at most 20, or the single best one
  when none is that recent. A publication slot contributes at most one, and a
  KeyPackage a deletion request covers, by slot address or event id, is
  skipped. A lookup reads up to one relay page of 500 of an account's
  KeyPackages and 500 of its deletion requests; a relay that returns a full
  page of either leaves the lookup incomplete, since what lies past it may
  change the selection. Every device is sought, not guaranteed: a device
  whose KeyPackage no relay returns is left out, and inviting the account
  again adds it. An invite adds only devices not already in the group, and
  one that would add none still fails.
  KeyPackages not marked last-resort rank first, then the most
  recently published, then the lower KeyPackageRef; one device publishing in
  several slots counts once. One Commit adds the account, with one Welcome
  rumor per KeyPackage, and the roster lists each added device while that
  Commit awaits publication. Reissuing a lost invite leaves out a device that
  has not yet replaced the KeyPackage the lost invite consumed, while another
  device of its account can still join. A lost invite that cannot re-add every
  device it added, including a new device of an account already in the group,
  is reported as a conflict that needs a new invite, never as applied. The
  creator's own other devices stay out of a new group.
  `ResolvedMemberKeyPackages::key_packages` lists each account's
  KeyPackages best first. Directory lookup returns the best of the same
  selection. Within one slot, a tie on `created_at` now goes to the lower
  event id, as NIP-01 says, where it went to the higher. Create and invite now
  read each recipient account on its own on every deployment, White Noise's
  included: a read bounded across accounts cannot prove that it saw every
  slot.

- A device joins a group only through the Welcome delivery that names one of
  its own KeyPackages (mdk#2628). Welcomes are gift-wrapped to the account, so
  each device of an account receives the delivery for every device an inviter
  adds. A delivery naming another device's KeyPackage, or one this device never
  published, is now ignored as `InputRejectionCategory::NotAddressedToThisDevice`:
  it records no failed join, never becomes a rejoin offer, and leaves the
  device's KeyPackages as they were, and analytics count it as a duplicate.
  Before, a device already in a group recorded the Welcome for a sibling device
  added later as a failed join. A sibling's delivery of a Welcome this device
  already joined through its own delivery is ignored the same way; only this
  device's own Welcome, delivered again, is a duplicate. A rejoin offer stored by an earlier release
  is still decided by its MLS Welcome alone, so one stored under a sibling's
  delivery stays confirmable. KeyPackage lifecycle records now keep the
  publication id of each replaced KeyPackage. Packages replaced before this
  release have none, so a Welcome that opens with one of them still joins.

- Member projections count accounts, not leaves (mdk#2628). An account
  with several devices holds one leaf per device in a group. `members`,
  `group_roster`, the group member-id page and the conversation snapshot now
  list each account once, with `device_count` on `AppGroupMemberRecord` and
  `AppGroupRosterMember`. `member_count` on `AppGroupRecord`,
  `AppGroupMlsState` and `AppGroupRoster` counts accounts. A chat between two
  accounts stays direct, in the chat list, direct-chat reuse and its title
  and avatar, whatever devices either person uses. Groups where every account
  has one device look as before. The v5 audit group baseline also counts
  accounts and no longer reports an account's second device as an invalid
  member identity.

- MDK now treats data under app component id `0x800a` like any id the
  registry does not assign, where it used to reject it (mdk#2628). `0x800a`
  was the draft multi-device join authorization, which the registry withdrew
  (marmot#427). A commit or Welcome whose group state carries `0x800a` data
  now applies, and the bytes are kept as they are; a group that requires
  `0x800a` still fails closed. `update_app_component` still refuses it, as it
  refuses every id below the application range.
  `cgka_traits::app_components::MULTI_DEVICE_JOIN_AUTHORIZATION_COMPONENT_ID`
  is removed.

- Each device keeps its KeyPackage slot fresh (mdk#2628). A new KeyPackage
  is valid for 30 days plus an hour, down from 84 days; KeyPackages from
  other clients are still accepted up to 84 days. The session runtime
  replaces the KeyPackage after a Welcome consumes it, when it no longer
  advertises what the build supports, and at least every 7 days while it
  runs, at a stored random time 6 to 7 days after publication. A superseded
  KeyPackage no Welcome consumed keeps its private key for 24 hours after the
  replacement's publication is confirmed, or until it expires if sooner;
  these used to be kept until they expired, and ones retained before this
  release keep that bound until a replacement is confirmed. Consumed ones
  keep the 24-hour rule from mdk#2352.
  `CONSUMED_KEY_PACKAGE_RETENTION_SECS` is now
  `KEY_PACKAGE_REPLACEMENT_GRACE_SECS`, and retained records carry
  `awaiting_confirmed_replacement`. A `KeyPackagePublisher` reports a signed
  KeyPackage it will never send with `KeyPackagePublishError::unusable_artifact`
  (`artifact_unusable`), and the runtime replaces it with a freshly signed
  one in the same slot instead of retrying it until it expires, at most once
  per build (`KeyPackageLifecycleState::unusable_artifact_replaced_by`).
  `NostrKeyPackagePublication::matches_prepared_event` is the check the Nostr
  publishers use.

- Sign-out and wipe delete only this device's KeyPackage slot (mdk#1697,
  mdk#2628). They used to delete every KeyPackage event of the account found
  on its relays, which took the account's other devices' KeyPackages with
  them. The device now sends one kind 5 naming the slot (an `a` tag
  `30443:<account>:<slot>` and a `k` tag `30443`) to the relays the slot was
  published to, and publishes nothing into it afterwards; wiping an account
  that is already signed out sends it too. `key_packages_deleted`
  on `SignOutOutcome` and `WipeOutcome` is `1` when a relay accepted the
  deletion, otherwise `0`. A deletion no relay accepted is reported in
  `key_package_failures` and leaves the slot as it was. A device that runs
  again republishes into its slot (`KeyPackageLifecycleState::slot_withdrawn_at`
  records the withdrawal). Account open no longer scans the relays for the
  account's KeyPackages in other slots to delete. `KeyPackagePublisher::withdraw_key_package_slot`
  with `KeyPackageSlotWithdrawal` sends the request, and
  `transport_nostr_adapter::key_package_slot_deletion_event` builds it.

- KeyPackage `client` tags follow the Nostr binding's rule (mdk#2628). A
  configured `key_package_client_name` is published, trimmed, only when it is
  1 to 64 bytes. A longer one is left out rather than truncated, and the
  KeyPackage still publishes. Every place MDK reads the tag, the directory's
  client ranking and signed KeyPackage retries, now uses one reader,
  `transport_nostr_adapter::key_package_client_name`: the name is the first
  value and later values are ignored. More than one `client` tag, or a missing,
  empty or over-long name, reads as no tag and never rejects the KeyPackage.
  A signed retry whose stored tag that reader rejects is not resent, and
  `NostrKeyPackagePublication` refuses an out-of-bounds `client_name`. Such a
  KeyPackage, signed before this change with a name over 64 bytes, is
  replaced by a freshly signed one in the same slot.

- Hosts no longer receive leaf indexes (mdk#2628).
  `GroupEvent::GroupMemberLeavesRemoved` in `SyncSummary.events` and
  `RuntimeGroupEvent` now always carries empty `leaves`; MDK still reads them
  itself to drop removed devices' push records. Hosts learn which accounts
  left from `departed_members` and `GroupStateChanged`, and that this device
  was removed from `LocalGroupCopyTerminated`. MarmotKit and the C ABI
  already left the leaves out.

- Interactive sign-in replaces the blanket `MultiDeviceUnsupported` finding
  with guidance that signing in alone does not restore existing chats or
  messages (mdk#2628). Old checkpoints omit only that obsolete finding when
  read. Discovery evidence, explicit acknowledgment, revision/recovery-epoch
  checks and the KeyPackage publication gate stay unchanged. Existing host
  apps must adopt the updated notice localization; device linking remains
  disabled in normal released builds. Existing enum, DTO and method names
  remain compatible.

- Pasted `note1`, hex and author-only `nevent` references that the hint and operational relays don't hold now resolve.
  Previews send one more query to the deployment's discovery indexers and up to four cached author write relays, eight
  relays at most (mdk#3060). Neutral deployments dial no indexer.

- Cached user search filters and ranks in SQLite and decodes only the profiles it returns (mdk#1801). It now also
  finds identities past the 10,000th cached one.

- Forensic audit files on the device expire 30 days after their last write, with no setting (mdk#2664). Recorders
  start a new file at 1 MiB or after a day. An hourly sweep also covers signed-out and dormant accounts, regardless of
  recording consent or upload. Only the reserved `audit-<id>-v4/v5` files are swept; the key-reveal security log is
  kept.

- What an error reports depends on what it is, not on which lower-stack
  layers wrapped it (mdk#2602). Three answers change:
  - A storage failure that the account session reported itself is now the
    engine's `EngineError::Storage`, which `AppError::as_engine_error`
    returns. MarmotKit and the C ABI now report a busy, closed or full store
    as `StorageBusy`, `StorageClosed` or `StorageFull` instead of `Runtime`,
    and the CLI reports `engine_error` instead of `command_failed`.
  - Converting any session or account error into `AppError` now turns an
    external-signer rejection into `AppError::ExternalSignerRejected`, as the
    transport conversion already did. Before, only opening the session did
    this. Elsewhere a rejection was a generic engine or account error.
  - `WipeOutcome` failure reasons now follow the error's kind. An engine
    storage failure reads `local storage error`, an unknown engine group
    `unknown local group`, the admin refusals `AdminDepletion` and
    `AdminCannotSelfRemove` `account is the chat's last admin` and `account is
    an admin of the chat`, and any other engine failure `session error`,
    whichever layer reported it. Account failures outside the engine still
    read `account error`. The `error_code` logged when a read-marker update
    fails follows the same rule: `read_marker_failed:storage`,
    `read_marker_failed:unknown_group` or `read_marker_failed:session`.

- The lower stack's log events carry the module that emits them (mdk#2602).
  Session events move from the `cgka_session::session` target to
  `marmot_session::session`, and the account-device runtime's from
  `marmot_account::runtime` to `marmot_session::runtime`. A log filter that
  named an old target or the `marmot_account` crate must name the new target
  to keep these events. Account-home events keep `marmot_account::home`, and
  every event keeps its fields, level, message and `method`.

- The diagnostics exporters move to the new `marmot-observability` crate
  (mdk#2627): relay-telemetry export, product analytics and its consent
  state, the app-performance recorder, the audit OTLP sender and the v4
  audit upload's HTTP half. `marmot-app` re-exports every type at its old
  `marmot_app::` path, the `product_analytics` and `audit_otlp_sender`
  modules included, and its `otlp-export` and `product-analytics-export`
  features forward to the crate, so hosts change nothing.

- Collector clients (relay-telemetry export, product analytics, the audit
  upload and `AuditOtlpSender`) take the process SOCKS5 policy from the first
  `MarmotApp` the process builds (mdk#2627). Before one exists they build no
  HTTP client, so an `AuditOtlpSender::send` made that early returns
  `Unknown` without dialing. Every send through a runtime is unchanged.

- The `test-support` feature also compiles the diagnostics collectors' test
  fixtures and `_for_test` hooks, including methods on `ProductAnalytics`
  (mdk#2627). Enable it only as a dev-dependency, as before. Builds without
  it are unchanged.

- Diagnostics log events carry the module that emits them (mdk#2627). The
  relay-telemetry exporter's events move from the
  `marmot_app::relay_telemetry_export` target to
  `marmot_observability::relay_telemetry_export`, and the app-performance
  recorder's from `marmot_app::app_telemetry` to
  `marmot_observability::app_telemetry`. The runtime's warning that relay
  telemetry export was requested in a build without `otlp-export` moves from
  `marmot_app::relay_telemetry_export` to `marmot_app::runtime`, and
  `configure_product_analytics_from_environment`'s warning from
  `marmot_app::product_analytics` to `marmot_app::usage_diagnostics`. A log
  filter that named an old target must name the new one to keep its events,
  and one that selected the whole `marmot_app` crate must add
  `marmot_observability` to keep the exporter's and the recorder's. Every
  event keeps its fields, level, message and `method`.

- Move `fs4` to dev-dependencies; production free-space checks use `media-store`.

### Fixed

- `account.json` and `key-security.json` in an account home are now written owner-only, like its other files
  (mdk#2569). Before, they were written at the process umask, typically 0644. Reading a record an earlier build left
  group- or world-readable tightens it through one no-follow handle, and the read fails when that is not possible; a
  symlinked record is refused.

- Reopening an account reuses its stored, validated account identity proof, so an external signer is no longer asked
  to sign again when the MLS key has not changed (mdk#2663). A missing or unusable proof is acquired once and verified
  before it is saved. Reused proofs keep their original timestamp.

- A KeyPackage publish, setup publish or rotation whose cached relay lists are incomplete no longer replaces the
  account's published kind 10002 and kind 10050 lists. It reads them first and adopts them, as `wn-agent` startup does
  (mdk#2550). It publishes the app's relays only for a kind that a complete read proved absent; an incomplete read
  publishes nothing and fails. An identity imported offline used to lose the lists it had published.

- Concurrent directory updates no longer erase an account's relay lists (mdk#2638). Account creation's first
  KeyPackage projection could save an older snapshot after bootstrap recorded both lists, leaving the account
  `NetworkReady` with an incomplete directory entry.

- A send never goes ahead of an intent queued earlier in the same group (mdk#2842). The first send after convergence
  settled was encrypted at once while earlier queued sends waited for the drain, so a member catching up in send order
  could step past their generations and silently lose them. The send now queues behind them (`SendResult::Queued`),
  and the drain prepares the queue in order, usually within about a second. Intents that never queue (epoch-pinned
  media, device link, account-entry replacement) are refused behind a queued row as while the group settles. A queued
  intent that drains to no change is retired.

- Every text send a device queued while offline now publishes as soon as the
  host reports restored connectivity (mdk#2762). The wake used to clear only
  targets whose dial had failed. A send that a stale socket swallowed as the
  device dropped offline is possibly exposed, so it kept its ambiguity backoff
  of 30 s doubling to an hour, through a cold restart, and held every later
  send in its group behind it. The wake now makes possibly-exposed targets
  eligible too. Their retry resends the same signed event, which a relay that
  already stored it acknowledges as a duplicate, and their attempt counts are
  kept, so a retry that fails again resumes the backoff. Two more barriers
  held later sends behind the first. A send that met quorum but still owed
  another relay blocked every later retained send in its group, and set the
  group's wakeup to its own clock. Only a send below its required
  acknowledgements, or awaiting MLS confirmation, is a barrier now, as it
  already was for queued sends. And a connectivity edge soon after a cold
  start skipped groups the session had only seeded; the wake now hydrates the
  groups that hold retained sends first. A restart that is online already
  gets no connectivity edge from its host, and neither does a transport that
  dies and reopens while the network stays up. So the worker also wakes unsent
  retained sends once its startup sync succeeds and once a reopened transport
  is ready. A transport starts even with every relay unreachable, so each
  start or reopen costs one retry of each woken send, which keeps its attempt
  count. Sends that met quorum keep their secondary replication schedule.

- Keep uncertain sends pending for ordinary recovery when later SDK retries or an authentication fallback are
  refused; acknowledgements still succeed.

- An invite's Welcome is published only once its Commit is published (mdk#2726). A Commit the relays held back (rate
  limited, or possibly exposed) used to release its Welcome first. Once a retried Commit confirms, the next
  maintenance pass sends its Welcome, and a maintenance retry that meets the acknowledgement policy marks the Welcome
  delivered; both used to wait for the next open. Every failed Welcome publish, from maintenance, a convergence pass
  or the post-commit release, now records a pending delivery and raises `WelcomeDeliveryPending` once per process.
  Before, only create, invite and device-link sends did.

- A database write error while receiving a valid message no longer loses the message (mdk#2874). Receive progress, the
  duplicate marker and the delivery output commit together, so a retry processes the message instead of reporting a
  duplicate that recovery later invalidated.

- Restart recovery of an unfinished invite with no resumable publication now commits its cleanup, staged-Welcome
  retirement and corrected group record together (mdk#2882). A failed write or crash no longer leaves the cancelled
  invitee listed as a member after recovery reports success.

- Replaying this device's own commit from a checkpoint uses the commit's authenticated source, so a selected
  own/remote/own branch no longer fails with `OwnCommitMismatch` (mdk#2671). After restoring an own checkpoint, the
  device rotates its sender keys with an acknowledged self-update before sending. Peers that had consumed the restored
  generations used to reject every later send, even after a reopen.

- An admin or member who left on a branch that then loses now reaches the selected branch instead of staying in
  `Leaving` (mdk#3226).

- A Commit refused on replay only because its committer is not an admin is now reported as
  `Rejected { AuthorizationFailed }`, and its audit `Rejection` row is written (mdk#2647). Convergence is unchanged.

- An invite, device link or legacy-profile group create whose Welcome cannot
  be wrapped for the transport, such as an invite of a private KeyPackage, is
  refused with nothing written. Each used to fail after writing its commit or
  group record, and the record stayed. Every Add path now wraps each Welcome
  before its first write.

- A failed legacy-profile group create no longer leaves its MLS state in the database, and no longer deletes the route
  of an existing group whose routing handle it reused (mdk#2808, mdk#3086). Orphans left by earlier builds are not
  purged.

- A late group-record failure while staging an invite, device change, removal, metadata change, self-update, disband
  or automatic SelfRemove no longer leaves signed Commit or Welcome rows behind. A due SelfRemove whose staging fails
  stays scheduled (mdk#3071, mdk#3106, mdk#3127).

- A send or group create dropped mid-operation no longer lends its audit context to later audit rows, and
  stored-message audit rows are written only after their transaction commits (mdk#2602).

- A convergence pass that fails after its decision no longer replays its
  batch on every scheduled advance, send and inbound commit (mdk#2684). Each
  failed attempt waits 1 s, doubling to 5 min, before the next; after 12 in a
  row the pass parks until a commit or proposal it can take in arrives or
  the user retries. Count, delay and park survive a restart. Live application
  traffic does not wake it, and other groups keep their turns meanwhile.

- A send that waited for the group to settle and is then refused by the
  settled state no longer blocks the group's queued sends (mdk#2694). An admin
  change queued by an admin who was demoted before it went out used to fail
  every later drain, holding back the messages queued behind it. It is now
  dropped and announced as `GroupEvent::QueuedIntentRefused`, carrying the
  `intent_id` its queued result returned; nothing retries it.

- Incoming Welcomes use one authenticated unwrap for invitation policy and
  MLS admission, including rejoin offers that need confirmation. Accounts
  with blocked users no longer request the same external-signer decryption
  twice. Blocked invitations remain durably dismissed after unblocking.

- Rejoin confirmation and retries after trusted removal hold account block-list
  updates until both MLS admission and the app projection have completed.

- Adopting a block list now takes the write lock up front. A `block_user` the relay accepted no longer reports
  `BlockPublicationUncertain` because of `SQLITE_BUSY` (mdk#3046).

- Account recovery no longer retries a native capture the pass cutoff always
  cuts every ~20 s forever (mdk#2660). A cut capture records no notification
  loss until its source is readmitted without it, counts nothing toward a
  native goal's park budget, and live traffic during an attempt no longer
  resets retry pacing. Any obligation now parks behind the existing "history
  may be incomplete" notice after 24 attempts in a row without progress,
  and reconnects or process opens do not reopen it.

- A removed device whose account still has another device in the group is no
  longer treated as a member (mdk#2628). A Welcome that re-adds it now joins
  directly; before, it became a rejoin offer that needed the user's
  confirmation. Reopening it drops a leave request it can never send, and the
  one-time self-membership backfill records it as `Removed`. A current-epoch
  message from another device of the same account now clears the recovery
  warning, as one from any other member does. Groups where every account has
  one device behave as before, and removing an account still removes all its
  devices in one Commit.

- A starting account worker is given up on after 45 s without startup progress, not after 45 s in total
  (mdk#3145). Entering a startup step, or each migration an open of the account's database applies, starts the 45 s
  again, whichever caller runs that open. A slow device whose first open migrates for longer than that, as a second
  device's login does, becomes ready instead of failing with `account worker startup timed out at account_state`. A
  startup that stops progressing still fails after 45 s.

- Notification triggers wake every device of a member (mdk#2435). A sender kept one token record per member, platform
  and notification server, so of two devices on the same platform and server only the lowest leaf was woken. Leaves of
  one member that share a device token collapse to the newest; equal tokens under different members stay separate.

- Push triggers carry one fresh random padding chunk per gift wrap
  (mdk#2605). Senders reuse each recipient's stored token ciphertext, so
  repeat triggers to the same recipients were byte-identical and
  notification servers dropped all but the first in their ~5-minute
  content-hash dedup window. Each gift wrap now holds at most 18 real tokens
  plus the padding chunk.

- Members added to a group now receive the push tokens of the members already
  there (mdk#2604). Before, a device shared its token only when it first saw
  a group or its registration changed, so new members never got earlier
  tokens and sent those members no notification triggers. A device that
  merges a Commit adding a member now shares its current token with that
  group again, once per group however many members the batch adds, and a
  member that was offline shares after catching up. Storage migration 0117
  repairs existing groups once.

- Push debug info checks each token record against the group's real leaves
  (mdk#2622). It took a member's position in member order as its leaf, so
  after a removal blanked a leaf, or for a member with sibling device leaves,
  active records counted as stale and `local_leaf_index` reported a position.
  A record is now active when its member still holds its leaf, and
  `local_leaf_index` is the device's own leaf. Notification triggers never
  read this view.

- Kinds sent only in a device group (heartbeat 457, gap-fill claim 458,
  private KeyPackage request 459 and hand-off 460, sibling Welcome 461, history delivery 473,
  small-state update 475 and broadcast request 476) are ignored in any other
  group (mdk#2628). One received in a chat makes no timeline row, host
  message or notification, and `send_custom_event` refuses each as reserved
  (`is_reserved_app_event_kind`). The device group itself still reads them.

- Received media sources and available decryption keys commit together, so a
  failed key write remains retryable after restart instead of acknowledging
  unusable artwork. Authenticated carried keys and retained canonical source
  exporters replace stale same-epoch cache entries (mdk#2840).

- Preserve configured Blossom server base paths for uploads, synthesized downloads and deletion.
  Existing endpoints need no migration; explicit download locators and network contact policy are unchanged.

- Approved host aggregate analytics events (compose, message search, attachment, settings, notification permission)
  are no longer dropped when windows seal (mdk#2931). A relay-telemetry exporter started already shut down no longer
  sends a batch (mdk#2938).

- A publication cancelled from a host thread with no Tokio runtime no longer leaves its transient relay connected
  (mdk#2932).

- Dropping a `MarmotApp` without `shutdown()` now frees its relay plane and closes its relay connections (mdk#3249).

- An idle account's maintenance tick does less work (mdk#2923). The
  attachment pass no longer compiles the trigger-heavy expired-acquisition and
  expired-partial `DELETE`s when nothing has expired; on an idle Pixel 9a that
  one call was about a third of the app's CPU. A projection checkpoint with
  nothing to persist is skipped, so a tick no longer commits an empty delta,
  marks the chat list stale and re-runs the presentation, avatar and attachment
  passes. A skipped checkpoint still marks the chat list stale when another
  connection committed since the last checkpoint, so a change another runtime
  made, such as archiving a chat, still reaches this runtime's list. The
  chat list's stale mark is now a per-account generation: a refresh records
  only the generation it started from, so an invalidation made while it runs
  is kept, which the skipped 15 s save used to restore. Evicting an account's
  caches now marks its chat list stale instead of clearing the mark. Writing
  the account's own membership in a chat (leave, decline, removal, rejoin)
  now marks the chat list stale itself, instead of waiting for a checkpoint
  save that an idle account may skip.

- An idle maintenance tick no longer repeats finished or unchanged housekeeping (mdk#2923 step 1).
  - One-time work stops once the opened database's data shows it finished: legacy attachment bodies (none left,
    and no legacy upload that could add one), database-held avatar images, the startup WAL truncate, the content
    report backfill, and the compaction check once the database is incremental. A deferred outcome never
    latches. Keep-media `more` runs again on the next tick. An owed WAL truncate is retried hourly or after a
    deletion. The compaction check (not yet worthwhile, too large or too tight) runs on every batch while a
    migration is in progress, otherwise hourly or after a deletion. The housekeeping batch spawns only while a part
    is owed.
  - The media sweep still runs to completion when a worker takes ownership, then only after a media or partial row
    was deleted on this connection, another connection committed, a best-effort unlink failed, or its last batch
    stopped short. A batch that fails owes a full rescan from the start on the next hourly recheck, which the current
    pass finishing does not clear, so a row it failed on is visited again without retrying every tick.
  - Upload promotion starts only while a file-backed upload is staged.
  - All of this is keyed to the opened database, so a reopened, reset or replaced one derives it again.

- Attachment transfer subscriptions deliver a frame as soon as a row's transfer
  state changes, for example to `Ready`, `Failed` or `Cancelled`, instead of up
  to 250 ms after the previous frame, so a small download opens when the engine
  finishes it. Progress-only changes are still coalesced to at most four frames
  per second, and presentation and idle wakes still read at most four times a
  second. A `next()` call cancelled by its caller, such as a C timeout, no
  longer loses a frame that was waiting out that window: the next call
  delivers it (mdk#2157).

- Attachment transfer subscriptions read at most four times a second while
  transfers only report progress, however many downloads run at once. Since
  mdk#2311 any progress write in the runtime made every open subscription read
  again at the 25 ms floor, so with several concurrent downloads each read up
  to forty times a second while still delivering four frames. Workers now
  report state changes apart from progress: only a row appearing, disappearing
  or entering another transfer state is read at the floor and delivered at
  once (mdk#2157).

- The OpenMLS RustCrypto provider moves to the elliptic-curve 0.14 crates
  (crypto-bigint 0.7.6) and HPKE 0.8, fixing RUSTSEC-2026-0387. MDK's single
  X25519/Ed25519 ciphersuite never ran the affected arithmetic on secret data.
  HPKE 0.8 carries `libcrux-kem` 0.0.10, so the local HPKE compatibility patch
  for RUSTSEC-2026-0330 and RUSTSEC-2026-0331 is removed.

- `openssl` moves to 0.10.80 and `openssl-sys` to 0.9.118, fixing `cargo audit` findings (mdk#2920).

### Experimental device groups

Everything below runs only in an app built with the `dev-device-groups` cargo feature and configured with
`MarmotAppConfig::with_dev_device_groups(true)`; release builds hold no device group, and hosts that do not opt in can
skip this section. The type changes these features make in every build are listed under Breaking changes.

- Add separate default-off `dev-device-groups` capability for dev CLI dogfooding without policy timing overrides;
  explicit runtime intent remains required.

- Device pairing links a new device of the account through the account runtime (mdk#2628 item 3.3b), behind the
  `unreleased-device-pairing` feature, explicit device-group capability and `dev_device_groups` runtime intent. The
  new device starts a link naming its published KeyPackage (`MarmotAppRuntime::start_device_link`), both devices show
  the same seven emoji with their descriptions, and its user confirms (`confirm_device_link_match`) or cancels
  (`cancel_device_link`). A device already signed in shows a prompt once it found and checked that KeyPackage; its
  user chooses Link device with a label and two settings, both on by default (`link_device`), or Not now
  (`decline_device_link`). `device_link_snapshot` reads both sides as `DeviceLinkSnapshot`. A first link creates the
  device group; a later one adds the device in one commit, retried while the device group settles until the new device
  stops waiting. The prompt shows the device linked only once its first change in the device group arrives, which the
  new device makes as soon as it joins; one that makes none within an hour is removed again, and both sides show
  `LinkFailed`. The prompt says why a client can't be linked, refuses a 21st device, and on other devices changes to
  who added it. `MarmotAppEvent::DeviceLinkChanged` says to re-read linking; it also fires once each time the
  account's worker opens or reconnects, which ends any link in progress. Nothing reaches a release build.

- `MarmotAppRuntime::linked_devices` lists this account's own devices as
  `LinkedDevice`s, from the roster of the device group this device trusts,
  this device first (mdk#2628 item 3.1). `LinkedDevicesChanged` says to
  re-read it, since the device group's own events never reach hosts. Both are
  empty and silent without explicit device-group capability and runtime intent.

- Each device sends a heartbeat (kind 457) in the device group at most once
  an hour while it runs, never with a push (mdk#2628 item 3.6). `LinkedDevice`
  gains `last_active_at`, when a sibling's heartbeat last showed it running,
  and `inactive`, this device's own judgement 30 days after the later of that
  and when it first found the sibling in the roster. Release builds send and
  show neither.

- `MarmotAppConfig::device_platform` (`with_device_platform`, see Breaking
  changes) names the platform this device runs on. Each device writes it and
  `key_package_client_name` into its own roster entry with its next KeyPackage
  announcement, so `linked_devices` shows every device's client and platform
  (mdk#2628 item 3.6). Blank or over 64 bytes once trimmed is left out.

- `MarmotAppRuntime::rename_linked_device` renames one of this account's
  devices, this one included, with one roster commit in the device group
  (mdk#2628 item 3.6). It goes through the runtime's one roster write path,
  the one slot announcements use, and is refused with nothing sent
  (`device_group_busy`) while an earlier change of this device's in the
  device group is in flight. A rename whose commit loses a fork
  is made again on a later maintenance pass, unless another rename of that
  device won; that one stands (D37). Every roster entry this device creates,
  its own founding entry and every linked device's, carries a fresh rename id, so
  a device linked again after a failed link never inherits a rename kept for
  its earlier entry. Refused without explicit device-group capability and runtime intent.

- Add `MarmotAppRuntime::update_linked_device_settings` with optional settings, resolved against the current roster.
  Rename and settings edits share D37 recovery; an earlier lost edit is recovered before accepting another. History
  remains limited to future sibling Adds and remaining owed transfers (mdk#2628 D86). This development transition
  requires custom post-link settings writers to rotate the user-edit marker; earlier draft writers must update before
  using the feature. No mixed-draft preservation guarantee is added.

- The shared runtime roster-write path rejects label/settings changes without a fresh `rename_id` and rejects
  marker-only non-user changes before staging. It preserves caller-supplied ids for write-ahead recovery;
  custom lower-level settings writers from the earlier draft must update first (mdk#2628 D86).

- Invalid device-roster marker edits now return the additive Rust `AccountError::InvalidDeviceRosterEdit`,
  rather than an engine serialization error. Lower-level Rust callers matching those errors should adopt the
  new case. The privacy kind is `account_invalid_device_roster_edit`; the Protocol sync class, CLI `engine_error`
  code and foreign Runtime categories are unchanged. No schema, wire or foreign ABI migration is required.

- While this device trusts a device group, it tags its KeyPackages and leaves
  from its own entry in that group's roster, the one at its KeyPackage slot
  (mdk#2628 item 3.1d). The founder's entry carries its tag signature key
  from the start; a device that joins sets its own on its next maintenance
  pass or KeyPackage publication, before it stages a KeyPackage, and each
  device then replaces its untagged KeyPackage with a tagged one. Maintenance
  drops a removed device's roster record 30 days after it was recorded.
  Release builds hold no device group and tag nothing.

- `MarmotAppRuntime::key_package_refresh_overdue` says when this device's
  device group has held its KeyPackage refresh back for a week (mdk#2628 item
  3.4), so hosts can tell the user before inviters stop treating the device as
  fresh at 30 days. `KeyPackageRefreshOverdueChanged` says to re-read it. Both
  are false and silent without explicit device-group capability and runtime intent.

- `MarmotAppRuntime::unrecognized_sign_ins` lists sign-ins of this account
  that this device does not recognize as `UnrecognizedSignIn`s (mdk#2628 item
  3.2): a fresh, valid KeyPackage in a slot neither this device nor its device
  group's roster knows. `answer_sign_in` takes a `SignInResponse` (Not now,
  Reject or Dismiss), and `check_sign_ins` checks now instead of at the next
  scheduled check. A Welcome delivery naming another KeyPackage of the
  account brings the next check forward, as a live one of its KeyPackages
  does, whether it arrives before or after this device's own delivery of
  that Welcome. A KeyPackage the roster announced for a device's slot in
  the last 30 days counts as that device's, even after a newer announcement
  or a rewind. `UnrecognizedSignInsChanged` says to re-read the list. All
  are empty and silent without explicit device-group capability and runtime intent.

- `MarmotAppRuntime::compromise_warning` lists the account's open compromise
  warning on this device as `CompromiseWarningItem`s (mdk#2628 item 3.7a):
  each rejected sign-in, from this device or its device group's roster, and
  each KeyPackage this device found in its own slot that it did not make,
  that the user has not seen here. A device's first roster
  counts as seen. `dismiss_compromise_warning` marks everything it gathers as
  seen, on this device only, and `CompromiseWarningChanged` says to re-read.
  `start_fresh` answers every sign-in from before this device Not now, now and
  later, rejecting nothing, and `started_fresh` says whether the device did so
  and still has no device group. All are empty, false and silent without explicit
  device-group capability and runtime intent.

- The device roster no longer holds rejected KeyPackages, and kind 462 is no
  longer reserved for an anomaly alert (mdk#2628 D74). The roster's encoding
  changed under the same component id, so existing development device groups
  must be recreated: a roster an earlier build wrote no longer decodes.
  Nothing has shipped it. `CompromiseWarningReason::RejectedKeyPackage` is
  now `ForeignOwnSlotKeyPackage` (3.7b): a valid KeyPackage of the account
  that this device found in its own slot and did not make, because its
  LeafNode's signature key is not this device's. Only that device warns of
  it, before it replaces the publication; a copy of a KeyPackage it made, an
  invalid publication or one from before a restored backup never warns.

- The account's devices mark and remove inactive devices (mdk#2628 item 3.6b-2), behind the device-group gates. A
  device caught up with its device group marks a sibling `Inactive` about 30 days after it last heard from it, and
  removes one still marked without **Keep while inactive** at about 90 days, leaving its KeyPackage slot. Time counts
  only while the device is caught up, restarting after more than 24 hours without. A marked device that runs clears its
  own mark. `DeviceLinkSnapshot` gains `device_group_stalled`: this device can no longer catch up with its device
  group and should be offered `reset_device_group_for_repair`. Additive.

- A device that its device group removes after its link was made is unlinked
  (mdk#2628 item 3.6b): the account stops on that device and stays signed
  out, and nothing more is published for it from that device.
  `MarmotAppEvent` adds `DeviceUnlinked { account_id_hex, account_label }`,
  sent once; `ManagedAccount` and `marmot_account`'s `AccountSummary` add
  `unlinked`; `AccountHomeError` adds `AccountUnlinked`, which
  `sign_in_account`, `login`, `login_external_signer`, an import of its key,
  both onboarding starts, `MarmotApp::client` and an open client's
  `run_due_maintenance` return for such an account. `sign_out_and_wipe`
  wipes it without leaving its chats or deleting its slot, since its other
  devices did both; signing in again is then a new link. Hosts stop showing
  its local history, which reads still return as for any signed-out
  account. Exhaustive matches and struct literals add the new arm and field.

- `sign_out_and_wipe` signs out through the account's other devices
  (mdk#2628 item 3.6b, D67(2)) when this device trusts a device group, its
  link is made and the roster lists another device that is not leaving. It
  commits its own roster entry as `leaving` and waits up to about 30
  seconds, however busy the account is, for that commit to be confirmed,
  then leaves only the chats no sibling takes
  it out of, deletes its slot and wipes. `WipeOutcome` adds
  `groups_left_to_siblings`, the chats it left to them, and
  `siblings_not_reached`, set when it could not ask them in time and tried
  to leave every chat itself, reporting any it could not in
  `group_leave_failures`. A device
  that finds a sibling `leaving` removes it after a random delay of up to 30
  seconds, as if its user had. A device removed while it signs out is not
  unlinked. A chat this device is no longer in, its copy removed or
  disbanded, is neither left nor reported in `group_leave_failures`. A wipe
  of an account whose worker cannot run, signed out or with no external
  signer registered, does not wait on its siblings. Struct literals add the
  new fields.

- `MarmotAppRuntime::remove_linked_device` removes another device of the account with one device-group commit and
  records the decision first, so a busy device group only delays it. `LinkedDevice.removal_pending` shows it in
  progress, and `removed_device_leftover_chats` counts chats that keep the device's leaf (mdk#2628).

- Sibling sign-out retries eligible worker starts before falling back to local cleanup (mdk#2839).

- With experimental device groups on, an admin's User Leave or Decline no longer sends its own step-down before the
  Leave (mdk#3014). It sends the engine's `StepDownAndLeave`, which records the leave first and then stages the
  step-down and the SelfRemove, so a step-down that is refused, left unresolved or lost to another branch is staged
  again instead of leaving the account demoted with no leave. The Leave call now returns once the leave is recorded,
  or queued behind sends made before it, and before the step-down is published. Ordinary builds still refuse an
  admin's Leave or Decline until the host demotes the account.

- Add qualified prior-linked-slot context and explicit user-controlled local device-group reset before fresh pairing.
  Preserve ordinary local chat data/identity; busy native work may refuse indefinitely and ordinary admission/removal
  rules still apply. No schema or wire migration.

- A device can move between device groups (mdk#2948).

- A failed link's late undo ends `LinkFailed` instead of unlinking the new device (mdk#3011), and Link is refused with
  `DeviceGroupRefused("sign_in_rejected")` for a sign-in this device rejected (mdk#3010).

- A device adds a sibling to a chat with a private KeyPackage that sibling
  handed it, and sends the sibling Welcome in the device group as a 461 once
  the Add's Commit is published (mdk#2628 3.5b-2). A 461 that reached no
  relay is sent again by the next maintenance pass. When the device group
  is ready, other chats awaiting hydration do not delay an initial Welcome.
  Only behind `dev_device_groups`.

- Once a link this device approved is made, maintenance adds the new device to this device's chats for 7 days, at most
  10 per pass, using its private KeyPackages. New chats include the account's linked siblings in their founding Adds
  (mdk#2856).

- Linked devices fill missing sibling chat memberships with private
  KeyPackages and sibling Welcomes (mdk#2628 3.5e). Kind 458 carries a
  ten-minute advisory claim to reduce competing Adds; the selected tree is
  checked again when an Add stages. Claims use byte-exact canonical content;
  leaving claimants stop participating and no longer hold other devices back.
  A live own claim also delays another local attempt after a terminal failure
  until its existing expiry. Routine device-group commits do not rescan all
  chats; recovered quarantined chats are checked again.
  Gap filling requires the sibling's
  "add to all my chats" setting and shares the existing per-pass Add cap.
  Missed invitations with that setting off await a re-invite. Automatic
  duplicate cleanup remains deferred. Only
  behind `dev_device_groups`.

- A device asks a sibling for compatible private KeyPackages when its waiting chats can use none (mdk#2883), and an
  Add leaf it can never open because its private KeyPackage expired is retired so the sibling is added again
  (mdk#3042).

- A published sibling Welcome lost before joining is eligible for best-effort
  repair once the target's heartbeat-based last activity for its current roster
  incarnation is at least 600 seconds after the latest carrier's first accepted
  publication (mdk#2628 D70/D89/D100). An unknown publication time prevents repair.
  Repair reuses its exact Welcome and private KeyPackage, creates no Add or
  history offer, and stops on matching device participation, expiry or terminal
  origin. Each newly accepted carrier requires a sufficiently later heartbeat.
  Only behind `dev_device_groups`.

- Isolate unreadable per-device settings when adding linked devices to chats or sending their history, so healthy
  siblings still progress. Keep the unreadable target's history owed and use the existing Blossom preparation backoff.
  Settings holds, history expiry, publish-failure behavior and host APIs are unchanged; no migration is needed.

- Experimental device groups synchronize invitation decisions for one validated admission generation and its
  inherited sibling Adds (mdk#2628 D96). Legacy unidentified invites remain local-only. Higher version/equal decline
  wins; no automatic join/rejoin or cancellation of an already-requested Leave. Existing host APIs and release
  feature gates stay unchanged; custom experimental peers must adopt V2 sibling Welcomes together.
  A known current-generation decline holds new automatic sibling Adds; private stock follows ordinary rules. A decline
  does not reach a copy this device already deleted locally. A higher
  acceptance wakes existing opt-in work without recalling admitted traffic or changing another generation.

- Retire a delayed Accept's application work after a completed native disband, while preserving the invitation
  decision and terminal chat projection. Unrecoverable or unreadable native state still keeps work owed.
  This avoids repeated maintenance checks; host APIs, membership, wire format and database schema are unchanged.

- Each device keeps an HPKE history key, generated on first use and stored in
  its encrypted account storage, and writes its public half into its own
  device-group roster entry (`history_key`) so siblings can seal chat history
  to it (mdk#2628 item 4.1). The founder writes it into its founding entry, a
  new device in the commit that sets its tag signature key, and a device
  whose entry lacks it with its next KeyPackage announcement. Only behind
  `dev_device_groups`.

- A chat's history moves between an account's devices as history bundles
  (mdk#2628 item 4.2a). The sending device fills bundles of at most 8 MiB in
  chat order, leaving out deleted and removed messages and everything that
  targets them, and seals each under a fresh one-use key. The receiving device
  refuses a whole bundle that does not open or decode or names another chat,
  only adds messages it lacks, marks each with the device that sent it, takes
  a sent moderation verdict, and never counts them as unread.

- History bundles carry a key for each attachment the sending device can open
  (mdk#2628 item 4.2a). The key is derived from the attachment's epoch media
  secret, or is the one the sender imported itself, and the epoch secret never
  goes in a bundle. The receiving device keeps a key only for a message it
  adds and only when the key names one of that message's attachments.
  Downloading an imported attachment uses its key when the epoch's secret is
  not here, so a device that was never in the attachment's epoch can still
  open it. A message the device received itself never uses an imported key.

- A chat's history goes to a sibling device through the device group as sealed
  history deliveries (kind 473, mdk#2628 item 4.2b, D76). Only the device
  whose own confirmed Commit added the sibling to the chat sends it. Each
  delivery carries one bundle of at most 23,552 bytes of plaintext inline,
  with the bundle's key and hash sealed to the receiver's history key for that
  sender, receiver and chat. The sender owes the history from the add before
  sending, keeps it owed until every delivery reached a relay, owes it again
  when branch selection withdraws a delivery or its queued publish later fails
  for good, and forgets it a week after the add, or at once when the receiver
  does not ask for history. The receiver reads
  a delivery only from a sibling whose leaf is tagged, addressed to it, and
  opening with its own history key; it imports the bundle once it holds the
  chat and parks it for up to a week until then. A delivery from an epoch
  older than the device group's retained anchors has no readable sender and is
  refused, and there are no receipts, so its history is lost. A withdrawn
  delivery is owed again only
  when the sender hears of the withdrawal, so one whose record was evicted, or
  that a crash interrupted, is lost too. A history is still sent when branch
  selection later withdraws the adding Commit. Only behind
  `dev_device_groups`.

- A history too long for eight inline deliveries, or holding an event too
  large for one, goes through Blossom (mdk#2628 item 4.2c, D77): its newest 16
  bundles of up to 8 MiB of plaintext each, older ones left out, each uploaded
  as one blob to the first of the chat's Blossom endpoints that takes it, off
  the account worker. A delivery then names that server (`blossom`, without
  the query a v1 endpoint may carry) instead of carrying the bundle, and is
  sent only once every blob is uploaded. The receiver parks it and fetches
  the blob off the worker once it holds the chat, through the dial-safe
  Blossom transport, reading at most the largest bundle ciphertext; one
  naming the device group is refused unfetched. A failed upload, send or fetch tries again after a wait
  that doubles up to an hour, until the delivery is a week old, and so does a
  delivery a relay refuses for good. A chat with no Blossom endpoint, or with
  no media servers at all, gets no such history, and blobs are never deleted:
  the server keeps the ciphertext, its size and its timing until it expires
  them. Imported messages reach subscribers as the fetch completes, and a host
  that runs maintenance itself (`run_due_maintenance`) starts the uploads and
  fetches it makes due.
  A received delivery that fails for any reason but a refusal now fails the
  projection, so it is read again rather than lost. Only behind
  `dev_device_groups`.

- Skip history-upload endpoints the existing Blossom transport cannot contact, including public HTTP URLs.
  With no eligible endpoint, history follows the existing no-server outcome instead of staying owed until expiry;
  eligible servers retain ordered fallback and retry. Endpoint wire validity and backup selection are unchanged.

- Hosts can show chat history from another of the account's devices
  (mdk#2628 item 4.2d, D78). `TimelineMessageRecord` adds `imported_from`,
  the device an imported row came from (`HistoryImportSource`: its slot and
  its roster name now, empty for an unnamed or removed device), so a host
  draws "Imported from <device>" where rows change from imported to live.
  `MarmotAppRuntime::chat_history_imports` lists each held chat whose history
  is `Receiving` (with `retrying` once an attempt to get its bundle failed)
  or `Imported`, and `MarmotAppEvent` adds `ChatHistoryImportsChanged {
  account_id_hex, account_label }`, which fires whenever that list's answer
  changes. Row names are resolved when rows are read and follow
  `LinkedDevicesChanged`. Only behind `dev_device_groups`. Exhaustive
  matches and struct literals add the new arm and field.

- Imported-history device names recover after a failed roster read or local
  label write without opening Devices or waiting for another roster change
  (mdk#2832). Existing worker seams and pre-import reads retry only until
  labels are stored; success refreshes timeline rows through the existing linked-device notice,
  and a changed latest-import answer uses the existing history-import notice.
  No API, wire or database migration is required.

- A device cleans up after every device its device group's roster stops
  listing, not only one whose `removed` record it still reads (mdk#2761):
  it removes that device's tagged leaves from chats that take a
  same-account Remove and discards the private KeyPackages exchanged with
  its slot. That covers a record dropped before this device acted on it,
  including while it was away, a link that failed after the new device set
  its tag signature key, and a made link a later branch dropped. It reads
  those leaves by every tag signature key a roster it applied listed for
  the slot in the last 30 days, and only once the device group is settled.
  Untagged leaves stay, and `removed_device_leftover_chats` counts the chats
  that take no same-account Remove and keep such a leaf. When a failed
  link's undo takes the entry of a device the user decided to remove, the deciding device commits its
  `removed` record alone, so siblings that never saw its key clean up too.
  It makes that record once: not again after a roster state it applied held
  it, even across a restart or after branch selection dropped it.
  Release builds hold no device group.

- While this device trusts a device group, it keeps each chat's read
  position, pin, mute and archive the same on the account's devices (mdk#2628
  item 4.3a, `features/account-sync.md`). Each maintenance pass records what
  the user changed on this device, sends it to the siblings in small-state
  updates (kind 475, split to fit 32,768 bytes), and applies the values they
  sent, with the usual chat-list updates. Every device broadcasts every item
  it holds when it starts, at least daily, whenever the device group's tip
  passes the app-payload window since its last broadcast, and at most hourly
  when a sibling asks with a broadcast request (kind 476). An update or
  request that branch selection withdraws is sent again. Pin order stays per
  device; an archived chat is never pinned, so a sibling's pin waits until the
  chat is unarchived here. Drafts are not synced. Release builds hold no device group and
  sync nothing.

- `MarmotAppRuntime::begin_recovery_words`, `confirm_recovery_words`,
  `cancel_recovery_words`, `turn_off_backups` and `backup_settings` set up
  the recovery words an account's backups will be sealed to, and turn backups
  off (mdk#2628 item 4.4a, D75). MDK makes 12 BIP-39 English words and holds
  them in memory only; the user types back the two at the positions MDK
  picks, and only the key's public half is kept: in the device group's
  roster, committed as a compare-and-set over the entry this device read, or
  by a device with no device group until the roster it founds carries it.
  Turning backups on makes the confirming device the backup writer; new words
  keep the writer; turning them off clears the writer and the key the same
  way. MDK never sends a backup change again itself: the engine re-issues one
  a fork dropped while the entry it was made over still stands, and the
  runtime retries one the relays refused. A change whose re-issue is refused
  stays lost; `BackupSettings` shows the roster's account entry as it is now,
  so the user sees that and can make the change again. Only behind
  `dev_device_groups`.

- The backup writer writes the account's backup once a day (mdk#2628 item
  4.4b, D71, D79): each chat's newest 16 history bundles and the small state,
  as blobs on the deployment's Blossom servers under a fresh archive key, and
  a head that seals that key to the recovery key and indexes the blobs for
  the key's public half. A kind 30078 backup pointer, addressed and encrypted
  under the public half, lists the kept backups: the newest two and any older
  one still the last to hold some of a chat's history, at most 16. A backup
  counts only once a relay accepts its pointer; one no relay accepts is
  published again for a day, then abandoned. Blobs of dropped or abandoned
  backups are deleted (BUD-02) while the pointer fetched in that pass lists
  no backup they belong to. A device takes over writing when the writer
  leaves the roster or is leaving, or lists nothing for a week, through the
  roster's compare-and-set. Runs from maintenance, only behind
  `dev_device_groups`. Enabling it outside dev needs the White Noise relays
  to accept kind 30078 (D50); today they refuse it.

- Add account-worker backup background condition reports: Wi-Fi and charging are both required before preparing writer
  work, with new runtimes closed by default. Admitted passes settle after conditions change; manual restore stays
  independent. Add an opaque restore-operation host codec and zeroizing queued confirmation answers. Wi-Fi/charging
  reports stay runtime-wide across account-worker restarts (`set_backup_background_conditions`), and a finite
  due-backup-pass wait reports an ended settlement attempt, not publication success.

- A due-backup caller waits through account startup catch-up instead of timing out at the local command-response
  bound (mdk#3013). Its existing completion, cancellation and worker-stop outcomes are unchanged; the host still
  bounds its OS execution opportunity.

- Add experimental on-demand history-only backup restore for chats this device currently belongs to, with bounded
  downloads, ephemeral recovery words, explicit cancellation, partial results, later-join availability hints and
  typed core backup provenance. Archived preferences and automatic membership recovery remain outside this flow.

## 0.14.0 - 2026-10-23

### Breaking changes

- App databases are keyed with raw SQLCipher keys (mdk#1791). The HKDF
  derivation and the `.salt` sidecars are unchanged, but on first open each
  existing passphrase-keyed database (`session.sqlite`, the directory cache
  `app-cache.sqlite3` and a legacy `app.sqlite3`, for local and
  external-signer accounts) is rekeyed once: `PRAGMA rekey` rewrites every
  page under a durable `<db>.raw-key-migrating` marker, and an interrupted
  rekey recovers on the next open. Later opens skip SQLCipher's
  256,000-iteration passphrase KDF. Older binaries cannot open a rekeyed
  database; downgrade is unsupported. Keep the salt sidecars and secret-store
  credentials; `docs/marmot-architecture/storage-format-v2.md` documents
  offline opens and the key-only offline rekey.
- Hosts must exclude the account directory, including `media/`, from cloud and
  device backups (iCloud, Android auto-backup). Its keys are device-bound, so
  a restored database, salt or media file could not be read anyway.
- `AttachmentTransferState` adds `CleanedBySetting` (mdk#2314 step 10).
  Update exhaustive matches.

- `RetentionSweepStatus::DeferredScanExhausted` is removed (mdk#2425): the
  retention sweep no longer pages wall-clock history, so there is no page
  cap to exhaust. Remove exhaustive handling of the variant.
- Deployment services move onto `MarmotDeployment`, carried as
  `MarmotAppConfig::deployment` (host-configuration brief, PR 1). It holds the
  recovery-operated relays, discovery indexers, new-group media servers,
  group- and profile-image servers, Open Ranking, the KeyPackage client
  preference, the moderation label namespace and the keychain service name.
  `MarmotDeployment::white_noise()` holds White Noise's values, unchanged;
  `MarmotDeployment::neutral()` configures none.
  `MarmotAppConfig::recovery_operated_relays` and the `MarmotServiceEndpoints`
  fields `encrypted_media_blob_endpoints`, `profile_image_blob_endpoint`,
  `open_ranking_search_endpoint` and `open_ranking_profile_relays` are gone;
  set them on the deployment with `MarmotAppConfig::with_deployment`.
  `with_recovery_operated_relays` and `with_open_ranking_provider` still work.
  `default_directory_discovery_relays()`, `DEFAULT_BLOSSOM_SERVER_URL(S)` and
  `MODERATION_REPORT_LABEL_NAMESPACE` are removed: use
  `MarmotApp::discovery_indexer_relays()` or the preset's fields. A
  moderation report destination is now refused when the deployment sets no
  label namespace. `with_service_endpoints` now sets only the collector
  routes, so passing `..Default::default()` no longer turns Open Ranking off;
  call `with_open_ranking_provider(None, Vec::new())` to turn search off.
- `MarmotAppConfig::default()` and `MarmotDeployment::default()` are now
  neutral (host-configuration brief, PR 3). A host that relied on the default
  for White Noise's services must start from `MarmotAppConfig::white_noise()`
  or pass `MarmotDeployment::white_noise()` to `with_deployment`, or it loses
  them, including its keychain service. Unset values no longer fall back to
  White Noise's servers: with no `new_group_media_endpoints` a new group
  carries no encrypted-media component and stays text-only, and with no
  `group_image_endpoint` setting or fetching an encrypted group image returns
  `AppError::BlobStore`, as does a profile-image upload with neither an
  explicit server nor `profile_image_endpoint`. The build-time
  `MARMOT_ENCRYPTED_MEDIA_BLOB_ENDPOINTS` override is gone; set the list on
  the deployment. `marmot_account::DEFAULT_KEYCHAIN_SERVICE_NAME` and
  `AccountHome::open_with_default_keychain` are removed: call
  `open_with_keychain` with the deployment's `keychain_service`.
- `MarmotApp`'s 16 directory methods (user and cached search, directory
  entries and refreshes, profile, follow-list and relay-list fetches, member
  KeyPackage resolution and prewarming) move to `MarmotApp::directory()`, a
  `Directory` from the new `nostr-directory` crate (directory brief, PRs 4-7).
  marmot-app re-exports `Directory` and `DirectoryError`. Directory methods
  return `DirectoryError`; `?` or `AppError::from` converts it to the same
  `AppError` variant, message and `privacy_safe_kind` as before.
  `MarmotAppRuntime` methods are unchanged.
- `AppError` adds six variants; update exhaustive matches:
  `GroupCatchingUp` and `GroupCommitUndelivered` (see Fixed),
  `InvalidEditTarget`, `FollowListTooLarge` (mdk#2268),
  `InvalidPublicEventReferences` (see Added) and
  `DirectoryLookupIncomplete(account)` (mdk#2302). Invite member resolution,
  directory KeyPackage lookup and relay-list lookup return
  `DirectoryLookupIncomplete` instead of `RelayDirectory` when time or relay
  coverage ran out, so nothing is known to be missing. When the invite
  deadline passes, members already decided keep their outcome, members still
  unfinished report `DirectoryLookupIncomplete`, and the call returns the first
  unusable member's error in request order. Retry it.
- `AppError::MissingKeyPackage` is now
  `{ account, reason: MissingKeyPackageReason }`. `ObsoleteOnly` means a
  completed lookup found only legacy-profile KeyPackages, so the recipient
  must update and publish a current one; `NotFound` keeps the previous
  meaning.
- Sends stage every attachment body in the account's media store before the
  first upload (mdk#2314 step 3). A body the disk cannot hold beyond the
  attachment policy's disk reserve fails with
  `AppError::Storage(StorageError::Capacity)` before anything is uploaded or
  published, instead of sending without a local copy. A full upload table
  (256 uploads awaiting publication) or a failed binding after the upload
  also fails the send, which publishes nothing.
- `AttachmentTransferState` adds `StorageBlocked`: free disk cannot cover the
  publication reserve for the body. Update exhaustive matches; the job keeps
  its checkpoint and readmits once space frees or on explicit Retry.

- Rust recovery models add `RecoveryCause::SubscriptionReplay`,
  `RecoveryPredicate::ReplayAdmission`, `RecoveryScopeCheckpoint::replay_admitted`
  and `RecoveryReplayPlacement`. Native checkpoints require separate account-wide
  placement before completion; scoped source facts can persist earlier.
  Native input admission is separate from history certification and loss acknowledgment.
  The C and UniFFI surfaces are unchanged.
- Rust ingestion borrows its transport input:
  `Engine::ingest_with_audit_context` takes `&TransportMessage`,
  `AccountDeviceSession::ingest_delivery` takes `&TransportDelivery`, and so
  do marmot-account's `AccountDeviceRuntime::ingest_delivery` and
  `ingest_delivery_with_observer`. `ReplayIngress` and `ReplayBatch` retain
  native frames until ordered admission acknowledges them. C and UniFFI calls
  are unchanged.
- Group (kind 445) event signatures are verified once, at the relay
  adapter's ingest boundary; group peeling no longer verifies Schnorr
  signatures (mdk#1799). A Rust host that builds `TransportMessage`s from
  `NostrTransportEvent` DTOs itself must authenticate their source or call
  `to_verified_nostr_event` before ingesting them.

### Changed

- Avatars and group images are stored as encrypted media-store cache files
  (mdk#2314 step 9). A fetched image is published on the blocking pool;
  identical images share one file, and a disk without room for the file
  retries the fetch later. Reads take file-backed images from the store; a
  missing or corrupt file is cleared and fetched again for every chat that
  shows it. The maintenance tick moves images still held in the account
  database into files in small batches, smallest first, without changing
  what viewers see. An identical file already on disk is read back in full
  and then reused at no space cost. When the disk cannot take a new file, or
  free space cannot be measured, the move waits for the next tick; like the
  attachment move it deletes nothing to make room. Compaction's live-size
  log waits until no avatar image remains in the database.

- Downloaded attachment bodies are retained as encrypted files in the account's
  `media/` directory (the `media-store` crate) instead of SQLCipher rows
  (mdk#2314). Identical content is stored once and attached without downloading
  again. `read_attachment_asset` reads either layout unchanged; bodies earlier
  releases kept in the database move into the store in the background (see
  Added).
- Sent attachment bodies are kept as encrypted media store files owned by
  their upload, and the wire ciphertext streams from that file in two passes
  (digest, then each PUT): no plaintext snapshot, ciphertext temp file or
  SQLCipher copy is written, and no retained-byte budget or 4x disk rule
  applies. The account worker promotes each upload into the sent message's
  slots once the message is confirmed; an upload whose file was lost is
  dropped so the message downloads its own media. Uploads staged in the
  database by earlier releases keep their previous promotion until they
  expire.
- The retained-byte budget (`retained_bytes_per_account`) no longer gates
  downloads, so a full budget cannot leave downloads waiting in `RetryScheduled`.
  Free disk is the only limit: a full disk parks the job as `StorageBlocked`.
- Download checkpoints keep their ciphertext in append-only `.wire` files in
  the account's `media/` directory instead of SQLCipher rows (mdk#2314).
  Checkpoints saved by an older build are discarded on upgrade.
- Downloads need the configured disk reserve plus twice the body (its
  ciphertext and its stored file) instead of four times; bytes already
  checkpointed count once. Large explicit downloads streamed to a file write
  their ciphertext straight into the `.wire` checkpoint (or, without a strong
  validator, one private staging file) and publication decrypts it straight
  into the encrypted store file, so no plaintext copy is written to disk. A
  checkpoint write the disk cannot take, or a full disk while publishing a
  body, parks the job as `StorageBlocked` for what its retry still writes,
  never on a retry timer.
- Publication, hashing and encryption of downloaded bodies run on the blocking
  pool for in-memory bodies too, never on the account worker.
- Approving an onboarding relay repair needs a completed freshness query from
  every onboarding source, including the relays named in the account's signed
  relay declaration, not only the discovery relays and public indexers. A
  source that times out blocks the replacement even when another source
  returns a record, since it may hold a newer one (mdk#2417).
- The directory's tracing targets name their modules:
  `nostr_directory::search`, `nostr_directory::sync` and
  `nostr_directory::cache`, and in marmot-app
  `marmot_app::directory_resources`, `marmot_app::user_blocks` and
  `marmot_app::profile_publication`; identity publication at the crate root
  logs as `marmot_app`. They replace `marmot_app::directory`; update log
  filters that named it.

### Added

- Opt-in relay telemetry exports `relay_account_activations_full`,
  `relay_account_activations_degraded` and `relay_account_activations_failed`,
  and `relay_group_syncs_full`, `relay_group_syncs_degraded` and
  `relay_group_syncs_failed`: device-wide, unlabeled counts of account
  activations and group syncs whose REQs reached every relay, succeeded while
  some relay owed or refused one, or failed (mdk#1951).
  `RelayTelemetryRollup` gains the matching fields; struct literals need them
  or `..Default::default()`.
- Opt-in "Keep media" (mdk#2314 step 10):
  `MarmotAppRuntime::attachment_keep_media` and `set_attachment_keep_media`
  (`AttachmentKeepMedia`: Forever by default, one year, six months, 30 days).
  Setting a window removes every retained attachment already past it before
  returning, with the count; the account worker then applies it at start and
  hourly, for at most 250 ms per maintenance tick, ahead of the legacy body
  move. Removed attachments read `CleanedBySetting` and can be downloaded
  again, which keeps them for the whole window from that request. Automatic
  downloads skip attachments already past the window, and the sweep drops
  unfinished automatic downloads that fell past it. Forever removes nothing.

- The account database returns freed space to the filesystem (mdk#2314 step
  6). Once a quarter of it is free pages, the volume has room for two copies
  of the live data and that data is at most 64 MiB (the copy is built in
  memory, and its final write-back cannot be interrupted, so the cap bounds
  how long a suspend's close can wait), the account worker compacts it once;
  a rolled-back attempt is retried. Attachment bodies moved out by the
  migration are free pages, not live data. An account still over the cap
  once nothing is left to move is logged once per process with its live
  size as a coarse bucket;
  `attachment_storage_usage().migration` reads `Compacting` meanwhile, from a
  snapshot taken just before, and attachment observers wake when it starts
  and ends. Afterwards each maintenance tick and each bulk removal returns
  freed pages, so moving legacy bodies out keeps disk use flat.

- `MarmotAppConfig::white_noise()` is the default configuration with White Noise's deployment. The CLI, `wn-agent`, the conformance simulator, the dev/test constructors and the tests name it explicitly, so they keep White Noise's behaviour now that `MarmotAppConfig::default()` is neutral (host-configuration brief, PRs 2 and 3). The CLI's default keychain service comes from `MarmotDeployment::white_noise()`; the name is unchanged.

- Legacy attachment bodies move into the encrypted media store in the
  background (mdk#2314 step 6): one small batch per maintenance tick, after
  readiness, on the blocking pool. On a tight disk the move takes what fits,
  then pauses until space frees; `attachment_storage_usage().migration`
  reports `NotNeeded`, `Running { remaining_bytes }`,
  `Paused { needed_bytes }` or `Complete`, and attachment observers wake when
  it pauses, resumes or finishes. Nothing is deleted to make room. A legacy
  body that fails its digest is dropped and its attachment shows as
  previously acquired and unavailable, with download-again allowed. Database
  pages freed by the move return to the filesystem through compaction
  (below).

- Manage storage (mdk#2314 step 5): `attachment_storage_usage`,
  `attachment_storage_by_chat`, `largest_retained_attachments`,
  `remove_chat_attachments` and `remove_attachments_older_than` on
  `MarmotAppRuntime`, across both body layouts. Removal is explicit `Remove`
  (shown as removed, download-again allowed), and the media files it
  releases are unlinked before the call returns, so file-backed space frees
  at once. Explicit `Remove` through `control_attachment` now unlinks its
  released file at once too, instead of at the next media sweep.

- `MarmotAppRuntime::open_attachment_handoff` and `release_attachment_handoff`
  (mdk#2314 step 4): a private plaintext copy of a retained attachment, under
  `<account>/handoff/<lease>/<name>`, lent to an OS surface that needs a real
  file (package installer, share sheet, "open with", Quick Look). The copy is
  named after the attachment, deleted on release, with the account, or when
  the account worker next starts in a new process, and refused with the
  storage-full error when the disk cannot hold it.

- `MarmotAppRuntime::cached_public_event_previews` and `resolve_public_event_preview` keep verified public Nostr events referenced from message content in the account's directory cache (mdk#1547). The cache adds directory-cache migration 2; an older build refuses the upgraded cache. `AppError` adds `InvalidPublicEventReferences` for batches over 16 references.

- Account-wide local attachment pages expose bounded typed metadata, group/sender/date selection, continuation cursors and retention deadlines. Reads start no acquisition or relay activity.

- `MarmotAppRuntime::submit_prepared_media_snapshot` admits the captured ordinary-media payload with a stable token and consumes only its unchanged captured draft in the same transaction. Newer or cleared drafts cannot replace the payload or block admission.

- `MarmotAppRuntime::acknowledge_group_catching_up` records that the user accepts the fork risk of changing a group that is still catching up, so the next group change at the current epoch proceeds.

- `MarmotAppRuntime::group_commit_delivery` returns the relays still owed the group's last change (`GroupCommitDelivery`), and `acknowledge_group_commit_undelivered` lets the next group change through after `GroupCommitUndelivered`.

### Fixed

- Sends, media preparation and group changes continue when the pre-send group
  subscription refresh fails, for example because a group's relays are
  unreachable (mdk#2562). A token send no longer turns `Rejected` moments after
  admission: publishing carries its own relays, and the refresh stays armed for
  the worker's retry. Convergence retries still require the refresh, and an
  inactive account still fails it, so its messages keep taking the
  inactive-account queue.
- `ctutils` 0.4.5 fixes non-constant-time mask generation and `u128`
  comparisons (RUSTSEC-2026-0385).
- `shutdown_and_close` and `close_storage` now close every connection that
  can hold a lock in the Marmot root before releasing the root lease,
  including each account engine's own `session.sqlite` connection and opens
  still in flight. Before, only the app's cached connections closed, so the
  lease could be released while a worker still held the database: the state
  behind iOS `0xdead10cc` kills, and a Notification Service Extension could
  take the lease while the engine was still writing. Each resource registers
  a `storage_sqlite::DatabaseCloser` when it opens, and the app opens the
  engine's connection itself and hands it to the session
  (`SessionConfig::with_storage`).
- Opening a database the process already holds open, such as a second
  connection to `session.sqlite`, no longer drops the live connection's POSIX
  locks. That let another process, such as the iOS Notification Service
  Extension, take the database exclusively and checkpoint, truncate or
  reinitialise its `-wal`/`-shm` under it (mdk#2351).
- A hydration-quarantined group no longer stops every conversation from
  receiving (mdk#2318). The worker reads no delivery while an effects batch is
  retained, and a strict read of the quarantined group failed that batch on
  every retry while sends kept publishing. Its events are now projected
  best-effort, a failure naming a quarantined group defers only that group's
  events (recovery re-derives its projection), and a locally deleted,
  quarantined group stays subscribed on its stored route. A head batch that
  keeps failing is logged after four retries and at each doubling.
- An inbound group event is rebuilt and verified once, not once per relay
  copy: relay timing is recorded from authenticated event ids and a retained
  ciphertext body is reused, while each replay source keeps its own claim
  (mdk#1799). Subscription relays are released after their last owner, so an
  account whose relay set rotates no longer accumulates relay connections for
  the process lifetime (mdk#1040).
- History recovery no longer lets stalled routes spend every pass before
  healthy peers are searched. Routes run in bounded concurrent slots that
  refill as each finishes, the complete pending plan is kept so skipped and
  refused work stays retryable, negentropy work on a shared relay connection
  is bounded per relay, and coverage debt is kept when retention makes an old
  window unsearchable.
- Bounded reconciliation keeps moving. A pass that ended in refusals at a full
  deferred queue now saves its replay cursor once every comparison event has
  had its ingest attempt, so the next pass fetches past the refused prefix
  instead of the same events; refused ids stay fetchable and still withhold
  the certificate. Each route pass ends at the caller's deadline, so events
  the relay already returned are kept instead of cancelled with the pass. A
  relay gets 5 s for its first NIP-77 reply and 20 s for the pass, instead of
  500 ms and 2 s, and once one relay has compared, the ones still pending at
  half the remaining pass time count as route timeouts.
- A generated identity's setup no longer advertises the app's configured
  relays first. While its setup journal was open, the KeyPackage lane
  published any missing relay lists (kinds 10002 and 10050) built from the
  app's relays alongside the lists the user chose, and where the bootstrap
  batch never landed those stayed the account's write and inbox relays. An
  open setup journal now owns the account's relay lists until they are
  projected.
- Pending-Welcome queries reconcile delivery obligations in one state-filtered
  scan per live group (mdk#1798). Outstanding-only recovery reads `Sent` rows;
  completed and canceled invites remain tracked for repair-index cleanup.

- `follow_user` and `unfollow_user` edit the account's current kind-3
  contact list in place (mdk#2268). A follow appends one `p` tag and an
  unfollow removes that account's `p` tags; petnames, relay hints, other tags
  and the content are republished unchanged. Before, every edit rebuilt the
  list from bare `p` tags, dropping that metadata. When the list has 2,048
  follows or more, the most MDK reads from one list, both refuse with
  `AppError::FollowListTooLarge` and publish nothing; before, they
  republished the list cut to its first 2,048 follows.
  `MarmotAppRuntime::update_account_follow_list` and
  `MarmotApp::update_account_follow_list` run the same edit against chosen
  relays.

- An epoch-gap recovery pass now fetches the route's newest events in the
  comparison window (256 events and 4 MiB per relay, inside the pass deadline)
  from each relay its comparison did not vouch for. A commit first accepted
  long after it was wrapped keeps its wrap-time `created_at`, below every
  subscriber's live `since`, so a relay that could not compare never returned
  it and the member stayed at the old epoch (mdk#2256). These events are
  admitted like comparison events but never certify the route or move its
  replay cursor. `publish_outcome` audit rows gain `event_age_secs`.
- Epoch-gap fallback searches older raw pages when a relay cannot compare,
  instead of repeatedly fetching only its newest 256 events (mdk#2257).
  Bounded advisory hints resume across pass cuts. Held-only traversal does
  not reset backoff or the durable park count, including after reopening.

- Offline catch-up stages each group's complete range before MLS processing and
  pages every route of a clamped reply backwards (#2375, #2381). Without a
  durable cursor it requests retained history, not the recent live tail, even
  when the relay refuses NIP-77. The account recovery owner preserves unresolved
  original windows across cancellation and reopen. All native group input,
  including live tails and local publication fanout, bypasses live-queue/spill alternation; retained spill
  rows join the ordered range before decryption. Current waiting peers fence
  release, and replacement requests establish their own boundaries. Unservable
  original ranges raise the existing history notice instead of silently blocking
  the cursor; terminal group removal retires obsolete native scopes. Native
  backend errors remain visible and automatic retries back off. Native-fed live
  messages run the same receive recovery and inbound projection measurement as
  ordinary deliveries. A live cursor-check failure preserves already-durable
  delivery counts. Committed native and comparison chunks publish during startup
  and follow-up drains, rather than waiting for the whole batch to settle.
  Direct catch-up failures retain already-committed native outputs in their
  completed prefix. Native ingests contribute to the existing drain delivery
  counts, including eventless deferred input.
  Native input wakes `next_event` for pending convergence or epoch backfill
  even when no visible event was produced.
  Native turns batch optional reconciliation-inventory writes at the existing
  four-frame boundary. Engine/app persistence, seen receipts and frame ACKs
  remain per delivery; structural input keeps immediate inventory bookkeeping.
  Route refresh skips convergence and epoch reads when no prior route can retire.
  Recovered Welcomes publish `GroupJoined` before live-subscription I/O and
  retain their grant-owned post-join history work in both streamed chunks and
  final comparison results.
  Epoch-gap page hints wait for every routed delivery to be retained or
  definitively rejected, including comparison/window duplicates.
  A recovered canonical context rearms ready retained ciphertext so deferred
  messages retry without another relay delivery or manual convergence retry.
  Already-held copies adopt durable spill ownership before
  source replacement, without copying the ciphertext. Empty or silent peers do not
  create notification loss. Sender-ratchet tolerance remains 100; timestamp/id
  ordering does not establish sender-generation order within a single second.

- `control_attachment` Remove opens the account's media store before the
  removal commits, so a store that cannot open (for example while storage
  closes) fails the call before anything is removed instead of reporting an
  error for a removal that already happened.

- The retention sweep no longer prunes a message the unread projection still
  counts unread (mdk#2425). The sweep used to compare only wall-clock
  `timeline_at` against the read marker, so it deleted a received message
  that shared the marker's second with a higher id, or one that arrived in a
  later epoch while the sender's clock ran behind the marker. Storage now
  answers the sweep with the projection's own cursor comparison over the rows
  whose pinned expiry has passed, the same rows the prune deletes; the page
  scan, its 20-page cap and the per-page classifier are gone.
- A device woken mostly by notifications now detects that it is stuck behind
  its group. Notification wakes (`CursorPersistence::Frozen`) retain
  undecryptable traffic without tracking stalls, and the main app later sees
  that traffic only as duplicates, so epoch-gap recovery armed only by chance.
  The next `Advance` open now rebuilds the evidence from the retained deferred
  rows, with the same filters live detection applies (mdk#2257).
- `edit_message` refuses with `AppError::InvalidEditTarget`, publishing nothing, unless the target is an available chat message this account sent. Before, the CLI, bindings and connector could publish an edit of another account's message, a reaction, or a deleted message to the whole group, report it as sent, and have every recipient ignore it. Queued local edits apply the same rule at admission. The check is fail-fast against this device's view when the edit is requested, not a guarantee: recipients stay authoritative, and a delete that lands afterwards still yields an ignored edit. A target whose own publish failed and is awaiting retry stays editable.
- Accounts in many groups no longer fill a relay connection's REQ limit (mdk#2266).
  Live group subscriptions go out in batches of up to 50 routes per REQ instead of
  one REQ per group, so a 1,000-group account holds about 21 REQs per relay where
  it used to hit strfry's 200 at about 200 groups. Groups past the limit are no longer
  refused, and history recovery's fetches on that connection find room unless an
  account's routes split across many relay sets or floors.

- Inviting or looking up an account that has published only legacy-profile KeyPackages
  (including MDK 0.8 publications) returns `MissingKeyPackage` with reason `ObsoleteOnly`
  instead of `InvalidKeyPackageEvent` (mdk#1975). Legacy packages are still never selected,
  never hide a current package's rejection. A lookup that ran out of time or relay
  coverage reports `DirectoryLookupIncomplete`; `RelayDirectory` remains for a fetch
  that failed.
- Group changes fail with `AppError::GroupCatchingUp` while unresolved epoch-gap recovery (pending, parked or with its notice dismissed) covers the group's current local epoch. Before, a device that knew the group had moved on could still commit from its stale epoch and fork the group (mdk#2258). The check is advisory: after the user accepts the risk, `acknowledge_group_catching_up` lets the change through. Due self-updates wait up to 24 hours for the gap to close. Messages and leave are not affected.
- One unreachable relay no longer fails an account's transport activation or
  group sync (mdk#1951). Once a relay had failed two connection attempts, the
  relay client refused new subscriptions to it, and when that was a route's
  only relay the whole activation rolled back, taking the inbox and every
  healthy group offline. The client now keeps such a relay's subscription and
  sends it when the relay reconnects. `NostrAdapterMetrics` gains
  `activations_full`, `activations_degraded`, `activations_failed`,
  `group_syncs_full`, `group_syncs_degraded` and `group_syncs_failed`; struct
  literals need the fields or `..Default::default()`.
- A group subscription sync re-sends only the batched subscriptions of the
  relay sets its change touches. Joining or leaving one group used to re-send
  every batch on every relay, briefly doubling each relay's subscriptions, and
  a relay that refused its new subscription failed the whole sync. Now each
  changed relay set commits on its own; one that fails keeps its live
  subscriptions, and the next sync retries only that set.
- A failed or cancelled transport activation no longer leaves untracked REQs
  live on the relay. They used to stay open until disconnect, be re-sent on
  every reconnect, and use up the relay's per-connection subscription limit
  until the account's own subscriptions were refused (#2262).
- A live replay that a relay cut short at its default page (500 events on
  strfry) no longer counts as complete coverage. The relay's stored history is
  paged backwards before its end-of-stored-events counts, so older events in
  the replay window are no longer skipped (#2263).
- An explicit attachment download the device lacks room to publish no longer
  retries forever. The download's disk need (disk reserve plus twice the body:
  its ciphertext and its stored file, less what is already checkpointed) is
  checked as soon as a response declares the size, as a body grows, and
  before the completed-body receipt, counting only the bytes the attempt
  itself still has to write.
  A shortage, or a database that reports it is full while publishing, parks
  the job as `AttachmentTransferState::StorageBlocked` with its ciphertext
  checkpoint instead of scheduling a timer, recording the free space it needs
  in the worker's own frame. The worker readmits it once free space exceeds
  that by 4 MiB and admission would pass; a job that parks again waits out its
  park streak (15 s doubling to an hour), and explicit Retry readmits at once.
  With a strong validator the in-memory sink publishes a checkpointed body
  without another request and the file sink re-requests at most its unsaved
  tail; without one both start over. A full database records at least the free
  space seen at the refusal plus the body and withdraws the completed-body
  receipt. If even the park write fails, the error is returned and the lease
  recovers the job. Parked checkpoints are kept for at most seven days after
  the latest park. Explicit bodies between the transfer limit and 512 MiB take
  the file sink, which follows the same rule (#2239).
- Receiving an attachment no longer holds several copies of it in native
  memory. The body buffer is reserved once from the declared length (an
  undeclared length grows geometrically to half the transfer limit and then
  once to the limit, so the buffer never exceeds the limit and the copy while
  it grows holds at most 1.5 times it; a failed reservation is a transient
  failure, not an abort), decrypted in place, and explicit downloads above the
  automatic transfer limit stream through the existing private file sink.
  Publication writes the body to the encrypted media store, never to a SQLite
  value (see Changed). Integrity checks, resume and retention behavior are
  unchanged (#2241).
- Self-update maintenance commits now publish through the same durable frozen fanout as every other commit. They still confirm on the first relay acknowledgement, and the app's fanout retry schedule keeps retrying every group relay that missed them. Self-updates staged before upgrading finish on their legacy record, which no longer stops retrying when its post-confirmation marker write fails.
- Every publish pass, including secondary retries after a commit confirmed, writes `publish_attempt` and `publish_outcome` audit rows with the endpoints attempted, accepted and failed in that pass.
- A relay still pending when a multi-relay signed publish meets quorum is now reported as `publish acknowledgement unknown` instead of being dropped from the outcome.
- Group changes fail with `AppError::GroupCommitUndelivered` once the group's last confirmed change has been owed to a group relay for two minutes. Before, a device could keep building on a change that members reading only the other relays never received (mdk#2255). The check is advisory: after the user accepts the risk, `acknowledge_group_commit_undelivered` lets one change through. Both advisory checks are evaluated together, so a change refused by both can be acknowledged past each in turn. Due self-updates wait up to an hour for delivery. Messages and leave are not affected.
- History recovery now records why each relay failed. The v5
  `recovery_attempt_finished` row lists each failed relay once, as a hashed
  endpoint reference, with a failure class: NEG-ERR and its reason's category,
  strfry's negentropy-cap NOTICE, a first-reply or pass timeout, a relay outside
  the pool or not usable, the comparison limit, a refused or unexpected fetch,
  withheld events, the pass's own budget, or a local error. `relays_failed`
  and `relays_incomplete` now count distinct relays; before, they were summed
  per compared route and could exceed `relays_required` (#2265).

### Maintenance

- Use `AtomicU64::try_update` for runtime telemetry duration totals to remove
  the `fetch_update` deprecation warning; saturation and memory ordering are unchanged.
- Removed the 41 Delete/wiring tests identified in #2413 across the Rust crates
  and Hermes/OpenClaw integrations. Runtime behavior and public contracts are unchanged.

## 0.13.0 - 2026-10-12

### Breaking changes

- External-signer accounts move their device-local SQLCipher key from the
  plaintext `.external-sqlcipher-secret` file into the configured `SecretStore`
  (`.external-sqlcipher/<account label>`) on first open, then scrub and remove the
  file. Older binaries cannot open these databases; downgrade is unsupported.
  Opening a database with neither credential fails instead of generating a key.

- `PresentedChatRow` adds `draft_version: Option<ChatListDraftVersion>`; struct
  literals must set it. `MessageDraftRevision::includes_chat_list_version`
  compares the two. An identical-text draft save now advances the revision.

- `GroupEvent` adds `LocalGroupCopyTerminated`, `LocalGroupCopyRestored` and
  `GroupMemberLeavesRemoved`; update exhaustive matches. See Fixed for their
  semantics.

- `AppError` adds `ModerationReportingNotConfigured`, `InvalidModerationReportConfig`,
  `InvalidReportedPublicKey`, `CannotReportSelf` and `ModerationReportRateLimited`;
  update exhaustive matches. `MarmotAppConfig` adds `moderation_report_config`;
  struct literals that do not use `..Default::default()` must set it.

- Attachment history adds `AttachmentRole` and the required `AttachmentEntry.role`
  field. Update Rust struct literals; gallery consumers can exclude `InlineEmoji`
  without changing original slots, parser verdicts or acquisition references.
  See [the attachment-history handoff](../marmot-uniffi/ATTACHMENT-HISTORY.md).

- `RelaySyncSnapshot` adds `refusals: Vec<RelayRefusalStats>`. Struct literals
  must set it (`Vec::new()` keeps the old meaning); serialized snapshots omit it
  when empty and older ones still deserialize.

### Added

- `MarmotApp::set_startup_diagnostics_enabled` and `startup_diagnostics_snapshot`
  (`NativeStartupSnapshot`, `NativeStartupStage`, `NativeStartupOutcome`,
  `NativeStartupObservation`) report opt-in, in-memory account, store and
  key-opening phases, migration progress and async completion, with bounded
  history and drop counters. Snapshotting does not query storage or the keystore,
  and ordinary construction keeps capture disabled.

- Relay refusals of live subscriptions are no longer dropped silently (#2247).
  When a relay answers an inbox, group or maintenance REQ with `CLOSED`, the
  account's v5 audit records a `subscription_refused` row: per relay (hashed)
  and route kind, the reason category, whether the relay client kept the REQ
  for a later AUTH or dropped it, and how often. `RelaySyncSnapshot.refusals`
  (and `wn relay-stats`) counts refusals by opaque relay index, route kind,
  category and disposition. `RelayRefusalStats`, `SubscriptionRouteKind` and
  `SubscriptionRefusalDisposition` are re-exported.

- Opt-in SOCKS5 routing. Set `WN_SOCKS5_PROXY` (a numeric `ip:port`) and,
  optionally, both `WN_SOCKS5_USERNAME` and `WN_SOCKS5_PASSWORD` before the
  runtime starts. Relay publishing, account receive and history pools,
  directory reads, moderation reports, Blossom media, Open Ranking and
  collector/audit uploads then connect through the proxy. Relay hostnames
  resolve at the proxy; HTTP still sends the locally validated IP. The policy
  is read once per process, ignores `ALL_PROXY`/`NO_PROXY`, and never falls
  back to a direct connection. With all three variables unset, routing is
  unchanged. See [SOCKS5 routing](README.md#socks5-routing).
  - `MarmotApp::try_with_relays_and_account_home_and_config` now fails with an
    `InvalidInput` I/O error when the `WN_SOCKS5_*` settings are invalid
    (partial credentials, a hostname or a zero port). The infallible dev
    constructors open, but every relay and HTTP connection is refused.
  - `MarmotAppRuntime` agent preview publishing and watching return an
    `Unsupported` I/O error while SOCKS5 is on, because the proxy cannot carry
    QUIC.

- `MarmotAppRuntime::submit_moderation_report` privately reports an account to
  the deployment's moderation team. It sends a NIP-56 kind-1984 rumor, sealed by
  the account key and gift-wrapped per NIP-59 (through the shared Welcome wrap
  path) to the configured reports key, and publishes only to the configured
  relays without account AUTH. This is additive: `report_message`,
  `content_reports` and `dismiss_reports` are unchanged. Reports never carry
  message, group or relay identifiers. Signed wraps are staged before publishing,
  retried after `catch_up_accounts` and purged on sign-out and wipe. Repeats
  within 10 minutes return the existing outcome, and each account may send 20
  reports per hour. The new
  `moderation_reporting_available`, `retry_pending_moderation_reports` and
  `MarmotApp::set_moderation_report_config` complete the surface. See
  `docs/marmot-architecture/moderation-reports.md`.

- Opt-in relay telemetry exports `relay_reconciliation_attempts` and
  `relay_reconciliation_order_unproven_passes`: device-wide, unlabeled counts
  of NIP-77 history-repair passes, and of group passes that returned nothing
  because no time order covered the missing history (#2086). Repeated, those
  passes end in a "history may be incomplete" notice.
  `NostrAdapterMetrics` gains `reconciliation_order_unproven_passes` and
  `NostrReconciliationSummary` gains `order_unproven`; struct literals need
  the field or `..Default::default()`.

- `MarmotAppRuntime::create_identity_local_ready_with_initial_profile` makes a
  caller-selected profile the first public kind-0 of a generated account, so
  contacts never see the key-derived default name. A setup resumed past
  its first local step ignores the profile and returns what its bootstrap
  publishes.
- `AccountManager::propose_onboarding_relay_repair` previews exact ordered
  tags, content and minimal relay changes without signing or publishing.
  Approval retains the existing revision and source-event checks; typed
  previews require checkpoint version 6.

- `MarmotAppRuntime::message_reactions` returns complete local reaction details for one exact
  account/group/message, with one effective entry per sender/emoji and no
  conversation-preview cap. Missing, hidden, deleted, invalidated and
  retention-pruned targets return no participants; blocked reactors are excluded.
  The read performs no network work or conversation-history scan.
- `MarmotAppRuntime::upload_media_files` and
  `upload_media_files_with_client_token` upload file-backed attachments
  (`MediaFileUploadRequest`, `MediaFileTransferControl`) without whole-file
  byte arrays: sources are snapshotted and encrypted into owner-only files
  under the account's `media-staging/` before the first PUT, with the existing
  wire format, ordered server fallback on identical ciphertext and the
  existing publication and local-send admission. Optional retention streams
  into SQLCipher through `stage_attachment_upload_files` and stays bounded by
  the file-backed 900 MiB ceiling while preserving the account quota.
  Explicit large acquisitions use private file sinks, bounded authenticated
  decryption and ciphertext Range checkpoints. Legacy arrays retain their
  smaller limits. Cancellation observed before admission starts publishes
  nothing; admission itself is not interruptible. File uploads wait for their
  size-bounded endpoint attempts without the legacy 16-minute response timeout.
  File uploads require the server descriptor's `sha256` and `size`. (#2175)

### Changed

- Polls can be created in direct conversations as well as groups. Renaming or
  reclassifying a conversation does not disable an existing open poll.

- A sync drain stops waiting once every relay has answered its history REQs,
  counting a relay that refused one for good as answered, instead of running
  to `SDK_FIRST_SYNC_WAIT` / `SDK_DRAIN_WAIT`. A refusal is not evidence of
  served history, so live cursor promotion and incremental activation reuse
  still require end-of-stored-events from every relay.

- `relay.damus.io` is no longer on the retired-relay denylist; the relay is
  still operating. `retired_relay_hosts()` now returns only
  `relay.nostr.band`. Members whose kind-10050 inbox list names only
  `relay.damus.io` can be invited again.

### Fixed

- Invites recover a member's KeyPackage from up to eight discovery relays when
  their advertised outboxes have no usable one, checking signed deletions and
  newer slot replacements before using it. Lookup stays within the existing
  50-second deadline and incomplete coverage stays retryable (#2200).
- Durably accepted sends no longer wait behind startup recovery, automatic push
  gossip, a pending retry deadline or an older publication's secondary-relay
  retry once required acknowledgements and MLS confirmation complete.

- Catch-up downloads a large group backlog oldest first. When more history
  is missing than one comparison pass fetches, the pass narrows to the oldest
  part that fits, so commits no longer arrive ahead of older messages and move
  a member's epoch past messages it can then never read (#2086).
- Catch-up downloads missed group history in far fewer round trips. Each
  comparison pass now fetches up to 256 events (1 MiB), across all relays, in
  batched requests instead of 16 one-at-a-time requests, so a backlog of a few hundred
  messages arrives in a couple of passes instead of dozens. A long drip gave
  commits time to move a member's epoch past older messages it had not
  downloaded yet (#2086).
- Profile, follow-list and relay-list saves still return on the first relay
  acknowledgement, but relays the quorum cancelled now receive the identical
  signed record in a bounded background send. Previously those relays kept
  serving the older version, such as a generated signup name (#2216).

- Explicit onboarding relay edits now preview and publish the selected endpoint
  changes without rebuilding untouched tags: mixed NIP-65 roles, duplicate
  occurrences, tag extensions, unrelated tags and event content survive, including
  when a host supplies an equivalent URL spelling. No-op selections cannot publish. Approval revalidates the exact preview and current
  endpoint policy; restart retries the same persisted signed event. Manual edit
  checkpoints use version 7, which older readers reject; no database migration
  or binding signature change is required. Follow-up to #1979.

- File acquisition enforces disk reserve with or without resumable validators,
  saves interrupted ciphertext tails, retries a rejected resumed representation
  from zero without consuming redirect hops, and discards responses exceeding
  their advertised total. Completed files keep progress in ciphertext units.
  Cancelled file upload completion releases staging even when `send` is false.
- Lossless relay repairs accept case-insensitive NIP-65 read/write markers,
  matching relay-list inspection while preserving their original spelling
  and extension fields through approval and publication.

- Commands and maintenance retain committed activity before subscription waits.
  Manual and scheduled convergence keep subscriber updates owned through route,
  checkpoint, notification and invitation waits, including cancellation.
- Maintenance deadline write failures preserve committed effects. Quiet ticks
  and reopen repair missing deadlines and partial completion without another
  MLS commit or reuse of terminal obligation IDs. Deadline collision repair
  keeps the 24–36-day period; ordinary epoch activity does not postpone an
  overdue periodic rotation.
- Test-only conformance progress distinguishes bounded confirmation replay
  through unchanged opaque rows from a stalled convergence drain.

- Historical canonical replay clears stale removal metadata when the selected
  local MLS leaf remains active, without emitting a false restoration event.
  Activity from commits preceding a disband survives a later terminal-cleanup
  failure. Confirmation replay retries share the normal background row and time
  budget and resume beyond an unchanged deferred prefix. An admitted slice makes
  progress even when storage preparation consumes its wall-time allowance.
- Quiet projection repair releases the accepted delivery's cursor pin. Resumed
  chat and poll publications wake recipients after source revival and checkpoint;
  projection or checkpoint failures retain that session's notification obligation.
  Sent wake ownership lasts through partial fanout acceptance and acknowledgement
  retry, preventing duplicate wakes from resumed publications or direct-send cleanup.

- Identical same-actor fork activity retains its reaction target when a fresh
  canonical commit replaces a withdrawn origin; adoption and revival are atomic.
  Canonical removal and membership cleanup commit together; their native events
  survive later candidate-cleanup failures. Retained-history restoration resumes
  enrolled periodic maintenance without reusing failed work IDs.
- Projection retry retains bookkeeping and failed-message updates as well as
  native events. Live receive keeps the owning client until projection and its
  checkpoint finish. Outbound sends reconcile retained route changes and retry
  failed subscription rebuilds. Comparison admission/checkpoint failures preserve
  repaired subscriber updates.
  A second local deletion discards obsolete retained projections. Terminal groups
  that never reached app projection do not stall later batches. Queues remain
  session-local; this does not claim crash-durable activity replay.

- The HPKE dependency now uses `libcrux-kem` 0.0.10, fixing malformed hybrid-key
  and short-seed panics (RUSTSEC-2026-0330 and RUSTSEC-2026-0331). A documented
  compatibility patch preserves the existing HPKE and OpenMLS versions.

- Group-activity reaction targets retain each accepted commit's authenticated
  actor, source-state delta and fork-withdrawal origin. Authors and recipients
  use the same activity derivation. Account membership rows describe first-leaf
  arrival and last-leaf departure; sibling-only changes create no misleading
  account invitation or departure. Display-component decoding no longer blocks
  otherwise valid legacy MLS evolution. Valid profile repairs retain rename
  activity with an unknown previous name; unreadable resulting components
  produce no invented display values.
  Device-local termination/restoration effects drive participation and pending-send
  cleanup independently of timeline activity. Push cleanup follows actual leaf
  transitions, preserves surviving destinations and clears tombstones only for
  departed accounts. Restoration preserves archive choices and outstanding leave
  intent; reopen repairs terminal projections from durable removal markers.
  Manual convergence retries observe the same native effects as scheduled
  convergence, including reportless membership changes and leaf-token cleanup.
  Group commands and maintenance also observe native membership decisions
  produced while settling retained commits. Secondary projection or route-refresh
  failures preserve the canonical publish result. Failed projection batches
  retain their source identity/time in a session queue; later delivery, drain and
  convergence observations cannot overtake them. Successful-prefix subscriber
  updates survive a later write failure, including an older blocked batch.
  Retries resume completed native and activity-row phases instead of repeating
  old termination cleanup over newer sends. Repaired updates precede newer
  deltas and are returned once by quiet direct-client sync and event reads;
  cancelled drain checkpoints, receive waits and explicit-sync recovery waits
  retain progress and pending notifications. Completed pending-send cleanup retains its exact storage update
  across chat-list conversion failures; message and Welcome notifications wait
  for acknowledgement completion, and retries re-stage removed acknowledgements.
  Push gossip never enters partial host-message summaries. Route rebuilds and
  failed hydration token sweeps use bounded worker retries; one group's failed
  sweep does not block other groups or route refresh. These retry queues are not durable.
  Local termination preserves peer push records and tombstones. Late gossip
  cannot re-add an absent account/leaf pair; hydrated open reconciles missed leaf
  cleanup without treating unreadable groups as empty rosters.
  A pass ending in disband retains preceding commits' activity before the terminal
  row, without emitting the closing commit's incidental member removals.
  Drained and retried batches retain committed activity even when an unrelated
  publication fails. Publish confirmation commits retained anchors and native
  membership cleanup before consuming its retry handle, preserving author
  activity after transient storage failures. Inbound replay failure after confirmed
  publication retains a session retry without changing the publish result.
  Replay-only work remains visible to the convergence scheduler after its
  one-shot notification is consumed, respecting terminal, unrecoverable and
  pending-publication gates and the worker's existing error backoff.
  Eviction realization commits its
  marker, roster and queued-work cleanup together before emitting events.
  Forgetting a group removes its queued projection work without blocking other
  groups. Manual and scheduled retries preserve finalized subscriber updates
  when later route, retention or checkpoint work fails. Maintenance reconciles
  the final canonical local leaf when a batch terminates and then restores a copy,
  without reviving previously failed obligations.
  Rust consumers must handle the three new non-timeline `GroupEvent` variants.
  Existing row IDs and correctly attributed stored rows remain unchanged;
  no account reset or destructive history migration is required.

- When a member lookup does not complete and the member's known inbox relay
  list has no usable relays, the invite now fails with "known member inbox
  relay list has no usable relays and its refresh did not complete" instead
  of "relay-list absence was not authoritatively established". The error is
  still retryable. A completed lookup still returns
  `AppError::MissingMemberInboxRoute`.

- A sent message the engine queued while the group was converging is no longer
  marked failed when an unrelated publish in the same batch fails, and a sent
  row already marked failed revives once a relay accepts its fanout. Before,
  other members received the message while the sender's row stayed failed
  forever, and a sender's poll showed no projection.

## 0.12.0 - 2026-10-02

### Added

- `MarmotAppRuntime::group_app_component` and `update_app_component` read and
  admin-update optional application-owned MLS group components (ids at or
  above `0xf000`). Invalid ids, required components and oversized state fail
  with `AppError::InvalidAppComponent`. (#1929)
- `MarmotAppRuntime::request_explicit_attachment` joins or promotes attachment
  demand to explicit priority without resetting retry budgets, backoff or
  active deadlines. (#2142)

- Hosts can declare a separate kind-10050 inbox relay list.
  `AccountSetupRequest::inbox_relays`, `AccountRelayListBootstrap::inbox_relays`
  (`with_inbox_relays`) and `OnboardingOptions::inbox_relays` set it for
  generated-account bootstrap, missing-list publication on import or login,
  and onboarding's recommended inbox relays. Empty keeps the previous
  behavior: `default_relays` declare both the NIP-65 and the inbox list.
  Persisted setup contexts and onboarding checkpoints without the field resume
  unchanged.
- `MarmotAppRuntime::poll_votes` pages each voter's effective poll selection
  (`PollVotePage` of `PollVote`) with the same rules as the timeline poll
  tally. (#2091)
- `MarmotAppRuntime::send_tagged_text`, `send_tagged_media`, and
  `react_with_media` add application tags (for example NIP-30 `emoji`) to a
  kind-9 chat, a media chat, or a kind-7 reaction; the reaction emits its
  attachments as `imeta`. `MediaUploadRequest::message_tags` does the same for
  a sent upload. Tags are capped at 64 rows and 16 KiB of values, and `imeta`
  rows are rejected.
- `ConversationReaction::reaction_message_id_hex` names the earliest active
  kind-7 carrying that emoji, so a NIP-30 reaction's image can be resolved.
- Account-worker startup is observable stage by stage. Six runtime
  operations, `account_startup_spawned`, `_open_queued`, `_account_state`,
  `_session_open`, `_client_restore` and `_ready_handoff`, record one span
  per stage a starting worker enters. A span stays in flight while the stage
  runs, even after its worker was aborted, and ends as a timeout if the
  ready-wait expired in that stage. An expired ready-wait now fails with
  `account worker startup timed out at <stage>`; hosts that matched the old
  message exactly should match its prefix. (#1911, #2098)

### Changed

- A durable chat mute suppresses ordinary notification traffic but still emits
  a typed direct mention of the receiving account. Sender blocks still suppress
  those mentions. Hosts using notification subscriptions apply their own
  permission, channel, and foreground policy to emitted updates.
  (marmot-protocol/whitenoise-android#2984)
- A successful outgoing upload stages a private local copy before the message
  is published. Once the send is confirmed, the staged bytes gain owners and
  are promoted to retained attachment bytes, so the sender reopens the file
  without reacquisition. Staging is best-effort and bounded; its failure never
  blocks the send. (#2142)

### Fixed

- v5 audit rows keep the engine's `pre_membership_event`,
  `app_payload_retention_expired`, `peel_failed_no_snapshot` and
  `quarantined_group_input_deferred` message reasons instead of writing them
  as `unclassified`. Older v5 rows with an `unclassified` reason stay
  ambiguous (#2120).
- Import and external-signer onboarding now searches the built-in public
  indexers alongside the host's discovery relays when checking an identity's
  profile, follows, and kind-10002/10050 relay lists. Previously a host that
  passed only its own messaging relays could see an existing identity's lists
  as missing and be offered (or automatically approve) a defaults-only
  replacement. A missing list is now concluded, and a repair approved, only
  when every searched relay, indexers included, answers. Indexers are dialed
  on top of the 16-relay inspection cap, so they neither displace the host's
  or the account's declared relays nor get dropped themselves. Repairs still
  publish only to the host's discovery relays and the account's declared
  relays, not to the indexers. A host-selected set from
  `set_onboarding_discovery_relays` is used as given, without indexers, so an
  unreachable indexer can be bypassed. Loopback (development) routes are
  unchanged, and the KeyPackage device check keeps its existing sources.
- A route change, such as creating or leaving a group, no longer resets
  history recovery for every route. Routes whose own window and required
  relays are unchanged keep their certificates and quiet streak; only changed
  and new routes are compared again. Before, each new DM restarted recovery
  over every route, so on accounts with many chats it rarely finished
  (#2110).
- History recovery no longer retries forever when a required relay never
  answers while another required relay answers. After six such comparisons
  for an unchanged goal and required relays, the route counts toward parking
  with the existing "history may be incomplete" notice. Offline passes and
  routes skipped or timed out by the local deadline spend no parking budget
  (#2110).
- Creating a group no longer rebuilds the whole routing table. It installs only
  the invitees' inbox routes, which the Welcome publish needs; `add_group`
  already installs the new group's routes. The rebuild took about 13 ms per
  create at 1000 chats, most of it a quadratic pass over deleted-group routes
  (#2110).
- Host catch-up (`catch_up_accounts`) and the catch-up after creating or
  changing a group no longer run a recovery job while holding the account
  worker. They drain live input and return; the worker's paced recovery job
  serves any history debt. Sends, conversation opens and new DMs no longer
  wait behind recovery, which grew with the number of chats (#2110). New
  `just bench-create-direct-message` measures DM creation latency with 300
  and 1000 existing chats.
- The post-join maintenance sweep no longer decodes every transport fanout
  once per group, which made it quadratic in the number of chats.
- Messages are no longer withdrawn as undecryptable by a convergence pass that selected
  no branch, such as the pass that settles the device's own disband. That pass never tried
  them against the group's state; they now wait for a pass that selects a branch, or for
  the engine to try them against its live state.
- A recovery comparison no longer fails when a group route, window or relay changes after
  the comparison was requested, for example when a Welcome is admitted during startup.
  Such a grant used to fail on every attempt until the next request. Each pass now compares
  the recorded incremental-history debt rather than the live routing snapshot, so it
  queries exactly the relays its settlement certifies. (#2100)
- Attachments from a message whose epoch the group had already left no longer spin in
  `RetryScheduled` forever. The receiver cached only the current epoch's encrypted-media
  key, so a media message surfaced after a commit (common for agent sends) had no key.
  The engine now captures the key for the message's source epoch while it authenticates
  the message and carries it on `GroupEvent::MessageReceived::encrypted_media_secret`,
  so projection caches it even when the same convergence pass advanced more than five
  epochs and pruned that epoch's retained state. A media message that arrives late, after
  the receiver left its epoch, gets the key from that epoch's retained state before the
  pass merges further commits. Events without a carried key fall back to the engine's
  retained epoch state (newest five epochs), and that fallback no longer gives up when
  the live export fails.
- Missing-key attachment deferrals back off and fail after about eight minutes instead of
  repeating every 15 seconds forever, and a blob that every Blossom server reports as
  404/410 fails without retrying. Retry and download-again derive a missing source-epoch
  key from the engine's retained epoch state, so they recover attachments projected before
  that key was cached.

## 0.11.0 - 2026-09-29

### Changed

- A recovery scope whose route no comparison backend could compare is no longer counted as
  a quiet pass. No relay answered it, so it spends none of the three-pass parking budget and
  is recorded as unserved; incremental history still waits for a capability change.

- Generated accounts can copy signed kind 10002, kind 10050, and kind 0 records
  to separate public indexers after bootstrap confirmation. Relay-list and
  profile edits also schedule indexer copies after account-relay acknowledgement;
  indexer latency does not delay account readiness or edit returns. Pending
  copies are cancelled on runtime shutdown or account removal.
- Account recovery completes loss of unknown scope on NIP-77 comparison certificates. A
  scope certifies when every required relay finished an untruncated comparison over a
  window that covers the scope's whole goal and every difference was admitted. A queue-loss
  goal starts at the earliest wire `created_at` among the deliveries it lost. A goal with no
  known lower bound never certifies. Cold-start and incremental history compare the
  retained 30-day inventory window. An epoch gap also completes once its group's local
  epoch passes the stalled one. A relay whose compared set fills the request limit counts
  as truncated and cannot certify. (#2068)
- A recovery obligation parks once every route it still cannot certify has been compared
  three times in a row for its goal with its required relays answering, and nothing was
  admitted or certified. It then waits for new evidence or explicit repair. A comparison whose
  required relay failed or timed out does not count; one that answered but could not fetch a
  claimed event, or whose events were not durably admitted, does. New evidence, or durable
  admission on a route, starts that route's count over. (#2068)
- Recovery compares off the account worker. The worker then admits what the
  comparison fetched a few events per turn, between commands and live input, and never
  through the live delivery queue. Recovery reuses the live subscriptions instead of
  re-subscribing, so it no longer replays history the account already holds. The separate
  online epoch-gap job is removed. (#2068)
- The inline recovery executor is gone; every cause and caller runs the one comparison
  job. A post-join maintenance boundary installs only its own REQ and completes on that
  REQ's end of stored events. Known-event demand and routes with more than four relays are
  compared off the worker too. Explicit catch-up, `sync()` and a directly owned client's
  `next_event()` drain the live queue, then run one job in place, and no longer re-activate
  transport or re-issue live REQs once the session is active; a route change still
  refreshes them. `repair_full_history` compares every route over the retained-inventory
  window in one pass inside its 60-second budget and installs no unfloored replay, so it
  no longer fetches history older than the retained window. Full history has no lower
  bound, so the repair never reports complete. When every route's window certified it
  returns `BelowRetentionWindow` and closes its request. The owner's automatic passes over
  a pending explicit request keep each route's certified window, off the parking streak,
  and close it once every route is certified: no explicit-history debt is left
  to park into a "history may be incomplete" notice, and nothing is recorded as coverage.
  Otherwise it returns `CoverageUnproven`, `Cancelled` or `Deadline`, and the debt stays
  open for the owner's ordinary retries. The comparison gets the first 50 seconds; routes
  that finished by then are admitted in the last 10, stopping at a turn boundary if the
  budget runs out; that budget starts once the repair holds its process credit. A certified
  window wins over the clock: `Deadline` means admission ran out, or the cutoff cut a
  route and left the window uncertified. Only cancellation discards what a pass already
  fetched.
- Account recovery certifies a route on its operated relays only.
  `MarmotAppConfig::recovery_operated_relays` names them and defaults to
  `wss://relay.eu.whitenoise.chat` and `wss://relay.us.whitenoise.chat`. A route that lists
  none of them still certifies on all of the relays recovery can dial; a retired, unsafe or
  over-cap relay is never required. The route's other relays are still
  compared and their events admitted, but their failures never withhold completion or
  schedule a retry. Changing the operated set rebuilds pending recovery scopes. (#2068)

- A full account delivery queue now spills deliveries into the account database instead of
  dropping them. The worker admits spilled deliveries through the ordinary ingest path,
  alternating them with live ones, and removes each row once ingest has seen it. Deliveries
  the account had already seen are not stored. A delivery still becomes queue loss when the
  router's hand-off is full (4,096 deliveries or 4 MiB), when it would exceed the durable
  spill limits (8,192 rows or 16 MiB per account), when its spill write keeps failing, when
  its row cannot be decoded, or when it is still unadmitted after 8 retries.
  `RelayPlaneHealth` reports `account_delivery_spilled` and
  `account_delivery_spill_already_seen`. (#1947)
- A live delivery now promotes the persisted transport cursor with its own checkpoint, once
  every account subscription has replayed its stored history and no loss is pending. An
  account that has never persisted a cursor waits for its first drain checkpoint. Only a
  drain checkpoint or settled loss used to, so a restart re-downloaded everything the
  account had received live since its last drain: on the #2069 scorecard, a full pass of the
  account's history on each relay. No checkpoint passes a delivery that a restart would then
  no longer fetch while it is queued, or taken and not yet ingested durably. That includes
  the checkpoint a catch-up drain or startup receive runs when an older delivery fails to
  ingest after newest-first replay remembered a newer cursor, which used to persist a cursor
  a restart no longer fetched the failed delivery from. A delivery goes to the durable spill
  instead of the queue when it arrives while a checkpoint saves and falls below the floor
  that checkpoint commits, or when only a live promotion put it below the floor. It becomes
  queue loss bounded by its `created_at` when the spill cannot take it;
  `account_delivery_spilled` counts it. (#2069)

### Fixed

- Account setup readiness, setup resume and onboarding reads no longer fail with a JSON
  parse error (`expected value at line 1 column 1`) when they race a setup-phase or
  onboarding-checkpoint update. Each atomic replacement of those owner-only files used to
  zero the previous file afterwards, so a reader that had already opened it could read
  zeros. Only local signing-key files are still zeroed, and their reader now re-reads
  instead of parsing a replaced key file.

- Keep conversation-window commands usable across content-only replacements
  and report a stale window when an older visible-anchor quote names a row
  dropped by a background replacement. (#2052)

- Keep chat-list-window commands usable across content-only replacements, so
  paging no longer livelocks on `StaleWindow` while other chats' previews,
  badges or order keep changing. An older visible-anchor quote naming a row a
  background replacement dropped reports a stale window.

- Keep an account's delivery route open when its relay notification consumer lags. A lag
  used to close the route and send the account worker through reconnect. The reopened
  session replayed the backlog from the loss-fenced cursor, which overflowed again, so large
  accounts looped in reconnect backoff and commands failed with `transport_closed`. The
  consumer now resumes on the same receiver and the worker keeps serving commands. It
  records the loss durably, bounded below by the lowest `since` among every REQ the
  account's SDK context issued, live or closed, or unbounded when any of them had no
  `since`, and recovers it by comparison. `RelayPlaneHealth` still counts each lag in
  `notification_forwarder_lag_incidents`, `notification_forwarder_lagged_notifications`
  and `notification_forwarder_restarts`. Only an unexpected consumer exit
  (`notification_forwarder_unexpected_exits`) still closes delivery and reconnects. (#2070)

- Hand a pending loss signal to an account's next delivery route when the worker drops its
  queue with the control record still in it. The record died with the queue, but the plane
  still counted it as queued, so the loss generation could never clear and the transport
  cursor stayed fenced for the rest of the process. (#2070)

- Publish and rotate KeyPackages without a full-history resubscription. Both used to
  activate transport with no `since`, which replayed every held event on every inbox and
  group route and left a notification lag during that replay unbounded. They now reuse the
  live activation or rebuild it from the transport cursor, like reconnect. (#2070)

- Floor the post-join maintenance REQ and retained-route REQs, so a notification lag while
  one is live charges a bounded loss. The maintenance REQ used to request the group's full
  history, and a retained route was backfilled in full on every activation. Either made
  the loss unbounded, which parks as "history may be incomplete" and keeps the transport
  cursor fenced. Maintenance is now floored at the creation of the Welcome that installed
  the copy, never the local join, so a member that was offline still sees the commits
  made between that Welcome and its join. A retained route is floored at the moment the
  device saw it replaced, and from no later than the account cursor. A retained route
  stored before this release has no such moment, so the first account load after the
  upgrade records one and keeps it: earlier sessions fetched its older traffic, and the
  comparison covers the rest. Both floors sit fifteen minutes below their anchor
  (`HISTORY_FLOOR_CLOCK_SKEW_ALLOWANCE`) to absorb clock skew. The routing table now keeps
  each group's current route first. It used to sort a group's routes by id after a route
  change, so the adapter could resume a retained route from the cursor and backfill the
  current one in full. A locally deleted group no longer lists its current route twice.
  A hidden group's route replaced while it was hidden keeps a full backfill until the
  group is restored. (#2070)
- Recover end-of-stored-events (EOSE) that a relay notification lag lost. A lost EOSE left
  its subscription's replay coverage incomplete for good: the next activation
  re-subscribed instead of reusing the live one, live cursor promotion stayed off, quiet
  drains waited out their full first wait, and post-join maintenance did not observe its
  boundary. A lag still marks no EOSE complete,
  since it cannot tell a lost one from one still coming. Once the receiver has gone 30
  seconds without another lag, each REQ issued before the lag that has not reported EOSE on
  a relay is repaired there. When the SDK recorded that relay's EOSE, the lag lost only the
  notification, and the EOSE is recorded with no network traffic. Otherwise the REQ's CLOSE
  and the REQ again, unchanged and under its own id, are queued together or not at all, and
  the relay replays from the same `since` before a fresh EOSE; the relay never sees a
  repeated live id, and the SDK keeps the REQ it restores on reconnect. A relay whose
  re-issue went out is not re-issued again, but later repairs still read the SDK's record,
  so a fresh EOSE that a later lag lost still completes; one that got nothing is repaired
  again after the settle window. The notification-loss floor does not move. `NostrRelayClient` gains
  `reissue_subscription` and `subscription_eose_received`, unsupported by default, and `NostrTransportAdapter` gains
  `reissue_subscriptions_awaiting_eose`. The `nostr-sdk` fork pin moves to
  `a9c7a6423d104c603de6ea8244265ea17f0f9d89` for `Relay::batch_msg` and
  `Relay::subscription_received_eose`. (#2070)

- Preserve normalized line breaks in ingested kind:0 `about` text while still removing
  unsafe controls from every known profile string. Previously flattened cached bios stay
  until a newer event replaces them. (#1973)

- Count account-scoped relay publishes on the shared device-wide publish counters.
  `relay_publish_attempts` was previously always zero in production. Success now
  requires the acknowledgement threshold, and publishes dropped in flight (such as
  endpoints abandoned after quorum) count under the new `publish_cancellations` /
  `relay_publish_cancellations` series rather than as failures. (#1950)
- Judge epoch-backfill overflow retry backoff by the durable delay. A loaded runner
  can spend more than a second after that reservation is written, which previously
  failed a test that still required nearly the full cooldown to be remaining.

### Changed

- Restrict the account-local overflow marker writer to durable loss evidence. The account
  mutation path imports that evidence into recovery demand; runtime dispatch consolidation
  remains separate integration work. (#1946)

### Breaking changes

- `FullHistoryRepairIncompleteReason` gains `BelowRetentionWindow`
  (`full_history_below_retention_window`): an explicit repair certified every route's
  retained window, but history below that window was never searched, and the request
  closed without leaving debt or a notice. Exhaustive Rust
  matches must handle it; bindings see only the existing error code.
- Remove `MarmotAppConfig::dev_epoch_backfill_eose_wait_ms` and
  `dev_epoch_backfill_execution_quantum_ms` with their `with_*` builders. Recovery no
  longer drains toward an end-of-stored-events budget, so neither had an effect. The
  bindings and CLI never exposed them.
- Remove `RecoveryExecutorMode` and `MarmotAppConfig::recovery_executor_mode`. The
  conservative mode ran one recovery obligation per grant as a same-schema rollback
  switch. The bindings and CLI never exposed it, and recovery now has one execution
  path. Rust callers that set the field should delete it. (#2068)
- `HostPerformanceOperation` and `RuntimePerformanceOperation` gain 28 shared and
  nine Linux-specific host stages. Downstream exhaustive Rust matches must handle
  the new variants. The snapshot struct layout is unchanged; stages appear in
  `runtime_operations`.
- `MarmotAppEvent` gains `HistoryNoticesChanged { account_id_hex, account_label }`, and
  `GroupRecoveryStatus` gains `history_may_be_incomplete` and `history_notice_ids` (both
  serde-defaulted). Exhaustive Rust matches and struct literals must handle them. (#2068)
- `AppPriorNostrRoute` gains `replaced_at` (serde-defaulted), when the device saw the route
  replaced as its group's current route. Struct literals must set it. (#2070)

### Added

- Record account recovery in the opt-in v5 audit log. The recovery owner writes
  `recovery_need_changed` when loss or demand is charged to an obligation (with its cause,
  goal bound and newly charged count), when a parked obligation's notice is shown or
  dismissed, and when a parked obligation closes; `recovery_attempt_started` and
  `recovery_attempt_finished` for every reserved attempt (obligations, endpoints, budgets,
  compared and certified routes, events retrieved, duplicate, rejected, retained and
  refused, relay counts, and a `progressed` / `quiet` / `unserved` / `deadline` /
  `cancelled` / `superseded` / `failed` outcome); and `recovery_obligation_reassessed`, its
  verdict on each obligation it settled (including an explicit request closed below the
  retained window) and whether another attempt may follow. The
  transport cursor writes `transport_cursor_advanced` for drain checkpoints, settled loss
  and retired notices, and for a live promotion only when it moves the cursor past the
  rebuild lookback, with spill and queue-loss placement counts. Each lag-lost end-of-stored-events repair
  pass writes `subscription_eose_repaired` with its relay counts (awaiting, completed without
  traffic, re-issued, re-issued earlier, failed) and whether a follow-up was scheduled. Rows carry enums, counts
  and hashed references only, and are written only when a v5 recorder is installed.

- Route reviewed host stages through the existing runtime telemetry registry,
  including its fixed metric names and all five outcomes in snapshots and OTLP.
- Surface parked recovery as "history may be incomplete". `MarmotAppRuntime::history_notices`
  lists each parked occurrence as a `HistoryNotice` (opaque `notice_id`, `HistoryNoticeCause`,
  optional group, parking time); a group's own occurrences also appear in
  `GroupRecoveryStatus`. `dismiss_history_notice` runs on the account worker and durably retires
  exactly that occurrence as its own outcome, never as coverage, returning false for a stale id.
  Retiring the last pending loss obligation releases the transport-cursor fence without recording
  a recovery success, and a late observation of retired loss releases it too instead of
  re-raising it. A dismissed incremental-history notice stays dismissed: later startups still
  compare, but parking again on the same routes and required relays raises no new notice.
  `HistoryNoticesChanged` announces parking, un-parking and dismissal; a group whose own notices
  changed also gets `GroupStateUpdated`. (#2068)

## 0.10.4 - 2026-09-20

### Fixed

- Keep pure explicit downloads outside automatic budgets and defer transient disk pressure before the verified-body receipt. ([#1939](https://github.com/marmot-protocol/mdk/pull/1939))

- Preserve verified publication across network revocation, refund interrupted acquisition claims, park denied demand without polling, and avoid permission locks around network polling. Native retries remain unchanged. ([#1939](https://github.com/marmot-protocol/mdk/pull/1939))

- Make locally accepted pending rows visible to conversation-window navigation before relay publication completes and
  avoid unused attachment plaintext hydration during draft saves. ([#1943](https://github.com/marmot-protocol/mdk/pull/1943))

- Apply execution-based exponential backoff to repeated epoch-backfill overflow failures. ([#1949](https://github.com/marmot-protocol/mdk/pull/1949))

### Breaking changes

- `MarmotAppConfig` adds `attachment_acquisition_mode`; full struct literals must set it or use `Default`. Handle the new terminal `AttachmentTransferState` and configuration/account `AppError` variants in exhaustive matches. `AttachmentTransferStatus` carries source MIME metadata for automatic policy observation. ([#1939](https://github.com/marmot-protocol/mdk/pull/1939))

### Added

- Add host-managed automatic attachment demand with denied startup and generation-fenced per-account media permission. Bound network retries and stop automatic reacquisition after retention failure. ([#1939](https://github.com/marmot-protocol/mdk/pull/1939))

- Add durable token-correlated local send admission and restart recovery without changing existing send-method
  completion semantics. ([#1943](https://github.com/marmot-protocol/mdk/pull/1943))
