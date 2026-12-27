# Changelog - marmot-c

All notable changes to the Marmot C bindings.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versions track the workspace version; releases are tagged `marmotc-v<version>`.

Unreleased entries wait as fragment files in `changelog.d/` until a release folds them in here.

## [0.25.0] - 2026-12-27

### Breaking changes

- `marmot_send_message_draft` and `marmot_send_message_draft_with_client_token` now require each prepared attachment reference's `plaintext_sha256` to match the selected draft revision's stored bytes, failing with `InvalidMessageDraft` and leaving the draft intact on mismatch (#2430). Hosts that transcode a draft attachment before uploading must save the final upload bytes as a new draft revision before uploading.
- Added `MarmotGroupEncryptionStatus` (`Unavailable`, `Classical`, `PostQuantum`) and appended `encryption_status` to `MarmotAppGroupMlsState`, changing its C struct layout and that of the types that embed it (`#4504`). Regenerate `marmot.h` and use the matching library.
- Appended inline `capabilities` (`MarmotRelayCapabilitiesSummary`, with `MarmotRelayNip11Status`) to `MarmotRelayHealthRow` (freed deeply by `marmot_account_relay_health_free`) and appended `MARMOT_RELAY_WARNING_KIND_RELAY_EVENT_LIMIT_TOO_SMALL`, `MARMOT_RELAY_WARNING_KIND_INBOX_RELAY_RESTRICTS_SENDERS`, and `MARMOT_RELAY_WARNING_KIND_RELAY_REQUIRES_HIGH_POW` to `MarmotRelayWarningKind`; regenerate `marmot.h` and pair matching headers and libraries (`#4637`).
- Appended persisted reachability fields to `MarmotRelayHealthRow`, warning metrics, `dismissed`, `affected_relays_fingerprint`, and `dismissed_until_unix` to `MarmotAccountRelayWarning`, inline `has_active_highest_severity` / `active_highest_severity` to `MarmotAccountRelayHealth`, `MARMOT_STATUS_RELAY_WARNING_NOT_DISMISSIBLE` (141) to `MarmotStatus`, three variants to `MarmotRelayRepairAction`, and six variants to `MarmotRelayWarningKind`, changing those C struct layouts (`#4637`). Regenerate `marmot.h` and use the matching library.
- `marmot_create_identity`, `marmot_create_identity_with_profile`, `marmot_create_identity_with_initial_profile`, `marmot_login`, `marmot_login_recovering_incomplete_setup` and `marmot_nip46_login` take a new `uint8_t selected_relays_only` before `out` (#4671). Pass `0` to keep the previous behavior, or `1` to keep the account off public indexers. Regenerate `marmot.h` and pair matching headers and libraries.
- A refused device-group call, such as renaming or linking a device, now returns the new `MARMOT_STATUS_REFUSED` (145) instead of `MARMOT_STATUS_RUNTIME` (31), and `marmot_last_error_message()` is then exactly the reason, for example `device_group_busy` (#4936). Before, it read `marmot runtime error: device group refused: device_group_busy`. The reasons themselves have not changed. **Code that checks for `MARMOT_STATUS_RUNTIME` or cuts off that prefix still compiles but no longer finds them**, so check the new status and compare the whole message in the same release that takes this library.
- The C ABI adds `MarmotNetworkMode`, `MarmotNetworkPolicySave`, `MarmotNetworkCheckOutcome`, `MarmotNetworkPolicy`, `MarmotNetworkStatus`, `MARMOT_STATUS_NETWORK_POLICY_UNAVAILABLE` (146), and `MARMOT_STATUS_INVALID_NETWORK_POLICY` (147). Regenerate `marmot.h` and use the matching library.

### Added

- `marmot_catch_up_accounts_with_id` runs catch-up and writes the ID used by drain markers (`#3863`).
- `marmot_subscribe_notification_events` opts in to catch-up drain markers alongside notification candidates. Read with `marmot_notifications_subscription_next_event` and free the result with `marmot_notification_subscription_event_free`. `marmot_subscribe_notifications` keeps delivering notification candidates alone (`#3863`).
- Exported `marmot_dismiss_relay_warning` (taking `kind` and `affected_relays_fingerprint`, returning `MARMOT_STATUS_RELAY_WARNING_NOT_DISMISSIBLE` for `Critical` warnings) and `marmot_clear_dismissed_relay_warnings` returning owned `MarmotAccountRelayHealth` results freed with `marmot_account_relay_health_free` (`#4637`).
- Added `marmot_propose_relay_repair`, `marmot_apply_relay_repair`, `marmot_relay_repair_proposal_free`,
  `marmot_relay_repair_apply_outcome_free`, `MarmotRelayRepairScope`, `MarmotRelayRepairMode`,
  `MarmotRelayRepairTagDisposition`, `MarmotRelayRepairReason`, `MarmotRelayRepairTagChange`,
  `MarmotRelayRepairEntry`, `MarmotRelayRepairProposal`, `MarmotRelayRepairApplyOutcome`, and
  `MARMOT_STATUS_STALE_RELAY_REPAIR_PROPOSAL` (`142`) (`#4637`).
- Added `MARMOT_ONBOARDING_SELECTED_RELAYS_ONLY` (`4`), `marmot_account_selected_relays_only`, `marmot_set_account_selected_relays_only`, `marmot_account_setup_destinations` with `MarmotAccountSetupDestination` and `MarmotAccountSetupDestinationList`, and `marmot_account_setup_destination_list_free` (#4671).
- `marmot_submit_tagged_poll` durably admits a poll with a client token and returns `MarmotLocalSendAcceptance` before relay publication (`#4831`).
- `marmot_report_device_link_mismatch` on the new device and `marmot_report_device_link_prompt_mismatch` on the one already signed in, for a user who says that the emoji differ while linking. Both devices then show `CodesDiffer`; after `marmot_cancel_device_link` or `marmot_decline_device_link` the other device shows only `CancelledElsewhere`.
- Installation-wide network policy controls: `marmot_set_network_policy`, `marmot_client_set_network_policy`, `marmot_load_network_policy`, `marmot_client_load_network_policy`, `marmot_network_status`, and `marmot_check_network_policy`, with owned status records and deep frees. Saved credentials are never returned. `marmot_load_network_policy(root_path, out_policy)` reports the saved policy, including whether it has credentials, reading them from the keychain service that saved them; `marmot_network_status` reports only a policy already installed in this process, and NULL when none is, and never installs one. `marmot_set_network_policy` writes a `MarmotNetworkPolicySave`: `INSTALLED`, or `SAVED_FOR_RESTART` when this process already has a different policy installed, or no usable one because an invalid `WN_SOCKS5_*` environment was latched. `marmot_check_network_policy` reports an invalid candidate as the `INVALID_CANDIDATE` outcome, as UniFFI does. An invalid policy passed to `marmot_set_network_policy` returns `MARMOT_STATUS_INVALID_NETWORK_POLICY`; a storage or keyring failure while reading or saving returns `MARMOT_STATUS_NETWORK_POLICY_UNAVAILABLE`. `marmot_client_new` returns the same two statuses for a saved policy it cannot read or install (except after an invalid `WN_SOCKS5_*` environment was already latched in the process, which keeps failing as an invalid configuration, as on master), and still fails on invalid `WN_SOCKS5_*` values when no policy is saved.
- Added `marmot_nip46_replace`, `MARMOT_STATUS_NIP46_ACCOUNT_BOUND` (143), `MARMOT_STATUS_NIP46_CLIENT_KEY_IN_USE` (144), and corresponding `MarmotNip46Error` values. Use matching headers and libraries.

### Changed

- Existing persisted explicit or 900 MiB hard-ceiling size-blocked attachment rows now project as `MARMOT_ATTACHMENT_TRANSFER_STATE_FAILED` with `has_policy_block_reason = false` instead of `MARMOT_ATTACHMENT_TRANSFER_STATE_POLICY_BLOCKED` (`MARMOT_POLICY_BLOCK_REASON_SIZE_LIMIT`), and exhausted automatic-history size-capped or untrusted-host rows now project as `MARMOT_ATTACHMENT_TRANSFER_STATE_RETRY_EXHAUSTED` (`has_policy_block_reason = false`) instead of `MARMOT_ATTACHMENT_TRANSFER_STATE_POLICY_BLOCKED` (`MARMOT_POLICY_BLOCK_REASON_SIZE_LIMIT` or `MARMOT_POLICY_BLOCK_REASON_UNTRUSTED_HOST`) (`#4661`).

### Fixed

- Distinguish automatic size-cap refusals (`MARMOT_ATTACHMENT_TRANSFER_STATE_POLICY_BLOCKED` with `MARMOT_POLICY_BLOCK_REASON_SIZE_LIMIT`, promotable via `marmot_request_explicit_attachment`) from explicit or 900 MiB hard-ceiling size failures (`MARMOT_ATTACHMENT_TRANSFER_STATE_FAILED` with `has_policy_block_reason = false`, preserved across reopen and not restarted by `marmot_request_explicit_attachment`) (`#4661`).
- `marmot_conversation_window_subscription_return_to_latest` returns to the newest messages with as many rows as the window opened with, instead of keeping the size it reached while paging (`#4678`).
- Prevent an attempt in flight when the account switches to `MARMOT_AUTO_FETCH_HOST_POLICY_ALLOW_SENDER_LOCATORS` from stranding in `MARMOT_ATTACHMENT_TRANSFER_STATE_POLICY_BLOCKED` (`MARMOT_POLICY_BLOCK_REASON_UNTRUSTED_HOST`) or losing its fourth automatic-history claim refund into `MARMOT_ATTACHMENT_TRANSFER_STATE_RETRY_EXHAUSTED`, skip exhausted automatic-history rows when resuming untrusted-host blocks, and heal pre-upgrade stranded rows at each worker start for accounts already allowing sender locators (`#4714`).
- `marmot_peer_pq_key_alerts` no longer waits for the account's running work, such as a long catch-up, or fails after 10 seconds behind it. It answers from the account's last published state (#4819).
- Typing in an open conversation no longer re-reads its messages for each saved draft. The conversation window still sends a
  complete snapshot with the new draft and its revision (#4829).

## [0.24.0] - 2026-12-17

### Breaking changes

- Added `mentions_viewer` to `MarmotConversationMessageReferences`, changing its C struct layout and that of enclosing `MarmotConversationMessage` (#3866). Regenerate `marmot.h` and use the matching library.
- Added `reinitialized: bool` to `MarmotAppGroupRecord` and `MARMOT_GROUP_LIFECYCLE_STATE_REINITIALIZED` to `MarmotGroupLifecycleState`, updating C ABI struct layout (`Part of #3976`).
- Appended `MarmotStatus::ExternalSignerUnanswered = 137` (`MARMOT_STATUS_EXTERNAL_SIGNER_UNANSWERED`): the registered signer did not answer a Blossom upload or delete authorization in time. The signer is still registered, so check it and retry later instead of asking the user to register it again. Handle it in switches over `MarmotStatus` (`#4141`).
- Added `successor_group_id_hex`, `has_successor_status` and `successor_status` (`MarmotReInitSuccessorStatus`) to `MarmotAppGroupRecord`, changing its C struct layout and that of the types that embed it (#4185).
- Added `verification` (`MarmotAttachmentVerification`: `kind`, `declared_media_type`, `declared_match`, `open_class`, `file_name`) to `MarmotAttachmentLocalAsset` (nullable), `MarmotAttachmentHandoff` and `MarmotMediaDownloadResult`, and `display_name` to `MarmotMediaAttachmentReference` (output only; ignored and may be NULL on input), changing those structs' layouts. Added the enums `MarmotAttachmentKind`, `MarmotAttachmentDeclaredMatch` and `MarmotAttachmentOpenClass` (#4223).
- `MarmotEvent` gains the tag `MARMOT_EVENT_DEVICE_LINK_ACTIVITY_CHANGED`, appended after the existing tags so their values are unchanged. Update exhaustive event switches and rebuild clients with the matching header and library.
- Appended `MarmotStatus::ReferenceUnrepresentable = 140` (`mdk#2362`); exhaustive C switches on `MarmotStatus` must handle it.

### Added

- `marmot_send_custom_event_to_members_with_client_token` is the C binding of `send_custom_event_to_members_with_client_token`; free its result with `marmot_local_send_acceptance_free`. Requires the matching header and library (`#3913`).
- `marmot_next_retention_sweep_due` is the C binding of `next_retention_sweep_due`; free its result with `marmot_retention_sweep_due_free`. Requires the matching header and library (`#3986`).
- Added additive C ABI `marmot-push-v2` bindings: `MarmotPushServerKemConfig`, `marmot_push_server_kem_config_free`, `marmot_push_server_kem_config`, `marmot_set_push_server_kem_public_key`, and `marmot_upsert_push_registration_v2`, preserving backwards compatibility for `marmot_upsert_push_registration` (`#4159`).
- Added `marmot_dismiss_reinit_successor_notice` (#4185).
- `marmot_device_security_status` writes an owned `MarmotDeviceSecurityStatus` (nested `MarmotDeviceGroupSecurity`, `MarmotDeviceGroupDeviceKey` and `MarmotKeyPackageSlotStatus`), freed with `marmot_device_security_status_free`. Regenerate `marmot.h` and use the matching library (`marmot#562`).
- `marmot_begin_nip46_onboarding` mirrors `Marmot::begin_nip46_onboarding` over the C ABI, returning a `MarmotOnboardingSnapshot` freed with `marmot_onboarding_snapshot_free`.
- Read published incoming device link requests with `marmot_device_link_activity`. Free returned lists with `marmot_device_link_attempt_list_free`. Refresh them on `MARMOT_EVENT_DEVICE_LINK_ACTIVITY_CHANGED`.
- The C ABI gains `marmot_decode_reference`: a client-free decode of one Nostr reference token for a `MarmotReferenceContext`
  discriminant (0 Identity, 1 Event, 2 Prose — the enum is exported in the generated header, so C callers pass its
  `MARMOT_REFERENCE_CONTEXT_*` constants instead of hard-coding the numbers), writing an owned `MarmotDecodedReference` (typed
  target plus untrusted relay, author and kind hints) or, for a bounded failure, NULL with a `MarmotReferenceDecodeError` reason
  while still returning `MARMOT_STATUS_OK` without touching `marmot_last_error_message()` — a bounded rejection is not a
  failed call, so it preserves the most recent failure's diagnostic and reports only through the reason. Free the record with
  the new `marmot_decoded_reference_free` (mdk#2362). A reference
  that decodes but whose target carries a U+0000 byte — which a NUL-terminated C string cannot hold unaltered — returns
  `MARMOT_STATUS_REFERENCE_UNREPRESENTABLE` (140), sets `*out` to NULL, and leaves `*out_reason` unchanged, instead of
  silently altering the identifier; the uniffi surface is unaffected. The hints cannot carry a U+0000: relay hints are
  WHATWG-serialized relay URLs (C0 controls percent-encode in the path, NUL hosts are refused at parse) and the author
  hint is lowercase hex. Matching headers/libraries required.

### Changed

- Byte uploads (`marmot_upload_media` and `marmot_upload_media_with_client_token`) allow up to 48 minutes for the outer worker-response wait so epoch-change re-uploads fit within the deadline (`#2158`).

### Fixed

- When a group commit lands while an upload is on the network and is visible when it finishes, `marmot_upload_media`, `marmot_upload_media_files` and their client-token forms encrypt the staged bodies again at the current epoch and upload them again, up to twice, before returning instead of returning `MARMOT_STATUS_MEDIA_REFERENCE_STALE_EPOCH` (`#2158`). That status still applies if the group keeps moving through both re-uploads or if admission applies a commit the upload did not see (`#4140`). When a ReInit replaced the group mid-upload and this device has joined the successor, the upload is encrypted again for the successor at its current epoch, and the returned references and a sent message belong to the successor (`#4194`).
- A file upload that returns an error no longer sets its transfer control's cancellation bit; dropping an upload in flight (such as worker shutdown) still sets it and returns `MARMOT_STATUS_TRANSPORT_CLOSED` (`#2158`).
- A Blossom upload whose signer does not answer the authorization now returns `MARMOT_STATUS_EXTERNAL_SIGNER_UNANSWERED`, when its NIP-46 request times out or after three minutes at most, instead of blocking forever or asking the signer again for the next server (`#4141`).

## [0.23.0] - 2026-12-09

### Breaking changes

- Appended `MarmotStatus::RatchetTreeBlobUploadFailed = 136`, extended `MarmotAppInvitePlanSource` (`FoundingCreate`), `MarmotAppInviteTreeMode` (`Reference`), and `MarmotAppInvitePlanMemberFailureKind` (`MissingRequiredCapabilities`, `BlobUploadFailed`) (`#3516`).
- `MarmotAppGroupHydrationQuarantineReason` adds `MARMOT_APP_GROUP_HYDRATION_QUARANTINE_REASON_UNSUPPORTED_CIPHERSUITE`; exhaustive C switches must handle it (`#3974`).
- `MarmotInviteDeliveryProblem` adds `MARMOT_INVITE_DELIVERY_PROBLEM_PROOF_OF_WORK_REQUIRED` for Welcomes refused by all answering inbox relays for NIP-13 proof of work even after MDK's bounded PoW pre-check and retry; exhaustive C switches must handle it.

### Added

- `marmot_abandon_uploaded_media` is the C binding of `abandon_uploaded_media`. Requires the matching header and library (`#4102`).
- `marmot_send_prepared_media_reply_with_client_token` is the C binding of `send_prepared_media_reply_with_client_token`; free its result with `marmot_local_send_acceptance_free`. Requires the matching header and library (`#4103`).
- `marmot_submit_tagged_media` durably admits uploaded attachments and
  application tags in a single kind-9 message with a client token.
- Added `MarmotAppExpiredInvitation`, `MarmotAppExpiredInvitationList`, `marmot_app_expired_invitation_free`, `marmot_app_expired_invitation_list_free`, `marmot_expired_invitations`, and `marmot_dismiss_expired_invitation` (`#3516`).

### Changed

- `marmot_begin_recovery_words` now returns 24 BIP-39 words (Recovery Key v2) and `marmot_begin_backup_restore` accepts both 24-word v2 and legacy 12-word v1 phrases, with `recovery_public_key_hex` returning variable-length hex (`2,446` chars for v2, `64` chars for legacy v1) and no C ABI break (`#3975`).

## [0.22.0] - 2026-12-06

### Breaking changes

- `MarmotPublicEventPreview` gains a trailing `share_reference` field, which changes its size. Rebuild against the matching header and library.

### Added

- Added `marmot_invite_members_with_plan`, `marmot_invite_plans`, `marmot_invite_plan`, `marmot_invite_members_with_plan_free`, `marmot_app_invite_plan_free`, `marmot_app_invite_plan_list_free`, and `MarmotInviteMembersWithPlanResult` / `MarmotAppInvitePlan*` C ABI types for durable SQLite-backed multi-batch invitations, while keeping `marmot_invite_members*` atomically single-Commit.
- `MarmotPublicEventPreview.share_reference` carries a shareable `nostr:` URI with public relay hints when one is known, including for NIP-53 live streams.

## [0.21.0] - 2026-12-04

### Added

- `marmot_folder_unread_mentions` and `marmot_folder_pending_sends` return group IDs for chat folder rules.

## [0.20.0] - 2026-12-01

### Breaking changes

- `MarmotLocalSendStatus::state` gains `4`: refused because the group gained a member account the send leaves out.
  The struct gains a nullable `message_id_hex` after `summary`, the send's event while MDK holds it (states 0 and 1).
  Rebuild clients with the matching header and library.
- `MarmotTimelineMessageRecord` gains a nullable `agent_item: MarmotAgentItem *` after `group_system`, and
  `agent_item_first_event_missing: bool` after it: true for an agent item whose first event this device does not
  hold, such as one that began before the member joined.
  `MarmotTimelineUpdateTrigger`'s `AgentActivity` becomes `AgentItem` and `AgentOperation` is removed, which
  renumbers the later variants; `MarmotNotificationTrafficClass` loses `AgentActivity`. Rebuild clients with the
  matching header and library.
- Add the public avatar acquisition option to `MarmotClientOptions`, changing its layout. Recompile C consumers with the matching header and library.
- Add pinned retention fields to `MarmotTimelineReplyPreview`. Rebuild consumers with the matching header and library.

### Added

- `marmot_account_relay_health` and `marmot_account_relay_health_free`, the `MarmotAccountRelayHealth` record with
  its rows, warnings and enums, and the `MARMOT_EVENT_RELAY_HEALTH_CHANGED` event variant, appended after the existing
  variants. `MarmotEvent` gains a variant: rebuild against the matching header and library.
- `MarmotAgentItem` and `MarmotAgentItemState`: the latest version of a kind-1201 agent item on its timeline row.
- `marmot_invite_deliveries` and `marmot_invite_delivery_list_free`, the `MarmotInviteDelivery` records with a
  flattened `MarmotInviteDeliveryState`, and the `MARMOT_EVENT_INVITE_DELIVERY_CHANGED` event variant (mdk#1706).
  `MarmotEvent` gains a variant: rebuild against the matching header and library.
- `marmot_send_custom_event_with_client_token`: durable token admission of a custom application event, such as an
  answer or a control for an agent (kind 1202).
- `marmot_submit_tagged_text`, `marmot_submit_tagged_reply`, `marmot_submit_thread_message`, and
  `marmot_submit_tagged_sticker` return durable local acceptance before relay publication.
- `MARMOT_STATUS_INCOMPATIBLE_KEY_PACKAGE` identifies incompatible recipient chat keys that previously returned the generic runtime status.
- `marmot_check_account_relays`. `MarmotRelayHealthRow` gains `has_checked_at_unix`, `checked_at_unix` and `checking`
  at its end; `MarmotRelayHealthFault` and `MarmotRelayWarningKind` gain values appended after the existing ones.
  Rebuild against the matching header and library.
- `MARMOT_STATUS_RELAY_CHECK_RUNNING` (135), appended to `MarmotStatus`, for a check requested while one of the account
  runs.
- Add `marmot_begin_onboarding_with_options` with bitmask flags `MARMOT_ONBOARDING_CREATE_MISSING_INBOX_LIST` (`1`) and `MARMOT_ONBOARDING_PASS_DEVICE_NOTICE_WHEN_NONE_FOUND` (`2`), plus `MarmotOnboardingCreatedInboxList` (`created_inbox_list`) on `MarmotOnboardingSnapshot` (released by `marmot_onboarding_snapshot_free`) (#3720, #3729).
- `MarmotOnboardingIssue` appends `MARMOT_ONBOARDING_ISSUE_RATE_LIMITED` (`22`) for relay `rate-limited:` refusals during onboarding lookups and publication (#3721, #3723).
- `MARMOT_INVITE_DELIVERY_PROBLEM_INBOX_LOOKUP_FAILED` (mdk#2261), appended after the existing values: no usable inbox
  relay is known for the recipient and MDK's latest lookup of their inbox relay list failed. Requires the matching
  header and library.

### Changed

- A member's `MARMOT_MEMBER_RESOLUTION_STATUS_INCOMPATIBLE_KEY_PACKAGE` now requires completed relay-list discovery,
  complete KeyPackage reads and a completed read that finds no deletion request for the refused KeyPackage or its
  slot. If any is incomplete, the status is `MARMOT_MEMBER_RESOLUTION_STATUS_INCOMPLETE`.
- A member with no usable KeyPackage is `MARMOT_MEMBER_RESOLUTION_STATUS_INCOMPLETE`, not missing or incompatible, while
  this device's KeyPackage journal keeps a publication of theirs that the lookup did not account for. The shared API
  guidance for `marmot_start_direct_chat_with_options` states what accounts for one and how long the journal keeps
  it.
- A member with no KeyPackage is `MARMOT_MEMBER_RESOLUTION_STATUS_INCOMPLETE`, not missing, while a relay list tied with
  theirs named a usable outbox that no KeyPackage read covered.
- A member lookup treats a relay that the member's relay lists name twice, or with and without a trailing root slash, as
  one relay: it reads the relay once and counts it once toward a read's limit.
- Group creation, invites and direct-chat starts always discover the members' current relay routes after
  `marmot_prewarm_group_member_key_packages`; prewarmed outboxes only add hints to the KeyPackage read, so a prewarm
  no longer makes them skip discovery.
- Source builds generate `marmot.h` with cbindgen. Release bundles still include the matching header.

### Fixed

- `marmot_invite_deliveries` keeps reporting `MARMOT_INVITE_DELIVERY_STATE_KIND_UNDELIVERABLE` for an invite's Welcome
  that no relay acknowledged by its delivery deadline (7 days after it was staged with the invite, or its KeyPackage's
  expiry if sooner; mdk#3589), once its invite's commit is confirmed even if the device clock is set back, and the change is announced once: on the next start
  when the deadline passed while the app was closed.
- `marmot_invite_deliveries` now reports `MARMOT_INVITE_DELIVERY_STATE_KIND_UNDELIVERABLE` for an invite's Welcome
  that no relay stored by its delivery deadline, 7 days after the invite or its KeyPackage's expiry if sooner
  (mdk#3589); that Welcome is never sent again and leaves `marmot_pending_welcome_deliveries`.

## [0.19.0] - 2026-11-22

### Breaking changes

- `MarmotTimelineMessageRecord` and `MarmotTimelineReplyPreview` gain a trailing nullable
  `thread: MarmotTimelineThreadRef *`; `MarmotTimelineReplyPreview` also gains a trailing nullable
  `reply_to_message_id_hex`. Rebuild clients with the matching header and library.
- The agent text stream over QUIC is removed: `marmot_start_agent_text_stream`, `marmot_watch_agent_text_stream`,
  the `marmot_agent_publisher_*`, `marmot_agent_stream_*` and `marmot_publisher_*_free` functions, and the
  `MarmotAgentStream*`, `MarmotAgentPublisher*` and `MarmotPublisher*` types are gone, as are
  `MarmotEvent`'s `AgentStreamActivity`, `MarmotMessageUpdate`'s `AgentStreamStarted`, and `agent_text_stream_json`
  on `MarmotTimelineMessageRecord` and `MarmotTimelineReplyPreview`. `MarmotTimelineUpdateTrigger` loses
  `AgentStreamStarted` and `AgentStreamFinished`, so the values after them are renumbered, and the `MarmotEvent`
  tags after `AccountError` shift by one. Rebuild clients with the matching header and library.
- `MarmotMessageDraftAttachmentSaveInput` gains a trailing nullable `removed_id`, and
  `marmot_save_message_draft_inputs_if_revision` keeps every attachment the draft holds that the save does not
  name, after the named ones in their stored order. An input with `removed_id` deletes an attachment (and its
  file), and a new inline body with a held id still replaces it; `retained_id` and `removed_id` both set is `MARMOT_STATUS_INVALID_ARGUMENT`. Clients that removed
  attachments by leaving them out must send `removed_id`. Rebuild clients with the matching header and library
  (#3586).

### Added

- `marmot_send_thread_message` sends a NIP-22 thread message from a thread view.

## [0.18.0] - 2026-11-20

### Breaking changes

- `MarmotDeviceLinkSnapshot` gains trailing `chat_progress` and `chat_progress_len` fields. Rebuild clients with the matching header and library (#3532).

- `MarmotOnboardingRelayTagChange` gains a trailing `removal_reason`
  (`MarmotOnboardingRelayRemovalReason`), set on every removed entry (#3449).
  Its layout and the `changes` array stride changed: rebuild clients with the
  matching header and library. `MarmotOnboardingAction` gains
  `MARMOT_ONBOARDING_ACTION_REMOVE_UNUSABLE_RELAYS` after the existing values,
  offered when `marmot_propose_onboarding_relay_repair` would return an
  approvable preview that removes a declared relay.
- `MarmotSelectedMessageDraftAttachment` gains `file_backed` and
  `MarmotAttachmentStorageUsage` gains `draft_bytes` (#3431). Both layouts
  changed, and draft attachments are read as an array: rebuild clients with the
  matching header and library.
- `MarmotOnboardingRepairProposal` gains `inconclusive` (#3441), so its
  layout changed: rebuild clients with the matching header and library.
- `MarmotOnboardingDevicePackage` gains a trailing nullable `client` string, a
  sanitized, peer-controlled app label from the package record's `client` tag
  that hosts must render as untrusted text (#3438). The layout and the
  `other_packages` array stride changed: rebuild clients with the matching
  header and library. `marmot_onboarding_snapshot_free` releases it.
- `MarmotAppMessageRecord` gains a trailing `invalidated` flag (#3411), true
  for raw rows retained as invalidated tombstones. `marmot_messages` and
  message-subscription snapshots report the stored flag. The layout changed:
  rebuild clients with the matching header and library.
- Every library build includes multi-device (mdk#2628). The `dev-device-groups` Cargo feature,
  `c-bindings.sh --dev-device-groups` and `output-dev-device-groups/` are gone.
  `marmot_client_new_with_experimental_device_groups` no longer returns `MARMOT_STATUS_RUNTIME` for an unavailable
  build.
- Every constructor opens with device groups on, so `marmot_client_new_with_configuration` now links devices, lists
  linked devices, runs backups and steps a nonlast admin down on Leave.
  `marmot_client_new_with_experimental_device_groups` is now the same open, kept so existing hosts keep linking. There
  is no C switch to turn device groups off.

### Changed

- Destructive sign-out reports a member Leave it could only queue in its leave failures instead of counting the group
  as left (#3539).

### Added

- `MARMOT_STATUS_NO_USABLE_RELAY` (133) reports a group send none of whose
  relays MDK may send to, such as relays at private-network addresses; it was
  `MARMOT_STATUS_PUBLISH` before. Nothing was sent, a commit rolled back, and a
  retry fails the same way while the group's relays stay the same (#3305).
- `marmot_unreact_matching` removes the account's active events
  for one exact emoji. Both removal commands return
  `MARMOT_STATUS_REACTION_NOT_FOUND` (132) for a local no-match; refresh
  authoritative state before treating absence as convergence (#1963).

- `marmot_attachment_removals` and additive `MarmotAttachmentBodyRemoval`,
  `MarmotAttachmentBodyRemovalState`, and `MarmotAttachmentBodyRemovalPage`
  types expose durable bounded removal identities for derivative caches
  (mdk#3491). Cursor input is a borrowed nullable string. Copy the returned
  cursor before freeing the page with `marmot_body_removal_page_free`,
  which deep-frees its array and strings. Reset responses require full cache
  reconciliation before saving their captured cursor; journal states never
  authorize byte reads. Use matching generated headers and libraries.

- `marmot_follow_availability_page`, `marmot_refresh_follow_availability`,
  `marmot_follow_availability_status`, and `marmot_cancel_follow_availability` expose bounded
  direct-follow availability (mdk#1996). The new page/status records, state/source/phase enums, and deep-free
  functions use the shared contract; rebuild clients with the matching header and library.
- `marmot_group_pending_commit` returns a `MarmotGroupPendingCommit` (free with
  `marmot_group_pending_commit_free`) for the group's own commit that has not
  confirmed yet, with `MarmotGroupPendingCommitState` (mdk#2332). Group changes
  return the new `MARMOT_STATUS_GROUP_COMMIT_PENDING` (131) while it is pending.
- `marmot_group_changes_not_delivered` (free with `marmot_group_change_not_delivered_list_free`) and
  `marmot_acknowledge_change_not_delivered` (mdk#2332). `MARMOT_GROUP_EVENT_KIND_GROUP_CHANGE_NOT_DELIVERED` is
  appended to `MarmotGroupEventKind`, so existing tags keep their values: handle it in exhaustive switches and
  rebuild with the matching header and library.
- `marmot_start_direct_chat_with_options` and the borrowed input struct
  `MarmotDirectConversationOptions { disappearing_message_secs }` found a new
  direct chat with that duration in its founding MLS state and Welcome. Reuse
  and retry keep the existing chat's duration and roles.
  `marmot_start_direct_chat` is unchanged (#3365).
- File-backed composer-draft attachments (#3431):
  `marmot_stage_message_draft_attachment_file`,
  `marmot_read_message_draft_attachment`,
  `marmot_open_message_draft_attachment_handoff`,
  `marmot_upload_message_draft_attachments` and
  `marmot_save_message_draft_inputs_if_revision` with
  `MarmotMessageDraftAttachmentSaveInput`.
- Onboarding relay steps offer `EditRelays` and `UseRecommendedRelays` when
  their check was inconclusive, and `MarmotOnboardingRepairProposal.inconclusive`
  marks a proposal built on such a check. Confirm it at the user's own risk
  before approving. See the
  [shared guidance](../marmot-uniffi/README.md#interactive-account-onboarding)
  (#3441).

## [0.17.0] - 2026-11-15

### Breaking changes

- `MarmotAppPerformanceSnapshot` drops `account_group_read_snapshot`: group reads
  answer from the published read state, so the startup group-read snapshot it timed no
  longer exists. The struct's layout changed: remove any read of the field and rebuild
  clients with the matching header and library. `account_profile_load` stays and now
  times the profile load each member read takes.

- Remove the legacy v4 whole-file audit upload; v5 OTLP delivery is the only
  remote audit path. Replace `marmot_set_audit_log_tracker_config` and
  `marmot_set_audit_log_tracker_config_v4` with `marmot_set_audit_log_source`,
  which takes a borrowed `MarmotAuditLogSource` (`hardware_model`, `platform`,
  `app_version`) on every launch before opening accounts and returns a copy
  freed with `marmot_audit_log_source_free`. `marmot_post_audit_log_file`,
  `marmot_post_audit_log_tracker_update`, their result types and frees, and
  the tracker config types and frees are removed.
  `MarmotAuditLogTrackerUpdateResultV5` drops `v4_uploaded`,
  `v4_uploaded_len` and `v4_skipped_reason`, so its layout changed: rebuild
  clients with the matching header and library.

- Group create outputs are `MarmotGroupCreationResult` or
  `MarmotDetailedGroupCreationResult`; invite outputs are `MarmotInviteMembersResult`
  or `MarmotGroupInviteResult`. Inspect the optional operation and ordered
  `member_outcomes` before reporting success. Free each root with its corresponding
  result free function, not `marmot_string_free` or `marmot_send_summary_free`.
  `MarmotCreatedGroup` is embedded in the detailed result; its standalone
  `marmot_created_group_free` export is removed.
  Other group mutations retain their existing records. Rebuild clients with the
  matching generated header and library. These changed output layouts are not
  compatible with older binaries.

- Status `MARMOT_STATUS_CREATED_GROUP_MEMBER_REPORT_UNAVAILABLE` (130) identifies
  an already-created legacy prepared-image group without its original member
  report. Open the group named in the error detail rather than creating another.

### Added

- `MarmotGroupCommitDelivery` gains `refused_relays`/`refused_relays_len`, appended after `since`: the group relays
  that refused the change for good, each a `MarmotGroupCommitRefusedRelay` with `relay_url`, a
  `MarmotGroupCommitRefusalCause` (`TOO_LARGE` or `REJECTED`) and `has_size_class`/`size_class` (mdk#2333).
  `marmot_group_commit_delivery_free` frees them. Rebuild with the matching generated header and library.
- `marmot_discard_failed_send` removes a failed own send from this device without publishing and returns a
  `MarmotDiscardFailedSendResult` (free with `marmot_discard_failed_send_result_free`). Rebuild with the matching
  generated header and library.
- `marmot_create_tagged_poll` and `marmot_send_tagged_sticker` accept borrowed tag rows for reply, NIP-22
  context and effects (mdk#3408). Existing entry points and record layouts are unchanged.
- `marmot_sticker_pack_share_link` synchronously builds a canonical Sonar pack link with local relay hints
  (mdk#3283). Inputs are borrowed; free the returned owned string with `marmot_string_free`.

### Changed

- A group relay's refusal of a confirmed own change now warns until acknowledged, across restarts too (mdk#2333).
  `marmot_group_commit_delivery` names the oldest refused change ahead of any owed one and writes NULL only once no
  relay is owed a change of yours and every refusal has been acknowledged. A refusal makes group changes return
  `MARMOT_STATUS_GROUP_COMMIT_UNDELIVERED` at once. `marmot_acknowledge_group_commit_undelivered` also dismisses the
  group's refusals for good.

- `MARMOT_HISTORY_NOTICE_CAUSE_UNPROVEN_HISTORY` is no longer emitted (mdk#3308): the recovery runner retries a relay
  that could not prove a route's history quietly, and a notice needs evidence that messages are missing. The value
  stays; keep exhaustive switches.

## [0.16.0] - 2026-11-12

### Breaking changes

- NIP-46 handles wrap MDK's shared session transport instead of a C-only signer.
  Existing C signatures and status numbers are unchanged. New permission review
  and approval calls are required before pairing or connection, including imports
  of old unversioned descriptors. Add relay-ready pairing offers, ping, reconnectable disconnect, request-scoped
  cancellation, auth-challenge completion, MDK-owned resume, and credential removal.
  `marmot_nip46_status` returns typed state/error metadata and owned optional
  strings; release the record with `marmot_nip46_status_free`. Cancellation and
  rejection remain distinct in the typed error vocabulary even when their legacy
  `MarmotStatus` is the same.
  Login/register persist account-scoped credentials through the configured secret
  store; client startup restores them before workers. State/export JSON retains
  its existing fields and adds versioned permission and typed status metadata.
  `marmot_nip46_free` releases only its C handle, preserving the runtime-owned
  account signer and other handles. Explicit `marmot_nip46_cancel` remains
  terminal for the shared session. Join handle borrowers before freeing.
  Admitted Native login/register adoption survives waiter drop. Pairing is a separate
  bounded, caller-cancellable connect call; login requires an already-verified Ready
  session and rejects other states without connecting or creating an account.
  Unbound pairing never mutates an account. Explicit cancel/disconnect/logout
  interrupts adoption; shutdown interrupts and settles owned work before returning.
  Failed completed-account Native rebind restores prior local callbacks, records,
  and activation without retracting published KeyPackages. Sign-out cleanup stays
  explicit; legacy host login behavior is unchanged.
  Setup rollback restores prior signer ownership and grants; publication retries
  retain paired credentials across restart. Vault deletion failures leave a
  stopped signer with retryable cleanup ownership.
  Optional host exports remain secret and require encrypted storage.

- `MarmotAppGroupHydrationQuarantineReason` adds `MARMOT_APP_GROUP_HYDRATION_QUARANTINE_REASON_REWIND_RESTORE_FAILED`
  (mdk#3272), reported by the quarantined-groups read and the `MARMOT_GROUP_EVENT_KIND_GROUP_HYDRATION_QUARANTINED`
  event body: a read of past group state could not restore the live group. Neither a retry nor a re-join clears it:
  `marmot_retry_hydrate_quarantined_group` reports false, `marmot_group_recovery_status` omits the group's rejoin
  invitations, and confirming one fails as `MARMOT_STATUS_UNKNOWN_GROUP`. The next account open tries to restore the
  live state. A group with two interrupted rewinds, which reported `GROUP_RECORD_LOAD_FAILED`, now reports this reason.
  A `switch` that covers every case must add it. Use the matching generated header and library.

- `MarmotGroupEventKind`'s `QueuedIntentRefused` body appends `artifact`, `has_size_class` and `size_class`
  (mdk#2334). With `reason` `event_too_large`, a queued send's commit or an invitee's Welcome fits none of its relays'
  known size limits, or every relay refused it for size: `artifact` is `commit` or `welcome`, freed with the event, and
  `size_class` its coarse size. `artifact` is NULL and `has_size_class` false for other reasons. Rebuild against the
  matching generated header and library.

### Added

- Add `marmot_audit_log_retention` and `marmot_set_audit_log_retention` for the persisted local audit retention
  policy (mdk#3300): a maximum age of 1-30 days (default 30) and a per-account size budget of at least 16 MiB
  (default 256 MiB) that deletes only segments v5 delivery accepted or will never send. `MarmotAuditLogRetention` is a
  new struct, freed with `marmot_audit_log_retention_free`. Additive; use the matching generated header and library.

- Add `marmot_audit_delivery_status_v5`, a local read of each account's v5 audit delivery status (mdk#3300). It
  returns `MarmotAuditDeliveryStatusV5List`, freed with `marmot_audit_delivery_status_v5_list_free`; each
  `MarmotAuditDeliveryStatusV5` owns `account_ref` and the nullable `last_failure` (`MarmotAuditDeliveryFailureV5`,
  with `MarmotAuditDeliveryFailureKindV5` and `has_http_status`/`http_status`) and `backlog`
  (`MarmotAuditDeliveryBacklogV5`). `paused` follows a receiver block until the configuration changes or
  `marmot_post_audit_log_tracker_update_v5` runs. Additive; use the matching generated header and library.

- Add `marmot_deployment_set_relay_event_limits`, which replaces the largest event each listed relay accepts, for relays
  that do not advertise it (mdk#2334): `relays[i]` takes `max_event_bytes[i]`. MDK sends no group event, Welcome or
  account-signed event over a relay's known limit. For events over 64 KiB MDK also counts the WebSocket message size a
  relay's NIP-11 document advertises, with `marmot_deployment_neutral` too. A send that fits none of its relays reaches
  none, and a call that returns relay errors then fails as `MARMOT_STATUS_EVENT_TOO_LARGE`. A group create or invite
  whose Welcome fits none of an invitee's inbox relays fails that way before anything is created or sent.
  `marmot_deployment_white_noise` sets 2 MiB on White Noise's two relays. Additive; use the matching generated header
  and library.

- Add `marmot_start_direct_chat(client, account_ref, peer_account_id, char **out)` (mdk#464). It reuses this
  account's direct conversation with a hex or npub peer, or creates an unnamed group with both accounts as founding
  admins. `*out` is an owned hex MLS group id, freed with `marmot_string_free`. A success means local state is
  canonical, not that the Welcome was delivered. A self-peer returns `MARMOT_STATUS_RUNTIME`. Additive.

- Add account relay liveness (mdk#329): `marmot_account_relay_liveness` (owned `MarmotRelayLivenessList`, freed with
  `marmot_relay_liveness_list_free`) and `marmot_reconnect_relay` (owned `MarmotRelayLiveness`, freed with
  `marmot_relay_liveness_free`). `MarmotRelayLiveness` has `url`, `status` (`MARMOT_RELAY_STATUS_UNKNOWN`,
  `_CONNECTING`, `_CONNECTED`, `_OFFLINE`), `has_last_attempt_unix`/`last_attempt_unix` and nullable `last_error`.
  `marmot_subscribe_relay_liveness` returns a `MarmotRelayLivenessSubscription` that works with
  `marmot_relay_liveness_subscription_snapshot` (once), `_next` (`timeout_ms` 0 waits forever),
  `_set_callback`/`_clear_callback` (borrowed list; NULL with `MARMOT_STATUS_CLOSED` or the error status ends it),
  `_cancel` and `_free` (before the client). Do not mix `_next` with a callback. Additive.

### Changed

- `marmot_rotate_key_package`, `marmot_republish_key_package`, account setup's KeyPackage publish,
  `marmot_block_user`, `marmot_unblock_user` and `marmot_sync_sticker_packs` return `MARMOT_STATUS_EVENT_TOO_LARGE`
  when every relay refuses their event for size, by its own answer or over its known limit (mdk#2334). Before, they
  returned `MARMOT_STATUS_RUNTIME`, `MARMOT_STATUS_BLOCK_LIST_UNAVAILABLE` and `MARMOT_STATUS_STICKER_NETWORK`. A
  block edit retried after an uncertain attempt still returns `MARMOT_STATUS_BLOCK_PUBLICATION_UNCERTAIN`, and a
  sticker install or uninstall still succeeds, its list owed to the next sync. Profile, follow-list and relay-list
  publishes whose event fits none of their relays' known limits also return `MARMOT_STATUS_EVENT_TOO_LARGE`, sent
  nowhere.

### Fixed

- `marmot_decline_group_invite` that returned `MARMOT_STATUS_ACCOUNT_WORKER_RESPONSE_TIMED_OUT` while the decline was
  still queued no longer leaves the group later (#3031). A decline the worker had already started still completes, so
  after a timeout read the group's state before accepting.

## [0.15.0] - 2026-11-09

Recompile against the matching `marmot.h` and library: `marmot_deployment_set_key_package_client_preference` is
removed; `MarmotMediaAttachmentReference` inserts `source_epoch_identity` mid-struct; message, timeline, chat-list
preview, reply preview and notification records insert a `sticker` pointer mid-struct; `MarmotTimelineMessageRecord`
inserts `recipient_confirmed`; the input structs `MarmotClientOptions` and `MarmotTimelineMessageQuery` grow trailing
fields; and several other records grow trailing fields. Status codes 108–129 and new enum values are appended; no
existing value is renumbered. See the [release notes](../../docs/release/0.15.0.md) and the
[client upgrade guide](../../docs/integration/0.15.0.md). Entries under
[Experimental device groups](#experimental-device-groups-dev-device-groups) apply only to a library built with
`--dev-device-groups` and a root opened with `marmot_client_new_with_experimental_device_groups`; other hosts can skip
them.

### Breaking changes

- `marmot_deployment_set_key_package_client_preference` is removed
  (mdk#2628, #2649): the KeyPackage `client` tag no longer ranks invite
  candidates. Drop the call.

- `MarmotMediaAttachmentReference` inserts a nullable `char *source_epoch_identity` right after `source_epoch`
  (mdk#2840, #2891), so the struct and every record embedding it (`MarmotMediaRecord`,
  `MarmotMediaUploadAttachmentResult` and the accepted media-attachment outcome) change layout. It is also an input
  to the media send, reaction, download and imeta-tag calls: initialize it with `{0}` and pass back the identity
  exactly as returned. Preserve this local upload metadata when sending a returned reference; a missing identity or a
  changed upload branch requires a fresh upload, and downloads remain supported.

- A nullable `MarmotStickerRef *sticker` is inserted mid-struct (#875): after `tags_len` in `MarmotAppMessageRecord`
  and `MarmotReceivedMessage`; after `kind` in `MarmotTimelineMessageRecord`, `MarmotChatListMessagePreview` and
  `MarmotTimelineReplyPreview`; and after `preview_text` in `MarmotNotificationUpdate`. It is released by its parent
  record's free. See the sticker entry under Added.

- `MarmotTimelineMessageRecord` inserts `bool recipient_confirmed` between
  `invalidation_status` and `client_token` (mdk#1291, #2899): a peer reacted
  to this own send, so render it as delivered although `source_message_id_hex`
  is NULL.

- `MarmotTimelineMessageRecord` appends a nullable `imported_from`
  (`MarmotHistoryImportSource`), and `MarmotEvent` appends
  `MARMOT_EVENT_CHAT_HISTORY_IMPORTS_CHANGED`, last, so earlier tags keep
  their values (mdk#2628 item 4.2d, #2833). New
  `marmot_chat_history_imports` writes a `MarmotChatHistoryImportList` (free
  with `marmot_chat_history_import_list_free`) whose tagged
  `MarmotChatHistoryImportState` is `Receiving` or `Imported`.

- `MarmotTimelineMessageRecord` then appends a nullable tagged `history_import_provenance` (Device or Backup), freed
  with the record (mdk#2628, #2910). The legacy `imported_from` stays sibling-only. This changes the layout of the
  timeline record and of every record embedding it.

- `MarmotClientOptions` appends `const char *device_platform`: the platform
  this device runs on, such as "iOS", which each device writes with its client
  label into its own roster entry (mdk#2628 item 3.6, #2718). NULL leaves it
  out. This input struct grows; `{0}` initialization keeps the defaults.

- `MarmotTimelineMessageQuery` appends borrowed `sender` and `cursor_group_id` strings, `has_since`/`since`,
  `has_until`/`until`, `uint32_t attachment_type`, and `uint8_t search_wall_clock` (#3245). This input struct grows;
  whole-struct `{0}` initialization preserves defaults. Search filters combine before the limit, dates are
  inclusive/exclusive respectively, and account-wide search cursors include the anchor row's group id. Attachment
  values outside `0..=5` return `MARMOT_STATUS_INVALID_ARGUMENT`.

- A blocked leave is shown and can be cancelled (mdk#3014, #3236). `MarmotAppGroupRecord` and `MarmotChatListRow`
  append `leave_blocked`, `MarmotGroupManagementState` appends `leave_blocked` and `can_cancel_leave`, and
  `MarmotConversationCapabilities` appends `can_cancel_leave`; records that embed these change with them. New
  `marmot_cancel_leave` cancels the leave on this device only; any other state fails with the new
  `MARMOT_STATUS_LEAVE_NOT_BLOCKED` (129).

- Group member rows are accounts, not devices (mdk#2628, #2634).
  `MarmotAppGroupMemberRecord` and `MarmotGroupMemberDetails` append
  `device_count`, and an account with several devices in the group is one
  row; `member_count`, admin counts and `is_last_admin` count accounts.

- `MarmotAppGroupMlsState` appends `convergence_parked` for a group whose
  convergence pass spent its failure budget (mdk#2684, #2711). Show it as
  stuck syncing; `marmot_retry_group_convergence` grants one more attempt.

- The `MARMOT_EVENT_WELCOME_DELIVERY_PENDING` payload appends `has_size_class` and `size_class`, a
  `MarmotEventSizeClass` (`UNDER64_KIB` 0 through `OVER4_MIB` 7), changing the event's layout (#2999). Read
  `size_class` only when `has_size_class` is true; false means Unknown, which includes old annotations and later coarse
  legacy retries. A size reason describes the observed refusal, not proof of non-delivery or a terminal outcome. See
  `marmot_pending_welcome_deliveries` under Added.

- `marmot_sign_out_and_wipe` signs out through the account's other devices
  (mdk#2628 item 3.6b, #2837): with a linked device that is not signing out
  too, it first asks them to take it out, which can block for about 30
  seconds, and leaves them the chats they can. `MarmotWipeOutcome` appends
  `groups_left_to_siblings` and `siblings_not_reached` in every build.

- A device that its device group removes after its link was made is
  unlinked (mdk#2628 item 3.6b, #2805): the account stops on that device and
  stays signed out. The new `MARMOT_EVENT_DEVICE_UNLINKED` event, sent once,
  says so; `MarmotAccountSummary` appends `unlinked` in every build; and
  signing in to such an account returns the new
  `MARMOT_STATUS_ACCOUNT_UNLINKED` (116). `marmot_sign_out_and_wipe` skips
  leaving its chats and deleting its slot; signing in again is then a new
  link.

- `MarmotSelfMembership` and `MarmotConversationParticipation` append
  `DeviceRemoved` (mdk#2628 item 3.6b, #2778): this device's leaf was removed
  from a chat the account stays in through another of its devices. Show no
  "removed from group" notice for it.

- `MarmotGroupEventKind` appends `QueuedIntentRefused { intent_id_hex,
  intent_kind, reason }` (mdk#2694, #2707), freed with its event. Handle the
  new tag.

- `MarmotHistoryNoticeCause` appends `UnprovenHistory` (#2801) and
  `BEFORE_REJOIN` (#3247), and `MarmotEvent` appends
  `RecoveryStatusChanged { account_id_hex, account_label }`, freed with its
  event (mdk#2660). Existing values keep their numbers; handle the new values
  in exhaustive switches. The recovery runner owns account history by
  default (#2950), so `UnprovenHistory` and `RecoveryStatusChanged` are
  produced. `BEFORE_REJOIN` is one notice per rejoin, when a Welcome
  installed a new copy of a group in place of this device's old one (an
  automatic rejoin after the old copy could not be repaired, a reentry after
  a trusted removal, or a consented fork discard).

### Added

- Sonar-compatible stickers (#875): `marmot_sticker_packs`, `marmot_sticker_pack`,
  `marmot_sync_sticker_packs`, `marmot_fetch_sticker_pack`, `marmot_install_sticker_pack`,
  `marmot_uninstall_sticker_pack`, `marmot_fetch_sticker_asset`, `marmot_send_sticker` and
  `marmot_import_signal_sticker_pack` (validates the link, then refuses before any network
  call), with records `MarmotStickerRef`, `MarmotSticker`, `MarmotStickerPack`,
  `MarmotStickerAsset`, `MarmotStickerSyncResult` and `MarmotStickerImportResult` and their
  `*_free` functions. `MarmotSticker.plaintext_sha256` is the exact hash the fetch and send
  calls take; `MarmotStickerImportResult.skipped_signal_sticker_ids` is a `uint32_t` array,
  `(NULL, 0)` when empty. Messages carry the new `sticker` field (see Breaking changes). New
  status codes `MARMOT_STATUS_INVALID_STICKER` (111), `MARMOT_STATUS_STICKER_NOT_FOUND` (112),
  `MARMOT_STATUS_STICKER_NETWORK` (113), `MARMOT_STATUS_STICKER_IMPORT` (114) and
  `MARMOT_STATUS_STICKER_IMPORT_UNSUPPORTED` (115).

- NIP-51 emoji sets (#3022, #3043): `marmot_sync_emoji_sets`, `marmot_emoji_sets`, `marmot_emoji_set`,
  `marmot_fetch_emoji_set`, `marmot_user_emoji_list`, `marmot_install_emoji_set`, `marmot_uninstall_emoji_set`,
  `marmot_fetch_emoji_set_asset`, `marmot_fetch_emoji_set_cover`, `marmot_installed_custom_emoji` and
  `marmot_read_installed_custom_emoji`, with their owned records and free functions. `marmot_install_emoji_set`,
  `marmot_fetch_emoji_set_asset` and `marmot_fetch_emoji_set_cover` take the `expected_event_id_hex` the user was
  shown; another stored version fails with `MARMOT_STATUS_EMOJI_SET_CHANGED` (127). An install takes a host-owned
  `MarmotEmojiSetInstallControl` (`marmot_emoji_set_install_control_new`, `_cancel`, `_is_cancelled`, `_progress`
  writing a `MarmotEmojiSetInstallProgress`, `_free`); a cancelled install returns
  `MARMOT_STATUS_EMOJI_SET_INSTALL_CANCELLED` (128), and a NULL control returns `MARMOT_STATUS_NULL_POINTER` with a
  `marmot_last_error_message` detail. Statuses 121–126
  (`MARMOT_STATUS_INVALID_EMOJI_SET` through `MARMOT_STATUS_EMOJI_SET_LIMIT`) are appended.

- Filtered chat-list queries (mdk#2983; #3000, #3028, #3039, #3080): `marmot_open_chat_list_query_window`,
  `marmot_chat_list_query_ids` and `marmot_revalidate_chat_list_query_ids` take a borrowed `MarmotChatListViewQuery`
  whose filter is an array of `MarmotChatListFilterNode` (kind and condition are `uint32_t` discriminants, named in
  `marmot.h` as `MarmotChatListCondition`, `MarmotChatListFilterNodeKind` and `MarmotChatListQueryError` constants).
  Conditions include `Direct` (13), `Group` (14) and `Muted` (15). The `Text` (5) and `MessageText` (6) node kinds
  read the node's `text` field (borrowed, NUL-terminated UTF-8, required for those kinds; NULL is fine for others).
  `MessageText` works with the id calls only: `marmot_open_chat_list_query_window` returns
  `MARMOT_STATUS_INVALID_CHAT_LIST_QUERY` (120), which also reports over-bound or malformed node arrays, with
  `TextTooLong` (7) and `MessageTextInWindow` (8) among the query errors. `marmot_chat_list_ids` and
  `marmot_revalidate_chat_list_ids` select all over a whole chat-list view. The id calls return a `MarmotStringList`;
  free it with `marmot_string_list_free`. Fixed-view functions are unchanged.

- Backup and recovery (mdk#2628; #2910, #2951, #2965). Recovery words: `marmot_begin_recovery_words` (free the
  `MarmotRecoveryWords` with `marmot_recovery_words_free`, which erases the library-owned word buffers before freeing
  them; host copies need separate clearing), `marmot_confirm_recovery_words`, `marmot_cancel_recovery_words`.
  Settings: `marmot_backup_settings`, `marmot_turn_off_backups`. Restore: `marmot_begin_backup_restore`,
  `marmot_cancel_backup_restore` (writes `bool`), `marmot_backup_restore_status` (`MarmotBackupRestorePhase` 0–6),
  `marmot_backup_history_availability`, and `marmot_watch_backup_restore`, whose `MarmotBackupRestoreSubscription`
  has `_snapshot`, `_next`, `_set_callback`, `_clear_callback` and `_free`; closing a watch does not cancel restore.
  Background work: `marmot_set_runtime_backup_background_conditions` reports Wi-Fi/charging runtime-wide across
  account-worker restarts (`marmot_set_backup_background_conditions` remains a validating account-shaped wrapper), and
  `marmot_run_due_backup_pass` waits for one due pass and writes a `MarmotBackgroundBackupOutcome` (`NotStarted` 0,
  `FinishedAttempt` 1): an ended settlement attempt, not publication success. Background writer work defaults closed
  on each new runtime until the host reports both Wi-Fi and charging; already admitted passes settle after conditions
  change, and manual restore is independent. Returned words and borrowed host inputs need explicit secret handling.

- `marmot_reaction_attachment` resolves one active custom-emoji reaction to an
  owned nullable `MarmotAttachmentEntry`, freed with
  `marmot_attachment_entry_free` (mdk#2151). Acquisition and local reads use its
  original source slot. NULL with `MARMOT_STATUS_OK` means unavailable.

- `marmot_account_recovery_status` writes an owned
  `MarmotAccountRecoveryStatus`: the groups whose history is still being
  fetched (`catching_up_group_ids_hex`), whether the inbox's is
  (`inbox_catching_up`), and every notice (`notices`) (mdk#2660). Free it with
  `marmot_account_recovery_status_free`, and re-read it on
  `MARMOT_EVENT_RECOVERY_STATUS_CHANGED`.

- `marmot_pending_welcome_deliveries` lists Welcomes still owed to recipients as an owned
  `MarmotPendingWelcomeDeliveryList`, freed with `marmot_pending_welcome_delivery_list_free` (#2999). This diagnostic
  never clears delivery debt.

- `marmot_account_devices_activation` and `marmot_enable_account_devices` let
  an admin turn on account-devices in an existing group, only when the user
  asks (mdk#2628, #2668). The first writes a `MarmotAccountDevicesActivation`
  that never names which members or devices hold the group back; a refused
  activation returns the new `MARMOT_STATUS_ACCOUNT_DEVICES_ACTIVATION_REFUSED`
  (110).

- `MARMOT_STATUS_MEDIA_REFERENCE_STALE_EPOCH` (108): the group left the
  epoch an attachment was encrypted under, so upload it again; and
  `MARMOT_STATUS_MEDIA_REFERENCE_EPOCH_UNSETTLED` (109): the group's epoch is
  settling, so sync and send again. Both previously returned
  `MARMOT_STATUS_INVALID_MEDIA_REFERENCE` (#2158, #2312).

- `MARMOT_STATUS_GROUP_RECOVERY_UNSETTLED` (117) and
  `MARMOT_STATUS_GROUP_RECOVERY_SOURCE_MISMATCH` (118) (#2683). The first
  waits for source evolution or local recovery-state synchronization. The
  second refuses ineligible or stale recovery authority: recheck local
  eligibility before obtaining another challenge, rather than retrying the
  same grant.

- `MARMOT_STATUS_EVENT_TOO_LARGE` (119) for conclusive shared size refusals (#2993). The error text is coarse; there is
  no structured C payload.

### Changed

- `MarmotWipeOutcome.key_packages_deleted` and `MarmotSignOutOutcome.key_packages_deleted` are now `1` when a relay
  accepted deletion of this device's KeyPackage slot, otherwise `0`, instead of a count of deleted events.
  `MarmotRelayFailure.event_id_hex` is empty when the failed deletion targeted the whole slot (mdk#2628 item 1.2,
  #2654).

- On account-device reopen, worker activation asks the account's signer, such as a NIP-46 signer, for an identity
  proof only when no usable proof for the current profile is stored (mdk#2663, #2703), so a remote signer is not asked
  again on every reopen.

- `marmot_sign_out_and_wipe` leaves a chat the account administers with another account, where none of its other
  devices is in (mdk#2818, #3255): it steps the account down first and counts the chat in `groups_left` only once it
  sees its removal, blocking up to about 30 seconds more for all such chats. A chat this device was already leaving
  waits the same way. Otherwise `group_leave_failures` says why.

- Creating a group or inviting adds every device of each recipient account
  (mdk#2628, mdk#1696, #2649): every valid, compatible KeyPackage published in
  the last 30 days, at most 20, or the single best one when none is that
  recent.

- `marmot_send_custom_event` refuses the device-group kinds 457, 458, 459,
  460, 461, 473, 475 and 476 as reserved, and one received in a chat makes no
  timeline row, message or notification (mdk#2628). They are read only in
  the account's device group.

- The NIP-46 connection asks for `sign_event:30078` too: the account's
  backup pointer (mdk#2628 item 4.4b).

- The status a call returns now depends on what the error is, not on which MDK
  layers wrapped it (mdk#2602). Three answers change:
  - A busy, closed or full store that the account session reported itself now
    returns `MARMOT_STATUS_STORAGE_BUSY`, `MARMOT_STATUS_STORAGE_CLOSED` or
    `MARMOT_STATUS_STORAGE_FULL`, as it does when the engine reports it.
    Before, it returned `MARMOT_STATUS_RUNTIME`.
  - An external-signer rejection now returns
    `MARMOT_STATUS_EXTERNAL_SIGNER_REJECTED` on every path. Before, a rejection
    on paths other than transport publishes and account open, such as signing
    an identity proof, returned `MARMOT_STATUS_RUNTIME`.
  - Wipe outcome reasons follow the same rule. An engine storage failure reads
    `local storage error`, an unknown engine group `unknown local group`, and
    the admin refusals `AdminDepletion` and `AdminCannotSelfRemove` `account is
    the chat's last admin` and `account is an admin of the chat`, and any other
    engine failure `session error`. Account failures outside the engine still
    read `account error`.

- `marmot_client_new_with_client_name` and `MarmotClientOptions.client_name`
  leave out a name longer than 64 bytes once trimmed instead of publishing it;
  the KeyPackage still publishes, untagged (mdk#2628).

- An admin's `marmot_leave_group`, and an admin invitee's `marmot_decline_group_invite`, still fail with
  `MARMOT_STATUS_ADMIN_CANNOT_SELF_REMOVE` until `marmot_self_demote_admin`, and management state reports
  `requires_self_demote_before_leave` for them, as in 0.14 (mdk#3014). Only the experimental device-groups
  constructor makes Leave demote a nonlast admin account itself.

- Building from source needs the Odin compiler: Markdown parsing moved to Odin (#3214). Install the pinned compiler
  with `bash scripts/install-odin.sh /absolute/install/directory` and put it on `PATH`, or set `ODIN` to its path.
  Hosts linking a prebuilt library need nothing new.

- Remove the unused direct `libc` dependency (#3243). C allocation and release paths continue to use Rust `CString`
  and `Box`.

### Fixed

- Every text send queued while offline publishes as soon as the host reports
  restored connectivity, not only the first (mdk#2762). Later sends no longer
  wait out a retry clock of up to an hour behind it, also after a cold start
  that is already online or a transport reopen, which get no connectivity
  report from the host.

- `marmot_attachment_transfer_subscription_next` returns a replacement that
  changes a row's transfer state as soon as the engine reports it; progress-only
  replacements still arrive at most four per second. A timeout no longer loses
  a replacement that was waiting out that window (#2157).

### Experimental device groups (`dev-device-groups`)

Everything here is refused, empty, false or zero unless the library is built with
`./crates/marmot-c/c-bindings.sh --dev-device-groups` (staged in `output-dev-device-groups/`) and the root is opened
with `marmot_client_new_with_experimental_device_groups`. Release builds and ordinary constructors are unaffected.

- `marmot_client_new_with_experimental_device_groups` takes the same arguments as
  `marmot_client_new_with_configuration` and is exported by every build; a library built without the capability
  returns `MARMOT_STATUS_RUNTIME` with `experimental_device_groups_unavailable` before opening the root (#2954). The
  capability adds no `MarmotClientOptions` field. Under `marmot_client_new_with_configuration`, an account that holds
  or is joining a device group does not open: its calls return `MARMOT_STATUS_RUNTIME` with
  `experimental_device_groups_required` (mdk#3012). Use the experimental constructor in every opener, including push
  extensions and background workers.

- Device linking (mdk#2628 item 3.3b): `marmot_start_device_link`,
  `marmot_confirm_device_link_match`, `marmot_cancel_device_link`,
  `marmot_link_device`, `marmot_decline_device_link` and
  `marmot_device_link_snapshot` write a `MarmotDeviceLinkSnapshot` (free with
  `marmot_device_link_snapshot_free`). The new
  `MARMOT_EVENT_DEVICE_LINK_CHANGED` event says to re-read it. The snapshot
  carries owned `moves` views of a device moving between device groups and
  old-sibling recognition hints (#2948); `marmot_dismiss_device_group_move_sibling`
  dismisses one hint. Its `device_group_stalled` says this device can no
  longer catch up with its device group: offer
  `marmot_reset_device_group_for_repair`, an explicit local reset (#3002).

- `marmot_linked_devices` writes this account's own devices as a
  `MarmotLinkedDeviceList` (free with `marmot_linked_device_list_free`), from
  the roster of the device group this device trusts, this device first
  (mdk#2628 item 3.1). The new `MARMOT_EVENT_LINKED_DEVICES_CHANGED` event says
  to re-read it. `MarmotLinkedDevice` carries `has_last_active_at`/`last_active_at`,
  when a heartbeat last showed a sibling running, `inactive`, this device's own
  judgement 30 days after the later of that and when it first found the
  sibling in the roster (mdk#2628 item 3.6), and `removal_pending`.
  `MarmotLinkedDeviceStatus` includes `Leaving` and `Moved`.

- `marmot_rename_linked_device` renames one of this account's devices, this
  one included, by its `slot_id_hex`, with one roster commit in the device
  group (mdk#2628 item 3.6, #2718). It fails with nothing sent while the device
  group has an earlier change in flight. A rename whose commit loses a fork is
  made again later, unless another rename of that device won.

- `marmot_update_linked_device_settings` uses presence/value `uint8_t` pairs
  for optional booleans. It blocks on the account worker and returns no
  allocation (mdk#2628 D86).

- `marmot_remove_linked_device` takes one of the account's other devices out of its device group and every chat by
  `slot_id_hex`, and deletes its KeyPackage slot (mdk#2628 item 3.6b, #2759); the device shows `removal_pending`
  until the device group carries it out. `marmot_removed_device_leftover_chats` writes, as `uint32_t`, how many chats
  still hold a removed device's leaf because the chat doesn't take a same-account removal. It also counts chats that
  keep the leaf of a device the device group stopped listing without a removal, such as after a failed link
  (mdk#2761, #2855).

- Once a link this device approved is made, the new device is added to this device's chats for a week when its "add
  to all my chats" setting is on (mdk#2628 item 3.5c, #2856). `marmot_chats_closed_to_linked_devices` writes, as
  `uint32_t`, how many of this device's chats can't take any device of the account. Neither count is evented: read
  them when showing the device list.

- `marmot_key_package_refresh_overdue` writes whether this device's device
  group has held its KeyPackage refresh back for a week (mdk#2628 item 3.4),
  so the app can tell the user before inviters stop treating the device as
  fresh at 30 days. The new `MARMOT_EVENT_KEY_PACKAGE_REFRESH_OVERDUE_CHANGED`
  event says to re-read it.

- `marmot_unrecognized_sign_ins` and `marmot_check_sign_ins` write sign-ins of
  this account that this device does not recognize as a
  `MarmotUnrecognizedSignInList` (free with
  `marmot_unrecognized_sign_in_list_free`) (mdk#2628 item 3.2), including
  prior-linked-slot context (`previously_linked_here`, #3002).
  `marmot_answer_sign_in` answers one with a `MarmotSignInResponse`
  discriminant. The new `MARMOT_EVENT_UNRECOGNIZED_SIGN_INS_CHANGED` event says
  to re-read the list.

- `marmot_compromise_warning` writes the account's open compromise warning on
  this device as a `MarmotCompromiseWarningItemList` (free with
  `marmot_compromise_warning_item_list_free`) (mdk#2628 items 3.7a, 3.7b), whose
  `reason` is a `MarmotCompromiseWarningReason` discriminant as `uint32_t`;
  `MARMOT_COMPROMISE_WARNING_REASON_FOREIGN_OWN_SLOT_KEY_PACKAGE` is a
  KeyPackage this device found in its own slot that it did not make, which
  only this device warns of. `marmot_dismiss_compromise_warning` closes it on
  this device, and the new `MARMOT_EVENT_COMPROMISE_WARNING_CHANGED` event says
  to re-read it. `marmot_start_fresh` answers every sign-in from before this
  device Not now without rejecting any, and `marmot_started_fresh` writes
  whether the device did so and still has no device group. The device roster
  changed its encoding during development, so development device groups made
  before this release must be recreated.

- With the experimental constructor, User Leave demotes a nonlast admin account itself before leaving (mdk#3014).

## [0.14.0] - 2026-10-23

Recompile against the matching `marmot.h` and library: every `marmot_client_new*` constructor takes a required
`deployment`, `MarmotRetentionSweepStatus` values renumber, `MarmotOnboardingFinding` changes layout, and new
transfer-state, onboarding-issue and status values are appended. Every other existing record layout is unchanged. See the [release notes](../../docs/release/0.14.0.md) and the
[client upgrade guide](../../docs/integration/0.14.0.md).

### Breaking changes

- `MarmotOnboardingFinding` adds typed `context`, `purpose`, `outcome`,
  `declared_capability`, owned `actions`/`actions_len`, and optional
  `has_observed_revision`/`observed_revision` (mdk#2565). Rebuild consumers
  with the regenerated header and matching library; the finding layout and
  array stride changed. Snapshot deep-free releases finding actions.
  `MarmotOnboardingIssue` appends `InspectionCompleted` (21); all earlier
  discriminants are unchanged. Directory-query success does not establish
  write support or event publication.

- Every `marmot_client_new*` constructor takes a required
  `const MarmotDeployment *deployment` just before `out_client` (#2408,
  #2493). Create one with `marmot_deployment_white_noise(&deployment)` or
  `marmot_deployment_neutral(&deployment)`, change what differs with the
  `marmot_deployment_set_*` setters, construct, then free it with
  `marmot_deployment_free`; the client keeps its own copy. A NULL deployment
  returns `MARMOT_STATUS_NULL_POINTER` before anything opens and leaves a
  passed secret store with its owner. The deployment carries the recovery
  relays, discovery indexers, media and image servers, Open Ranking,
  KeyPackage client preference, moderation label namespace and keychain
  service. The White Noise preset keeps White Noise's services and keychain
  unchanged. Neutral configures none and nothing falls back to White Noise's:
  new groups are text-only, setting or loading a group image fails, a
  profile-image upload needs an explicit server, and
  `marmot_configure_moderation_reporting` returns
  `MARMOT_STATUS_INVALID_MODERATION_REPORT_CONFIG`. Its keychain service is
  `org.marmot-protocol.mdk`, whereas 0.13.0 used `com.marmot.whitenoise` for
  every host: a host off the White Noise preset that keeps account secrets in
  the platform keychain must set that name with
  `marmot_deployment_set_keychain_service`, or its existing secrets are
  stranded. The build-time
  `MARMOT_ENCRYPTED_MEDIA_BLOB_ENDPOINTS` override is gone; use
  `marmot_deployment_set_new_group_media_endpoints`. `MarmotClientOptions` is
  unchanged.
- `MarmotRetentionSweepStatus` drops `DEFERRED_SCAN_EXHAUSTED` with the
  sweep's page scan (#2469, mdk#2425), so
  `MARMOT_RETENTION_SWEEP_STATUS_FAILED` moves from 5 to 4. A host built
  against the 0.13.0 header reads a failed sweep as scan exhaustion.

### Added

- Add Manage storage calls (#2424, mdk#2314): `marmot_attachment_storage_usage`,
  `marmot_attachment_storage_by_chat`, `marmot_largest_retained_attachments`,
  `marmot_remove_chat_attachments` and `marmot_remove_attachments_older_than`,
  with records freed by `marmot_attachment_storage_usage_free`,
  `marmot_chat_storage_page_free` and `marmot_retained_attachments_page_free`.
  The two listings take 1..=256 rows per page. Page cursors are borrowed from
  their page: keep it alive while passing its `next_cursor`.
  `MarmotAttachmentStorageUsage` holds `media_bytes`, `legacy_bytes`,
  `attachment_count`, `database_bytes`, `database_free_bytes`, `migration`,
  `migration_bytes` and `cache_bytes` (the avatar and group-image cache, each
  image once). `migration` is a
  `MarmotAttachmentMigrationState` (`NOT_NEEDED` 0, `RUNNING` 1, `PAUSED` 2,
  `COMPLETE` 3, `COMPACTING` 4) for the background move of legacy database
  bodies into the media store and the compaction after it (#2467, #2496,
  #2527); `migration_bytes` is what remains to move while `RUNNING` and the
  free space needed while `PAUSED`, otherwise 0.

- `marmot_attachment_keep_media` and `marmot_set_attachment_keep_media` read
  and set the opt-in per-account "Keep media" window as a
  `MarmotAttachmentKeepMedia` discriminant (`FOREVER` 0, the default,
  `ONE_YEAR` 1, `SIX_MONTHS` 2, `THIRTY_DAYS` 3) (#2541, mdk#2314). Setting a
  window removes the retained attachments already past it before returning
  and writes their count; the runtime then applies it at start and hourly.

- Add `marmot_open_attachment_handoff` and `marmot_release_attachment_handoff`
  (record `MarmotAttachmentHandoff`, freed with `marmot_attachment_handoff_free`,
  which does not release the lease) for plaintext handoff copies of retained
  attachments (#2398, mdk#2314). Release every lease: removing the attachment
  does not revoke its copy. Copies are unsupported on Windows; an unsupported
  or cancelled copy returns `MARMOT_STATUS_INVALID_MEDIA_REFERENCE`.

- Add account-wide attachment history (#2233):
  `marmot_account_attachment_history_page` takes a borrowed
  `MarmotAccountAttachmentQuery` (group and sender arrays of at most 100
  entries, `uint8_t`-flagged timeline bounds), 1..=100 candidates and an
  optional borrowed cursor, and returns a `MarmotAccountAttachmentPageRead`
  freed with `marmot_account_attachment_page_read_free`. The page's `version`
  and `next_cursor` are borrowed from it; `marmot_account_attachment_version_clone`
  makes a baseline that outlives it, `marmot_account_attachment_history_version`
  reads the current one, `marmot_account_attachment_version_change_since`
  compares them and `marmot_account_attachment_version_free` frees standalone
  versions. Reads start no acquisition or relay work; group history remains
  supported.

- Add `marmot_cached_public_event_previews` (local cache only) and
  `marmot_resolve_public_event_preview` (fetches when missing or stale), with
  record `MarmotPublicEventPreview`, enum `MarmotPublicEventPreviewState` and
  frees `marmot_public_event_preview_free` /
  `marmot_public_event_preview_list_free`, for cached public Nostr event
  previews (#2304, mdk#1547). `MARMOT_STATUS_INVALID_PUBLIC_EVENT_REFERENCES`
  (103) reports a read of more than 16 references. The account's directory
  cache gains migration 2, which older libraries refuse.

- Add `MARMOT_STATUS_FOLLOW_LIST_TOO_LARGE` (107): `marmot_follow_user` and
  `marmot_unfollow_user` published nothing because the account's kind-3 list
  has 2,048 follows or more, the most MDK reads from one list (#2529,
  mdk#2268). Both now keep the list's petnames, relay hints, other tags and
  content; before, they rebuilt it from bare `p` tags.

- Add `MARMOT_STATUS_STORAGE_FULL` (106): the device has no room for the
  operation (#2384, mdk#2314). A media upload returns it before anything is
  uploaded when the disk cannot hold the body beyond the disk reserve, and so
  does a handoff copy; a full disk or database elsewhere also returns it
  instead of the generic runtime status.

- Add `MARMOT_STATUS_DIRECTORY_LOOKUP_INCOMPLETE` (104): a relay-list or
  KeyPackage lookup for an account ran out of time or relay coverage, so
  nothing is known to be missing (#2308, mdk#2302). Offer retry. These
  failures previously returned the generic runtime status.

- Add `marmot_send_prepared_media_with_client_token` for captured
  ordinary-media admission and conditional draft consumption (#2229). Inputs
  are borrowed; the nullable captured revision remains owned by its
  selected-draft root. The owned result uses the existing
  `marmot_local_send_acceptance_free`.

- Add `MARMOT_STATUS_GROUP_CATCHING_UP` (101): a group change was refused
  because unresolved epoch-gap recovery covers the group's current local
  epoch (#2273, mdk#2258). Retry after it syncs, or call the new
  `marmot_acknowledge_group_catching_up` once the user accepts that the change
  may split the group, then retry. Messages and `marmot_leave_group` are not
  held.

- Add `MARMOT_STATUS_GROUP_COMMIT_UNDELIVERED` (102): a group change was
  refused because the group's last change has been owed to a group relay for
  two minutes (#2288, mdk#2255). Add `marmot_group_commit_delivery` (record
  `MarmotGroupCommitDelivery`, freed with `marmot_group_commit_delivery_free`)
  to list the owed relays, and `marmot_acknowledge_group_commit_undelivered`
  to let one change through once the user accepts the risk.

- Add `MARMOT_STATUS_INVALID_EDIT_TARGET` (105), returned by
  `marmot_edit_message` unless its target is an available chat message this
  account sent, and by `marmot_edit_local_message_with_client_token` when the
  original was deleted or withdrawn (#2299). Nothing is published. Before, the
  edit was published and then ignored by every recipient.

### Changed

- `MarmotAttachmentTransferState` appends
  `MARMOT_ATTACHMENT_TRANSFER_STATE_STORAGE_BLOCKED` (17; #2249) and
  `MARMOT_ATTACHMENT_TRANSFER_STATE_CLEANED_BY_SETTING` (18; #2541); earlier
  discriminants keep their values. Handle `STORAGE_BLOCKED` as "free up
  storage", not as a retry timer; `CLEANED_BY_SETTING` marks an attachment
  "Keep media" removed, and downloading it again is allowed.
- Attachment bodies are encrypted files under the account's `media/`
  directory instead of account-database rows: downloads, their checkpoints
  and the bodies a send stages before uploading (#2329, #2349, #2353, #2384,
  mdk#2314). Avatars and group images follow as cache files (#2504, #2527),
  and legacy bodies move in the background. Exclude the whole account
  directory from cloud and device backups. `marmot_read_attachment_asset`
  reads either layout. Download checkpoints from 0.13.0 are discarded, so
  interrupted downloads restart. `MarmotAttachmentDownloadPolicy.retained_bytes`
  no longer gates downloads: a download needs the disk reserve plus twice the
  body. A full table of 256 uploads awaiting publication fails the send,
  publishing nothing.
- Account, cache and external-signer databases move to raw SQLCipher keys on
  first open through a one-time, crash-safe rekey (#2549, mdk#1791). Older
  libraries cannot open a migrated database. Keep the `.salt` sidecars and
  secret-store credentials; see the
  [offline downgrade](../../docs/marmot-architecture/storage-format-v2.md#offline-downgrade)
  procedure.
- `marmot_watch_agent_text_stream` and `marmot_agent_publisher_new` given no
  `server_cert_der` verify the QUIC broker against the bundled Mozilla roots
  (`webpki-roots`) instead of the OS trust store (#2331, mdk#2324). Pin a
  broker behind a private or enterprise CA by passing that CA's root
  certificate.
- `marmot_control_attachment` Remove unlinks the released media file before
  returning (#2410), and fails before removing anything when the media store
  cannot open (#2424).
- Account maintenance publishes a self-update for each group whose own leaf
  does not advertise every supported component, at a persisted random time
  within five days, so existing groups can adopt new components (#2292). These
  commits wait behind the same group-change holds.
- Recipients with only obsolete KeyPackages now return
  `MARMOT_STATUS_MISSING_KEY_PACKAGE` (15) instead of
  `MARMOT_STATUS_INVALID_KEY_PACKAGE_EVENT`; the error detail ends in
  `[obsolete_only]` (or `[not_found]`) (#2305, mdk#1975).
- On OpenBSD, `c-bindings.sh` builds SQLCipher without `mlock` and with
  concealed allocations, so hosts can run under `pledge(2)` (#2468). Other
  platforms are unchanged.

### Fixed

- `marmot_sweep_expired_retention` no longer prunes an expired message the
  unread count still shows (#2469, mdk#2425).
- `marmot_approve_onboarding_repair` and its `_in_epoch` form approve a
  replacement only once every onboarding source, including the relays in the
  signed relay declaration, has completed its freshness query; otherwise the
  step reports a retryable failure (#2545).
- C hosts receive `marmot-app`'s 0.14.0 runtime fixes without code changes,
  among them batched live group REQs (#2310), closed leaked REQs and paged
  relay-clamped replays (#2274), ordered offline catch-up (#2513), epoch-gap
  fallback paging (#2298, #2500), self-update fanout retries (#2275),
  storage-blocked downloads that no longer retry forever (#2249) and stall
  detection after notification wakes (#2343). Events a relay rejected
  terminally are not resent (#2523), and strict directory fetches use at most
  three filters per REQ (#2525). See the
  [marmot-app changelog](../marmot-app/CHANGELOG.md).
- Dependency updates fix RUSTSEC-2026-0365 in `negentropy` (#2377) and
  RUSTSEC-2026-0381/0382 in `webpki-roots` and `rustls-webpki` (#2516).

## [0.13.0] - 2026-10-12

Recompile against the matching `marmot.h` and library: several record layouts changed and new event, Markdown and
status values are appended. See the [client upgrade guide](../../docs/integration/0.13.0.md).

### Added

- `marmot_set_startup_diagnostics_enabled`, `marmot_startup_diagnostics_snapshot`
  and `marmot_native_startup_snapshot_free` mirror opt-in native startup
  progress (`MarmotNativeStartupSnapshot`). The snapshot remains usable before
  native startup completes.

- NIP-46 signer sessions and the runtime follow the opt-in `WN_SOCKS5_*`
  proxy settings described in the marmot-app
  [SOCKS5 routing](../marmot-app/README.md#socks5-routing) section. With the
  variables unset, nothing changes. When they are invalid,
  `marmot_nip46_new` returns `MARMOT_STATUS_INVALID_ARGUMENT` and
  `marmot_client_new` fails instead of connecting directly. Agent preview
  publishing and watching are unavailable while SOCKS5 is on.

- `marmot_submit_moderation_report`, `marmot_moderation_reporting_available`,
  `marmot_configure_moderation_reporting` and
  `marmot_moderation_report_outcome_free` mirror the private moderation-report
  calls. `MarmotModerationReportOrigin` and `MarmotModerationReportOutcome` are new
  types, and statuses 96–100 cover the new errors. `MarmotClientOptions` is
  unchanged; configure the destination with the new call. These are new symbols,
  so use the matching header and library.

- `marmot_create_identity_with_initial_profile` creates a generated identity
  whose first public kind-0 is the borrowed onboarding profile. New symbol;
  use the matching header and library.
- File-backed media upload inputs, token-aware upload calls and operation
  cancellation/progress handles: `marmot_upload_media_files`,
  `marmot_upload_media_files_with_client_token`,
  `marmot_media_file_transfer_control_*` and
  `marmot_max_file_media_ciphertext_bytes`. New symbols and borrowed input records require
  matching headers/libraries; existing byte-array APIs retain their bounds.
- Add `marmot_propose_onboarding_relay_repair` and nested typed relay-repair
  preview records. `MarmotOnboardingRepairProposal` gains an optional
  `relay_repair` pointer; regenerate and recompile with the matching header
  and library. The preview is non-publishing, and `ManualReview` has no
  approvable action.
- The C event surface appends local-copy termination/restoration and removed-device-leaf
  events; existing discriminants remain unchanged. Recompile with the matching
  header and native library and handle the new event kinds. Restoration describes
  retained-history repair, not automatic scheduler restoration of removed copies.
- `MarmotPresentedChatRow` gains a nullable row-owned `MarmotChatListDraftVersion` handle and
  `marmot_message_draft_revision_includes_chat_list_version` compares it against
  a borrowed selected revision. Both inputs are opaque read-only borrows; only
  the selected revision authorizes revision-checked mutation.
  Newer identical drafts remain distinguishable. Rebuild with matching generated
  headers/libraries; the row layout and comparison signature change. Identical-text
  saves emit a replacement snapshot because their draft revision changes. See the
  shared chat-list contract.
- Append the `MARMOT_MARKDOWN_INLINE_TIMESTAMP` inline tag with signed `int64_t` Unix seconds
  and `MarmotMarkdownTimestampStyle` for local-time timestamp display nodes.
  Existing inline discriminants are unchanged; the new payload owns no
  allocations. Recompile consumers against the regenerated `marmot.h` and ship
  the matching library; older headers cannot handle the new tag. Hosts format
  labels with the device locale/time zone and refresh visible relative labels.
- Add `marmot_message_reactions` and the owned
  `MarmotTimelineUserReactionList` root/free for complete exact-message details.
  Existing record layouts are unchanged; the new symbols require matching
  generated headers and native libraries.
- Per-account NIP-46 sessions for bunker links and client-initiated pairing,
  with identity pinning, approval URLs, relay switching, cancellation and logout.
  Local-key accounts and separate remote signers can run in the same client.

### Changed

- Relay-repair C preview content, tag fields and optional endpoints use JSON
  string literals to preserve embedded NULs and all UTF-8 bytes. Decode once
  with a length-aware parser before consent or editing. Pointer layouts and
  snapshot frees are unchanged, but consumers must adopt the new encoding.

- `MarmotAttachmentEntry` adds `role: MarmotAttachmentRole` (`Shared` or
  `InlineEmoji`) for gallery filtering without changing slot or acquisition identity.
  This changes the record layout; rebuild clients with the matching header/library.
- External account SQLCipher keys use the configured host secret store. Existing
  plaintext key files migrate only after a verified secret-store write. Older
  binaries cannot open migrated databases; downgrade is unsupported.
- `marmot_create_poll` accepts direct conversations as well as groups.
- `marmot_retired_relay_hosts` no longer returns `relay.damus.io`, and endpoint
  classification reports it allowed.

### Fixed

- NIP-46 signing requests contain only `kind`, `content`, `tags`, and `created_at`.
  SDK-only event IDs and public keys stay local for response verification.
- Publication signing failures report the event kind. Signer error text stays
  out of the message because it can carry relay URLs.
- NIP-46 request publication failures report how many relays rejected the
  request, without relay URLs or relay-supplied text.
- Account onboarding can establish inbox-list absence from a completed read of
  freshly discovered outboxes even when a discovery indexer is unavailable.

- Group activity preserves per-commit reaction targets across author and peer
  replay, including before disband. See `marmot-app`'s 0.13.0 fixes for
  projection and push-token behavior.

## [0.12.0] - 2026-10-02

Recompile against the matching `marmot.h` and library: several signatures and
record layouts changed. See the [client upgrade guide](../../docs/integration/0.12.0.md).

### Added

- `marmot_group_app_component` / `marmot_group_app_component_free` and
  `marmot_update_app_component` read and admin-update optional
  application-owned group components. `MARMOT_STATUS_INVALID_APP_COMPONENT`
  (95) reports invalid ids, required components and oversized state. (#1929)

- `marmot_request_explicit_attachment` joins/promotes eligible attachment demand without resetting retry budgets, backoff or active deadlines. Requires the matching header and library; deliberate Retry/Download again remain separate operations.

- `marmot_create_identity`, `marmot_create_identity_with_profile`,
  `marmot_login`, `marmot_login_recovering_incomplete_setup`,
  `marmot_publish_relay_lists` and `marmot_begin_onboarding` take a trailing
  `inbox_relays`/`inbox_relays_len` array that sets the kind-10050 inbox list
  separately from `default_relays`. Pass `NULL, 0` to keep declaring
  `default_relays` in both lists. The signatures changed: recompile against the
  matching header and library.
- `marmot_poll_votes` returns a `MarmotPollVotePage` of each voter's effective
  poll selection, 1..=100 per page with a `(voted_at, voter)` cursor; all pages
  sum to the `MarmotPollProjection` tally. Free it with
  `marmot_poll_vote_page_free`; requires the matching regenerated header and
  library. (#2091)
- `marmot_send_tagged_text`, `marmot_send_tagged_media`, and
  `marmot_react_with_media` add application tags such as NIP-30 `emoji` to a
  chat, media chat, or reaction. `MarmotMediaUploadRequest` gains trailing
  `message_tags`/`message_tags_len` (NULL/0 for none), which changes its
  layout; requires the matching regenerated header and library.
- `MarmotConversationReaction` gains trailing nullable
  `reaction_message_id_hex`, the earliest active kind-7 for that emoji; a
  NIP-30 reaction's image is listed under it by `marmot_list_media`. Kind-9
  conversation rows also keep NIP-30 `emoji` tags. Requires the matching
  regenerated header and library.

### Changed

- `marmot_set_chat_muted` now allows direct mentions of the receiving account
  through the durable mute in notification subscriptions. Ordinary traffic
  stays silent and blocked senders remain suppressed; C hosts still apply
  their own notification permission, channel, and foreground policy. No C ABI
  layout changes. (marmot-protocol/whitenoise-android#2984)

## [0.11.0] - 2026-09-29

### Added

- `marmot_edit_local_message_with_client_token` durably queues a revision of a
  token-aware local text or reply. It returns local acceptance before delivery;
  use `marmot_local_send_status` and the matching generated header/library.

- Stateless `marmot_verify_public_nostr_event_json` C API backed by the same
  Nostr/libsecp256k1 verifier as the UniFFI bindings. It checks canonical event
  IDs and signatures without client state, and requires the matching regenerated
  header and library. Invalid events return zero; invalid pointers return an
  argument status.

- Add 28 shared and nine Linux-specific host-performance operations. Read every
  stage through the existing `MarmotAppPerformanceSnapshot.runtime_operations`
  array; the C snapshot layout and existing operation values are unchanged.
  New operations require the matching generated header and library. The existing
  snapshot deep-free releases their names and histograms.

- Add `marmot_create_poll`, `marmot_cast_poll_vote`, and structured poll projection records. This adds a nullable field
  to `MarmotTimelineMessageRecord`; poll creation follows canonical group-conversation classification, while an
  accepted open poll remains votable after reclassification. Regenerate and recompile with the matching header and
  library.

- Add "history may be incomplete" notices: `marmot_history_notices` (free with
  `marmot_history_notice_list_free`), `marmot_dismiss_history_notice`, `MarmotHistoryNotice`,
  `MarmotHistoryNoticeList` and `MarmotHistoryNoticeCause`. Dismissal is durable, is recorded as
  its own outcome rather than recovered history, and writes false for a stale id; a malformed id
  returns `MARMOT_STATUS_INVALID_HEX`. This changes layouts: `MarmotGroupRecoveryStatus` appends
  `history_may_be_incomplete` and the `history_notice_ids` array (released by its existing deep
  free), and `MarmotEvent` appends the `MARMOT_EVENT_HISTORY_NOTICES_CHANGED` tag and body.
  Existing tag values are unchanged. Recompile with the matching header and library. (#2068)

### Fixed

- Chat-list-window commands quoting a sequence replaced only by background
  content changes now apply to the current viewport instead of returning
  `MARMOT_STATUS_CHAT_WINDOW_STALE`. An older visible-anchor quote naming a row a
  background replacement dropped still returns it. The header and library
  signatures are unchanged.

## [0.10.4] - 2026-09-20

### Added

- Host-managed attachment acquisition mode on `MarmotClientOptions`, generation-fenced
  permission and automatic-request commands, and acquired-unavailable/completed-unretained/
  retry-exhausted states. This changes the options layout: recompile with matching
  generated headers and libraries. See the [attachment migration](../marmot-uniffi/ATTACHMENT-ACCESS.md#host-managed-automatic-acquisition-0104). ([#1939](https://github.com/marmot-protocol/mdk/pull/1939))

- `MarmotChatListMessagePreview` exposes optional per-message `retention_seconds`
  and `retention_expires_at` so hosts can hide expired previews before pruning.
  This changes record layout: rebuild with matching headers and libraries. See
  [preview expiry handling](../marmot-uniffi/CHAT-LIST-ROWS.md#disappearing-message-previews-0104).
  ([#1942](https://github.com/marmot-protocol/mdk/pull/1942))

- Token-aware send/reply/draft/upload methods, durable local acceptance records and
  local submission status lookup. `MarmotTimelineMessageRecord` gains nullable
  `client_token`; regenerate and recompile with matching headers/libraries. See
  [local sends](../marmot-uniffi/LOCAL-SENDS.md) for ownership and retry semantics.

### Fixed

- Expose distinct attachment-mode and signed-out-account status codes with the matching regenerated header. ([#1939](https://github.com/marmot-protocol/mdk/pull/1939))

## [0.10.3] - 2026-09-19

### Fixed

- 0.10.3 release preflight: ordinary host-thread client free waits for embedded
  runtime workers to release resources, preventing pending SQLCipher connection
  destructors from racing process-exit cleanup. Tokio-context free remains
  nonblocking to avoid deadlock; final process teardown belongs on a host thread.

### Added

- `MarmotPresentedChatRow` gains selected draft/message/invitation/empty preview and row-action records. Draft text is owned and deep-freed with the row. This changes record layout: regenerate and recompile with matching headers/libraries. See [C3 integration](../marmot-uniffi/CHAT-LIST-ROWS.md).

### Documentation

- Clarify that retry safety for invalid required out-pointers does not cover all errors:
  a mutation can have recorded durable intent or external effects before another failure.
  Clients using blanket retry-on-error should inspect authoritative state and the method's
  retry contract. This corrects earlier wording, not runtime behavior.
- Clarify the existing exact header/library pairing requirement: “versioned C ABI” does
  not promise cross-release record-layout compatibility. No declaration or ABI change is
  introduced by this documentation correction. See the
  [0.10.2 integration supplement](../../docs/integration/0.10.2.md#c-compatibility-and-retry-guidance-corrections).

### Fixed

- macOS C bundle and optimized smoke builds disable debug stripping, avoiding
  misaligned Mach-O shared libraries rejected by Xcode 27. No ABI change;
  optimization and Linux packaging are unchanged.

### Added

- `marmot_group_app_component` and admin-only `marmot_update_app_component`
  expose opaque optional group state for application-owned component IDs.
  Applications allocate IDs at or above `0xf000`; every ID below that is
  protocol space and is rejected, so a component the registry assigns later
  can never collide with one an application already committed. Required
  components cannot be updated through this API, and `data_len` is capped at
  4096 bytes because the value is re-encoded into every later commit and every
  Welcome. An absent component writes NULL to `*out` and still returns OK;
  present empty data writes a record with zero length.
  Release records with `marmot_group_app_component_free`. Invalid component IDs
  return the appended `MARMOT_STATUS_INVALID_APP_COMPONENT` status (95).
  Existing record layouts and status values are unchanged.

- `MarmotClientOptions` and `marmot_client_new_with_configuration` combine relay
  policy, cursor persistence, client label and optional host secret storage.
  Zero-initialized options preserve the existing defaults. Use matching headers
  and libraries; existing constructor signatures remain available.

- `marmot_client_new_with_client_name` configures an optional public KeyPackage
  client tag, with cursor policy and optional host secret store. Existing
  constructors remain untagged. Use the matching header and library.

- Attachment transfer snapshot/subscription, durable cancel/retry/remove/download-again,
  and per-account download policy APIs. The subscription uses blocking next, cancel and free;
  results have a dedicated deep-free. Automatic acquisition now defaults on with the approved
  bounded policy. Regenerate the header and use its matching library.

- `marmot_attachment_local_assets` resolves up to 64 source slots to opaque local
  references without fetching or registering demand. `marmot_read_attachment_asset`
  returns verified plaintext ranges of at most 1 MiB, with unavailable distinct from
  empty EOF. Free results with `marmot_attachment_local_asset_list_free` and
  `marmot_attachment_local_bytes_free`. Additive API; regenerate headers and use
  the matching library. Acquisition policy is controlled through the additive C8-D2 APIs.

- Runtime performance snapshots with bounded operation names, terminal outcomes,
  duration histograms and unfinished-work gauges. Host timing enums add conversation
  local-visible/composer-ready milestones and cancelled/timeout/unavailable outcomes.
  `MarmotAppPerformanceSnapshot` gains an owned runtime-operation array; its existing
  free function releases the array and nested records. Use matching regenerated
  headers and libraries because the output record layout changed.

- `MarmotDeletionSource` and `deletion_source` on `MarmotTimelineMessageRecord`,
  `MarmotTimelineReplyPreview`, and `MarmotChatListMessagePreview` distinguish
  accepted author/admin deletions with an unknown fallback for legacy evidence.
  Regenerate headers and use the matching library: these output record layouts
  have changed. Custom-event conversation windows also retain undeleted tags.

- Bounded local attachment discovery via `marmot_attachment_history_page` and
  `marmot_attachment_history_version`, with typed page results, categories and
  opaque cursor/version handles. Compare refresh versions with
  `marmot_attachment_history_version_change_since`; retain an independent baseline
  with `marmot_attachment_history_version_clone`. Release owned results with
  `marmot_attachment_page_read_free` and `marmot_attachment_history_version_free`.
  Reads do not require an engine or start downloads. Regenerate headers and use
  the matching library.

- `MarmotAccountKeyPackageLocalState`, `MarmotAccountKeyPackageInventoryEntry`,
  `MarmotAccountKeyPackageInventoryEntryList`,
  `marmot_account_key_package_inventory_entry_list_free`,
  `marmot_local_account_key_packages`, and
  `marmot_refresh_account_key_packages` for local-first KeyPackage inventory
  with typed durable provenance from a consistent local storage snapshot.
  Existing `MarmotAccountKeyPackage` layout is unchanged. Regenerate headers and
  use a matching library.

- `marmot_report_message` and `marmot_dismiss_reports`, paginated `marmot_content_reports`
  and `marmot_report_dismissals`, and the deletion-masked `marmot_reported_message` lookup.
  Report records expose `MarmotReportReason` and individual dismissal state; timeline records
  gain `has_reports`. Use existing projection subscriptions to refresh report views.
  Regenerate headers with the matching library for the changed output layouts.

- Typed group-system chat previews and explicit `MarmotGroupSystemEventProvenance`
  on timeline and preview events. Authenticated actor/subject IDs remain distinct;
  chat previews include locally prepared names, while clients localize wording.
  Regenerate headers and use the matching library: both output record layouts changed.

- Accepted-edit presentation: `MarmotTimelineMessageRecord.edit` carries a nullable
  `MarmotTimelineEditSummary`; `marmot_message_edit_history` returns a
  `MarmotTimelineEditHistoryPage`, released with
  `marmot_timeline_edit_history_page_free`. Chat-list triggers append
  `LastMessageContentChanged`. The timeline record layout has changed: regenerate
  headers and use the matching library. Raw edit events remain accessible while
  transcript rows expose effective content on the original message.

- `MarmotConversationReaction.viewer_reacted` identifies the viewing account's
  active reaction independently of the bounded reactor preview. Regenerate headers
  and use the matching library: the output record layout has changed.

- Prepared conversation windows with initial/live history, header/capabilities, visible
  identities, read state and revisioned draft descriptors. Add independent paging,
  anchor/jump/tail commands, finite operation deadlines, explicit cancellation and
  conditional draft save/clear/attachment/send operations. New statuses append 81–92;
  use matching regenerated headers/libraries. Publication and client adoption are separate.

- Additive bounded live chat-list windows (Chats, Unread, Archived, Left), paging/anchor
  commands and independent live account-attention summaries across Swift/Kotlin and C.
  Existing list/read APIs and C record layouts remain; new typed window errors append
  status codes 73–77. Regenerate bindings and use matching libraries.

- `MarmotAccountKeyPackageRelayEvent`, `MarmotAccountKeyPackageRelayEventList`,
  `marmot_account_key_package_relay_events`, and
  `marmot_account_key_package_relay_event_list_free` for observed KeyPackage
  relay history, including superseded same-slot events. Existing
  `MarmotAccountKeyPackage` layout is unchanged.
- `marmot_forget_group_local` deletes local chat and MLS state without publishing a leave,
  stops group work, and permits a fresh authenticated invitation to rejoin. Rebuild with
  matching headers/libraries; hosts must clear their own media caches and close group views.
- `marmot_default_profile_pseudonym` and `marmot_random_profile_pseudonym`
  for the shared cosmetic display-name helpers. Free the owned UTF-8
  strings with `marmot_string_free`. These functions add no status values or
  struct layouts.
- `MarmotMediaAttachmentOutcome` (tagged union: `Accepted { attachment_index, reference }` /
  `Rejected { attachment_index, rejection }`), `MarmotMediaAttachmentRejection`, and
  `MarmotMediaAttachmentRejectionKind` for per-attachment parse outcomes (#1787).
- `MARMOT_STATUS_MEDIA_ATTACHMENT_REJECTED` (70), `MARMOT_STATUS_MEDIA_UNFETCHABLE` (71), and
  `MARMOT_STATUS_MEDIA_DOWNLOAD_FAILED` (72), appended after the existing codes.

### Changed

- `marmot_account_unread_summary` and live account-attention totals count each active,
  unarchived pending invitation as one `attention_only_conversations` item. Invitation
  message/mention counts remain suppressed until acceptance; retained messages or a
  manual reminder do not multiply the invitation item. The application badge is
  `unread_count + attention_only_conversations`; do not add invitations separately.
  Archived and departed/departing groups, including queued leave/disband requests,
  contribute nothing. Muted active chats and accepted manual-only reminders still
  count. The Unread filtered list continues to exclude invites; struct layouts are unchanged.

- Account storage advances through migrations 70–74 for local group reset boundaries,
  chat navigation, revisioned drafts and invitation attention.
  Back up before upgrading; downgrade is unsupported. See the cohort upgrade notes in
  [the CLI changelog](../cli/CHANGELOG.md#0100---2026-09-16).
- `marmot_account_id_hex` now decodes `nprofile` / `nostr:nprofile`
  references and discards relay hints. Existing hex, `npub`, and
  `marmot://profile/` forms keep their established OK-plus-NULL contract.
  Duplicate type-0 TLV entries keep the first key. After wrapper
  normalization, encoded tokens longer than 1023 UTF-8 bytes are
  rejected; a valid 1023-byte token still decodes when wrapped.
- `marmot_normalize_member_ref` documents the same nprofile spellings,
  first-wins type-0 rule, and 1023-byte encoded-token limit.
- **In-place ABI break, recompile required.** `MarmotTimelineMessageRecord.media` and
  `MarmotTimelineReplyPreview.media` hold `MarmotMediaAttachmentOutcome` items rather than
  `MarmotMediaAttachmentReference`, so the element type and array stride change; a binary built
  against the previous header would misread the array. This is an Unreleased 0.9 change with no
  in-place dylib swap supported: rebuild C consumers against the new `include/marmot.h` and
  switch on the outcome tag. No `…V2` compatibility mirror is provided because no shipped C
  consumer upgrades the library without a rebuild. A malformed or unsupported attachment now keeps
  its position with a typed reason instead of disappearing; the parent record's deep-free releases
  either payload.
- `MarmotMediaRecord.attachment_index` counts the position among the message's `imeta` tags,
  rejected siblings included, matching the timeline outcome index.
- `marmot_download_media` returns `MARMOT_STATUS_MEDIA_UNFETCHABLE` when no locator may be
  fetched under the current policy and `MARMOT_STATUS_MEDIA_DOWNLOAD_FAILED` for transport,
  integrity, and decryption failures. Structurally invalid host-supplied references return
  `MARMOT_STATUS_MEDIA_ATTACHMENT_REJECTED` from every media command instead of
  `MARMOT_STATUS_INVALID_MEDIA_REFERENCE`, which now covers group-profile/policy mismatches
  and unusable upload requests.

## [0.9.21] - 2026-09-10

This cohort also exposes host-driven agent stream publishing and the v4 audit
tracker configuration. Rebuild with the matching header and library. Account
storage advances through migrations 68–69; back up before upgrading because
downgrade is unsupported. See the [cohort upgrade notes](../cli/CHANGELOG.md#0921---2026-09-10).

### Added

- Additive `MarmotMarkdownBlock::Details` with an indirect `MarmotMarkdownDetails`
  payload for bounded `<details>` / `<summary>` display blocks. Existing block
  discriminants and union stride are unchanged; C consumers must regenerate
  compatible bindings to render the new tag.
- `marmot_search_cached_users`, `MarmotUserDirectorySearchResultList`, and
  `marmot_user_directory_search_result_list_free` for network-free public cache search across connected accounts.

### Changed

- Group creation, invites, and composition prewarming fetch current KeyPackages from relays, including for local
  sibling accounts; cached packages no longer substitute when resolution fails. Prewarm retains discovery routes
  only, and `MarmotMemberKeyPackagePrewarmSummary::reused_members` remains present but always returns zero.
- Create and Invite reject KeyPackages that explicitly advertise RFC 9420 default extension/proposal capabilities.
  **Compatibility:** inviting a peer still publishing an affected package fails (`InvalidKeyPackageCapabilities` in
  the Rust engine) until that peer generates and publishes a conforming package. Upgraded recipients automatically
  regenerate once on account activation; the durable generator revision advances only after a relay ACK, with
  retries across restarts. Peers that have not upgraded are not repaired by a sender's upgrade. This deliberately
  keeps nonconforming signed leaves out of new membership state. Previous unused private bundles retain their
  expiry/consumption policy and historical Welcome processing is unchanged.

- Search results include `is_followed_by_searcher`; streaming updates include keyed `updated_results` replacements
  and a `CachedResultsFound` trigger. Consumers must merge by account ID, including across radius pages, and use
  the explicit follow flag instead of radius 1 for badges. C consumers must rebuild against the matching generated
  header and library because both search-result and search-update struct layouts changed.

## [0.9.20] - 2026-09-08

### Added

- Presented chat-list reads and subscriptions, chat presentation records, and
  unified usage-diagnostics consent and settings APIs.
- Explicit onboarding recovery/query and epoch-aware approval/acknowledgment
  commands. `MarmotOnboardingSnapshot` includes `recovery_epoch`; C consumers
  must rebuild against the matching generated header and library.

### Changed

- `marmot_cancel_onboarding` documentation now matches the runtime: approved or
  ready attempts may be cancelled without first resuming a repair.

## [0.9.16] - 2026-09-01

### Added

- `marmot_notify_connectivity_restored`, allowing C hosts to wake durable
  outbound retries immediately after usable connectivity returns.
- Initial C ABI over `marmot-uniffi`: client lifecycle, accounts, groups,
  messaging, media, notifications, push, relays/telemetry, audit logs,
  timeline reads, Markdown parsing, and the 8 subscription surfaces with
  blocking reads and callback pumps. ([#1545](https://github.com/marmot-protocol/mdk/pull/1545))
- cbindgen-generated `include/marmot.h` (checked in, CI diff-gated),
  cdylib + staticlib build, pkg-config file, and the `marmotc-v*` release
  bundle. ([#1545](https://github.com/marmot-protocol/mdk/pull/1545))
- `alloc-audit` test feature proving deep-free completeness; C smoke
  example run under gcc, clang, and valgrind in CI. ([#1545](https://github.com/marmot-protocol/mdk/pull/1545))
- `marmot_client_new_with_secret_store` plus the `MarmotSecretStore`
  callback vtable and `MarmotSecretStoreStatus`: a host can hold account
  signing keys in its own storage (an encrypted vault, a custom keystore)
  instead of the platform keychain. `marmot_client_new` is unchanged.
  ([#1575](https://github.com/marmot-protocol/mdk/pull/1575))
- `marmot_rotate_key_package`: rotate the account's KeyPackage under its
  proper name (with a matching `rotate_key_package` on the UniFFI
  surface); `marmot_publish_new_key_package` stays as the legacy alias.
  ([#1545](https://github.com/marmot-protocol/mdk/pull/1545))

  Closes [#328](https://github.com/marmot-protocol/mdk/issues/328)
- `marmot_user_relay_lists` and `marmot_refresh_user_relay_lists`: read or
  fetch the NIP-65 and inbox relay lists any account id has published, not
  just a local account's. Both return `MarmotAccountRelayLists`.
  ([#1605](https://github.com/marmot-protocol/mdk/pull/1605))

[Unreleased]: https://github.com/marmot-protocol/mdk/compare/marmotc-v0.25.0...HEAD
[0.25.0]: https://github.com/marmot-protocol/mdk/compare/marmotc-v0.24.0...marmotc-v0.25.0
[0.24.0]: https://github.com/marmot-protocol/mdk/compare/marmotc-v0.23.0...marmotc-v0.24.0
[0.23.0]: https://github.com/marmot-protocol/mdk/compare/marmotc-v0.22.0...marmotc-v0.23.0
[0.22.0]: https://github.com/marmot-protocol/mdk/compare/marmotc-v0.21.0...marmotc-v0.22.0
[0.21.0]: https://github.com/marmot-protocol/mdk/compare/marmotc-v0.20.0...marmotc-v0.21.0
[0.20.0]: https://github.com/marmot-protocol/mdk/compare/marmotc-v0.19.0...marmotc-v0.20.0
[0.19.0]: https://github.com/marmot-protocol/mdk/compare/marmotc-v0.18.0...marmotc-v0.19.0
[0.18.0]: https://github.com/marmot-protocol/mdk/compare/marmotc-v0.17.0...marmotc-v0.18.0
[0.17.0]: https://github.com/marmot-protocol/mdk/compare/marmotc-v0.16.0...marmotc-v0.17.0
[0.16.0]: https://github.com/marmot-protocol/mdk/compare/marmotc-v0.15.0...marmotc-v0.16.0
[0.15.0]: https://github.com/marmot-protocol/mdk/compare/marmotc-v0.14.0...marmotc-v0.15.0
[0.14.0]: https://github.com/marmot-protocol/mdk/compare/marmotc-v0.13.0...marmotc-v0.14.0
[0.13.0]: https://github.com/marmot-protocol/mdk/compare/marmotc-v0.12.0...marmotc-v0.13.0
[0.12.0]: https://github.com/marmot-protocol/mdk/compare/marmotc-v0.11.0...marmotc-v0.12.0
[0.11.0]: https://github.com/marmot-protocol/mdk/compare/marmotc-v0.10.4...marmotc-v0.11.0
[0.9.20]: https://github.com/marmot-protocol/mdk/compare/marmotc-v0.9.19...marmotc-v0.9.20
[0.9.16]: https://github.com/marmot-protocol/mdk/releases/tag/marmotc-v0.9.16
