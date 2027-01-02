# marmot-c

C ABI over the Marmot app runtime (`marmot-uniffi`), for C/C++ and any raw-FFI consumer (Zig, Nim, Go, Odin, Lua,
PHP, …). Runtime concepts, screen contracts and API selection are shared with Swift/Kotlin and live in the
[binding integration guide](../marmot-uniffi/README.md#integration-guide-and-api-reference); this README covers what is
specific to C: building and linking, binary compatibility, memory ownership, blocking calls, and C-only differences
per feature.

## Contents

- [What you get](#what-you-get)
- [Binary compatibility](#binary-compatibility)
- [Rules of the road](#rules-of-the-road)
- [Using the ABI](#using-the-abi)
- [Integration documentation](#integration-documentation)
- [Lifecycle and teardown](#lifecycle-and-teardown)
- [Onboarding relay repair](#onboarding-relay-repair)
- [Relay liveness](#relay-liveness)
- [Account relay health](#account-relay-health)
- [NIP-46 accounts](#nip-46-accounts)
- Feature notes: [runtime construction](#runtime-construction),
  [device groups](#device-groups), [linked devices](#linked-devices),
  [unrecognized sign-ins](#unrecognized-sign-ins), [compromise warning](#compromise-warning),
  [linking a new device](#linking-a-new-device), [peer key alerts](#peer-key-alerts),
  [external ratchet-tree invite consent](#external-ratchet-tree-invite-consent),
  [discarding a failed send](#discarding-a-failed-send), [local sends](#local-sends),
  [attachment handoff leases](#attachment-handoff-leases), [attachment storage](#attachment-storage),
  [custom reaction artwork](#custom-reaction-artwork), [sticker pack sharing](#sticker-pack-sharing),
  [emoji set installs](#emoji-set-installs),
  [file-backed media upload](#file-backed-media-upload),
  [account attachment history](#account-attachment-history),
  [direct-follow availability](#direct-follow-availability),
  [public event verification](#public-event-verification), [host performance stages](#host-performance-stages),
  [Markdown rendering](#markdown-rendering), [identity references and pseudonyms](#identity-references-and-pseudonyms),
  [KeyPackage inventory](#keypackage-inventory), [invitation lookup outcomes](#invitation-lookup-outcomes), [selected chat-list presentation](#selected-chat-list-presentation),
  [chat screens and avatars](#chat-screens-and-avatars), [advanced timeline search](#advanced-timeline-search),
  [history may be incomplete notices](#history-may-be-incomplete-notices),
  [sibling device-group chat healing](#sibling-device-group-chat-healing), [blocked leaves](#blocked-leaves),
  [ReInit lifecycle and continuity](#reinit-lifecycle-and-continuity),
  [group reporting](#group-reporting),
  [turning on account devices](#turning-on-account-devices),
  [undelivered Welcomes](#undelivered-welcomes), [invite delivery](#invite-delivery),
  [backup recovery](#backup-recovery),
  [push v2 server KEM configuration](#push-v2-server-kem-configuration),
  [audit v5 recording and delivery](#audit-v5-recording-and-delivery), [audit source metadata and legacy files](#audit-source-metadata-and-legacy-files)
- [Smoke test and example](#smoke-test-and-example)
- [Regenerating the header](#regenerating-the-header)

## Relay liveness

Connection states and privacy follow the [shared relay contract](../marmot-uniffi/README.md#relay-liveness).

`marmot_account_relay_liveness` returns an owned `MarmotRelayLivenessList`;
`marmot_reconnect_relay` returns an owned `MarmotRelayLiveness`. Release them with
`marmot_relay_liveness_list_free` and `marmot_relay_liveness_free`, respectively.
The list owns every URL and optional error string. `has_last_attempt_unix` distinguishes
an absent attempt timestamp from zero; a NULL `last_error` means no error is recorded.

`marmot_subscribe_relay_liveness` creates a `MarmotRelayLivenessSubscription`.
Its `snapshot` and blocking `next` return owned lists; callback lists are borrowed
only until the callback returns. Updates carry the latest complete snapshot and may
coalesce. `snapshot` takes the initial snapshot once; later calls return an empty
list. The relay callback additionally receives a `MarmotStatus`: OK accompanies a
list, CLOSED accompanies terminal NULL, and a mapped error status accompanies
terminal NULL on failure. Blocking `next` returns the same error status directly.
`cancel` wakes pending reads without
freeing the handle; release it with `marmot_relay_liveness_subscription_free` before
freeing its client. Callback cancellation and context lifetime follow the generic
subscription rules below.

## Account relay health

`marmot_account_relay_health` follows the [shared relay health
contract](../marmot-uniffi/README.md#account-relay-health), including the condition for each warning, persisted
reachability observations and warning dismissals. It blocks the calling thread for a local read and never dials. It
returns an owned `MarmotAccountRelayHealth`; release the whole result with `marmot_account_relay_health_free`.
`falls_back_to_defaults` on its own says nothing about invitations; the warnings do. Read optional fields only when their matching presence flag is true: `has_fault` / `fault`, `has_checked_at_unix` /
`checked_at_unix`, `has_last_healthy_unix` / `last_healthy_unix`, `has_unhealthy_since_unix` / `unhealthy_since_unix` on
rows; `has_effective_max_event_bytes` / `effective_max_event_bytes`, `has_max_content_length` / `max_content_length`,
and `has_min_pow_difficulty` / `min_pow_difficulty` on each row's inline `capabilities` (`MarmotRelayCapabilitiesSummary`,
whose nullable `name`, `software`, and `version` strings are owned by the root result and released by
`marmot_account_relay_health_free`); `has_observed_value` / `observed_value`, `has_recommended_value` /
`recommended_value`, and `has_dismissed_until_unix` / `dismissed_until_unix` on warnings (alongside
`affected_relays_fingerprint`); and `has_highest_severity` / `highest_severity` and `has_active_highest_severity` /
`active_highest_severity` on the root record. `roles` and `actions` are arrays of their enums with explicit lengths.
`MARMOT_EVENT_RELAY_HEALTH_CHANGED` says to read it again and carries no relays; also read it when the account starts
and when the relay screen opens. For `NoAllowedInboxRelay` and `AllInboxRelaysUnreachable`, remove the broken entries
and add an allowed relay in one `marmot_set_account_inbox_relays` call, since an empty inbox list is rejected. Later
versions append values to `MarmotRelayWarningKind`, `MarmotRelayHealthFault`, `MarmotRelayRepairAction`,
`MarmotRelayRole`, `MarmotRelayHealthState`, and `MarmotRelayNip11Status`: keep a default case.

`marmot_check_account_relays` runs the shared [relay check](../marmot-uniffi/README.md#inbox-checks) across allowed
inbox and NIP-65 relays and writes the account's relay health after it, freed with `marmot_account_relay_health_free`.
It blocks the calling thread for up to about 15 seconds, so keep it off the UI thread. While a check of the account runs
it returns `MARMOT_STATUS_RELAY_CHECK_RUNNING` at once; without a running account worker it fails and dials nothing.
`checking` says a check of that row is running.

`marmot_dismiss_relay_warning` and `marmot_clear_dismissed_relay_warnings` follow the shared [warning
dismissals](../marmot-uniffi/README.md#warning-dismissals) contract. `kind` is a `uint32_t` discriminant matching
`MarmotRelayWarningKind` (out-of-range values return `MARMOT_STATUS_INVALID_ARGUMENT`, and `Critical` warnings return
`MARMOT_STATUS_RELAY_WARNING_NOT_DISMISSIBLE`), and `affected_relays_fingerprint` is the warning's token from
`MarmotAccountRelayWarning`. Both block the calling thread for local cache persistence and write an owned
`MarmotAccountRelayHealth` freed with `marmot_account_relay_health_free`.

`marmot_propose_relay_repair` and `marmot_apply_relay_repair` follow the shared [consent-gated relay
repair](../marmot-uniffi/README.md#consent-gated-relay-repair) contract. `marmot_propose_relay_repair` takes `scope`
as a `uint32_t` discriminant matching `MarmotRelayRepairScope`, runs locally without dialing or signing, and writes an
owned `MarmotRelayRepairProposal` freed with `marmot_relay_repair_proposal_free`. Because `MarmotRelayRepairProposal`
(along with its nested `MarmotRelayRepairTagChange` and `MarmotRelayRepairEntry` records) is also borrowed back on
input by `marmot_apply_relay_repair`, its enum fields and `roles` elements are `uint32_t` discriminants and its
boolean/presence flags are `uint8_t` (nonzero means true); keep the proposal alive for the duration of
`marmot_apply_relay_repair`. `marmot_apply_relay_repair` blocks the calling thread for signing and publication, returns
`MARMOT_STATUS_STALE_RELAY_REPAIR_PROPOSAL` without signing or publishing when local revalidation fails, and writes an
owned `MarmotRelayRepairApplyOutcome` freed with `marmot_relay_repair_apply_outcome_free`. Keep a default case over
`MarmotRelayRepairScope`, `MarmotRelayRepairMode`, `MarmotRelayRepairTagDisposition`, and `MarmotRelayRepairReason`.


## Direct-follow availability

The shared [direct-follow availability contract](../marmot-uniffi/README.md#direct-follow-availability) applies to C.
`marmot_follow_availability_page` returns an owned `MarmotFollowAvailabilityPage`;
`marmot_refresh_follow_availability` and `marmot_follow_availability_status` return an owned
`MarmotFollowAvailabilityRefreshStatus`. Release them with `marmot_follow_availability_page_free` and
`marmot_follow_availability_refresh_status_free`. Page freeing releases every embedded row and optional string.
`marmot_cancel_follow_availability` writes a C boolean through its out-pointer. All four calls block the
calling thread; keep page and status reads off the UI thread.

## What you get

- `libmarmot_c.so` / `libmarmot_c.a` (cdylib + staticlib).
- `include/marmot.h`, generated from the same source as the library.
- C and UniFFI API references under `references/`.
- A pkg-config file (`marmot-c.pc`) in the staged `output/` bundle.

Install cbindgen 0.29.4 and Python 3.11 or later to build the bundle locally:

```sh
./crates/marmot-c/c-bindings.sh
```

Tagged releases (`marmotc-v*`) publish a Linux x86_64 zip (`marmot-c-linux-x86_64-<version>.zip`) with the same
contents plus this README. The packaged references link to the bundled header and to the source revision on
GitHub. In a local build, use the references generated in the source tree to follow Rust source links.

## Binary compatibility

Build clients against the header shipped with the exact native library they load.
Output records have concrete C layouts; this API has no tail-extension or
cross-release layout-compatibility guarantee, and a shared major/minor number does not imply layout compatibility.
Do not swap in a new library under an application compiled against older record layouts. Any additive record field,
union tag or function requires regenerating `marmot.h`, recompiling consumers and shipping the matching library.

See [the changelog](CHANGELOG.md) for record-layout changes and upgrade requirements
for each release.

`MARMOT_STATUS_EVENT_TOO_LARGE` (119) reports the shared [size-refusal error](../marmot-uniffi/README.md#runtime-lifecycle-threads-and-errors).
The last-error string contains only the coarse artifact and size class; C has no structured size-error payload.
For a Welcome, status119 explains the observed attempt, not terminal delivery or proof of no earlier receipt.
Keep native retry work and confirmed state, including when a crash or expired bookkeeping hides earlier exposure.

`MARMOT_STATUS_NO_USABLE_RELAY` (133) reports the shared [no-usable-relay error](../marmot-uniffi/README.md#runtime-lifecycle-threads-and-errors):
none of the group's relays is one MDK may send to, so nothing was sent and a retry fails the same way while the
group's relays stay the same.

`MARMOT_STATUS_REFUSED` (145) reports the shared [coded refusal](../marmot-uniffi/README.md#runtime-lifecycle-threads-and-errors):
`marmot_last_error_message()` is then exactly the code, such as `device_group_busy`, so compare the whole string. The
[shared guide](../marmot-uniffi/API-GUIDE.md) names the codes to act on under the method of the same name.

## Rules of the road

- Every fallible function returns `MarmotStatus` (`MARMOT_STATUS_OK` is
  0); detail text for the calling thread's most recent failure comes from
  `marmot_last_error_message()` (free with `marmot_string_free`).
- Structs returned by pointer are freed ONLY with their matching
  `marmot_*_free`, which deep-frees every field. Never free fields
  individually, never free twice; NULL is always a no-op.
- Input structs and strings are borrowed: the library never frees or
  retains caller memory.
- Values you supply are fixed-width integers, never C enums or `_Bool`:
  booleans are `uint8_t` (nonzero is true) and enums are `uint32_t`
  discriminants — use the generated `MARMOT_*` constants. Out-of-range
  values are rejected with `MARMOT_STATUS_INVALID_ARGUMENT`.
- Required out-pointers are checked and zeroed before the call does any
  work, so an invalid required output pointer cannot cause the operation
  to run. Other failures/timeouts can follow durable intent or external side
  effects; inspect authoritative state before retrying a mutation.
- Calls block unless documented otherwise. Blocking functions may be called from a subscription callback.
- Subscriptions offer blocking `*_next` (`0` timeout = wait forever;
  `MARMOT_STATUS_TIMEOUT` / `MARMOT_STATUS_CLOSED` otherwise) or callback
  registration. Callback item pointers are borrowed and valid only for
  the duration of the call; `user_data` must outlive every possible
  callback invocation (clear/free do not wait for a running callback).
- To end a wake after catch-up, open [the notification event stream](API-GUIDE.md#marmot_subscribe_notification_events)
  before catch-up. Read only with `marmot_notifications_subscription_next_event` and wait for the exact ID from
  `marmot_catch_up_accounts_with_id`. Keep a deadline because incomplete drains can leave the marker unavailable.
- Free every subscription handle before the client that created it, and never free an object while another call uses
  it.

## Using the ABI

```c
#include <stdio.h>

#include <marmot.h>

static void report(const char *what) {
    char *msg = marmot_last_error_message();
    fprintf(stderr, "marmot: %s: %s\n", what, msg ? msg : "(no detail)");
    marmot_string_free(msg);
}

int main(void) {
    MarmotClient *client = NULL;
    MarmotDeployment *deployment = NULL;
    const char *relays[] = {"wss://relay.example.org"};
    if (marmot_deployment_white_noise(&deployment) != MARMOT_STATUS_OK) {
        report("deployment_white_noise");
        return 1;
    }
    MarmotStatus status = marmot_client_new("/path/to/home", relays, 1, deployment, &client);
    marmot_deployment_free(deployment); /* the client keeps its own copy */
    if (status != MARMOT_STATUS_OK) {
        report("client_new");
        return 1;
    }
    if (marmot_client_start(client) != MARMOT_STATUS_OK) {
        report("client_start");
        marmot_client_free(client);
        return 1;
    }
    /* ... */
    if (marmot_client_shutdown_and_close(client) != MARMOT_STATUS_OK) {
        report("client_shutdown_and_close");
        marmot_client_free(client);
        return 1;
    }
    marmot_client_free(client);
    return 0;
}
```

## Integration documentation

- [Shared binding integration guide](../marmot-uniffi/README.md#integration-guide-and-api-reference): runtime
  lifecycle, screen contracts, API selection, localization and upgrade policy.
- [C API guide](API-GUIDE.md): every exported function, including ownership helpers and
  C-only compatibility shims.
- [Shared method guide](../marmot-uniffi/API-GUIDE.md): runtime purposes and recommended alternatives to
  older screen paths.
- [Integration index](../../docs/integration/README.md): a per-release upgrade guide for every release from 0.10.2,
  including C record, enum, error and schema changes.

Read the exact version's header and docs. The `marmot_nip46_*` adapter supports remote
signer login and registration. Arbitrary host signer callbacks and external-signer
onboarding remain UniFFI-only. The host secret-store vtable is a separate interface.
The catalog includes C-only compatibility shims; prefer the
composable runtime options constructor for new integrations.

## Lifecycle and teardown

Before OS suspension/root handoff, use `marmot_client_shutdown_and_close` and observe
its status; `marmot_client_shutdown` alone does not close shared database handles.
Release subscriptions before clients, and never free an object while another call uses it.
`marmot_client_free` waits for runtime worker cleanup on an ordinary host thread, preventing pending database
destructors from racing process exit (since 0.10.3). Run final free off the UI thread. Calls from a Tokio runtime
context retain nonblocking cleanup to avoid deadlock and are not a process-teardown barrier.

## Onboarding relay repair

`MarmotOnboardingFinding` includes typed context, check purpose and outcome,
declared capability, an owned `actions`/`actions_len` array, and optional
`has_observed_revision`/`observed_revision`. Free all nested findings, actions,
and any `created_inbox_list` through `marmot_onboarding_snapshot_free`; do not
free nested fields separately. Use `marmot_begin_onboarding_with_options` with
`MARMOT_ONBOARDING_CREATE_MISSING_INBOX_LIST` (`1`) and/or
`MARMOT_ONBOARDING_PASS_DEVICE_NOTICE_WHEN_NONE_FOUND` (`2`) to opt in to
automatic missing-inbox creation or passing the `SingleDevice` step on complete
`NoneFound` discovery (`marmot_begin_onboarding` passes `0`, and unknown flag
bits return `MARMOT_STATUS_INVALID_ARGUMENT`).
`MARMOT_ONBOARDING_SELECTED_RELAYS_ONLY` (`4`) and the `selected_relays_only`
argument of the identity-creation and login calls (`0` keeps the usual behavior)
keep an account off public indexers. Preview the relays with
`marmot_account_setup_destinations`; see
[keeping an account off public indexers](../marmot-uniffi/README.md#keeping-an-account-off-public-indexers).
See the shared [diagnostic evidence limits](../marmot-uniffi/README.md#interactive-account-onboarding)
before interpreting query success as relay capability or publication evidence.

The historical `SingleDevice` onboarding step is a sign-in chat/history notice,
not a blanket claim that multi-device use is unsupported. Its actions,
acknowledgment calls and publication gate are unchanged. Each
`MarmotOnboardingDevicePackage` ends with `client`, a nullable, peer-controlled app
label that `marmot_onboarding_snapshot_free` releases with the snapshot; render it
only as untrusted text, as the shared notice copy describes. `MultiDeviceUnsupported`
is retained for compatibility and omitted from current findings. Adopt the shared
[notice copy and evidence limits](../marmot-uniffi/README.md#single-device-notice)
in host localization with a published binding artifact. Continue is still an
explicit acknowledgment, not permission to link devices or dismiss sign-in prompts.

For a general or inbox onboarding relay failure, call
`marmot_propose_onboarding_relay_repair` and inspect the optional
`proposal->relay_repair` in the returned snapshot. Its ordered before/after
tags and occurrence changes preserve duplicate entries, direction markers,
unrelated fields, and content. `ManualReview` has no approval action; do not
publish it or treat it as a full reset. Free the snapshot with
`marmot_onboarding_snapshot_free` after presenting the exact diff. Approval
remains a separate revision- and recovery-epoch-bound call.

A step that offers `MARMOT_ONBOARDING_ACTION_REMOVE_UNUSABLE_RELAYS`, including
one that passed, has an approvable preview that removes declared relays the
check showed cannot serve their role. Each removed change's `removal_reason`
says why (retired, or refused with `auth-required` / `payment-required` while
the client could authenticate as the account). It is optional advice; see the
shared [onboarding guide](../marmot-uniffi/README.md#interactive-account-onboarding).

Explicit `marmot_propose_onboarding_relays` selections also return the typed
preview. See the shared [manual-edit preservation and checkpoint compatibility
contract](../marmot-uniffi/README.md#explicit-recovery-and-checkpoint-compatibility).
The C signatures and snapshot ownership rules are unchanged.

C relay-repair previews encode `original_content`, `proposed_content`, every
`fields` element in tags and changes, and each non-NULL `endpoint` as a JSON
string literal. Decode exactly once with a parser that preserves embedded zero
bytes and decoded UTF-8 lengths before displaying or prefilling an editor.
For example, `"a\u0000b"` represents three bytes: `61 00 62`; `""` is an empty
string, distinct from a NULL optional endpoint. Do not use `strlen` on decoded
content or discard control bytes. The encoded C strings contain no embedded
NULs; their snapshot ownership and deep-free rules are unchanged. Swift/Kotlin
records retain ordinary strings and do not use this C-only encoding.

## Runtime construction

`marmot_client_new_with_configuration` takes a `MarmotClientOptions` struct combining relay policy, cursor
persistence, client label, secret store, attachment acquisition mode and device platform; NULL options or zero initialization selects
the same defaults as the Swift/Kotlin `MarmotOptions` (see the
[shared contract](../marmot-uniffi/README.md#runtime-options-and-client-label)). Use the matching header and library
for that struct's layout. `marmot_client_new_with_client_name` is the older label-only constructor.

Every `marmot_client_new*` constructor takes a required `MarmotDeployment` just before `out_client`: the
deployment's recovery relays, discovery indexers, media and image servers, Open Ranking, moderation label namespace,
keychain service and relay event limits. Create one with `marmot_deployment_white_noise` or
`marmot_deployment_neutral`, adjust it with the `marmot_deployment_set_*` functions, construct, then free it with
`marmot_deployment_free`; the client keeps its own copy. A NULL deployment returns `MARMOT_STATUS_NULL_POINTER`
before anything opens. White Noise hosts pass `marmot_deployment_white_noise()`. The
[shared contract](../marmot-uniffi/README.md#deployment) covers what neutral means, the keychain caveat and how
`marmot_deployment_set_relay_event_limits` limits apply. C hosts keep the preset's push-server keys; there is no
setter for them.

For private integration fixtures, `marmot_client_new_with_options` accepts
an explicit loopback relay policy and an optional host secret-store vtable.
Existing constructors keep their public-only policy. Neither permits private or
link-local endpoints.

<a id="experimental-device-group-test-builds"></a>

## Device groups

Every constructor opens with device groups on; see the [shared guidance](../marmot-uniffi/README.md#device-groups).
`marmot_client_new_with_experimental_device_groups` is an alias for `marmot_client_new_with_configuration`,
kept so existing hosts keep linking. Every process that opens the root, a push extension or background worker
included, must use this version or newer; see the [shared guidance](../marmot-uniffi/README.md#device-groups). The ordinary `./crates/marmot-c/c-bindings.sh` build serves every constructor;
there is no separate device-group artifact.

## Attachment handoff leases

`marmot_open_attachment_handoff` writes a private plaintext copy of a retained
attachment for an OS surface that needs a real file and returns its path under a
lease (NULL with `MARMOT_STATUS_OK` when the attachment is not held locally).
A copy the disk cannot hold beyond the reserve returns
`MARMOT_STATUS_STORAGE_FULL`. Call `marmot_release_attachment_handoff` when the
surface is done: it returns `MARMOT_STATUS_OK` for an unknown or already released
lease, `MARMOT_STATUS_INVALID_MEDIA_REFERENCE` for a malformed one, and
`MARMOT_STATUS_IO` when the copy could not be deleted (the lease is kept; retry).
Freeing the record with `marmot_attachment_handoff_free` does not release the
lease. Both calls block, and the open holds the calling thread for the whole copy:
run them off the UI thread. See the
[shared contract](../marmot-uniffi/ATTACHMENT-ACCESS.md#handoff-leases).

## Attachment storage

`marmot_attachment_storage_usage`, `marmot_attachment_storage_by_chat` and
`marmot_largest_retained_attachments` read a Manage storage screen's usage and
largest-first pages; `marmot_remove_chat_attachments` and
`marmot_remove_attachments_older_than` remove in bulk, each removal being an
ordinary Remove. `marmot_attachment_keep_media` and
`marmot_set_attachment_keep_media` read and set the account's "Keep media"
window as `MarmotAttachmentKeepMedia` discriminants; attachments it removes read
`CleanedBySetting`. Page cursors are borrowed from their page: keep the page alive
while passing its `next_cursor`, then free the page. Calls block. See the
[shared contract](../marmot-uniffi/ATTACHMENT-ACCESS.md#manage-storage).

`marmot_attachment_removals(client, account_ref, cursor, limit, out)` reads
durable removal pages for host-owned derivative caches. The cursor is a borrowed
nullable string, not a storage-list handle. Copy `next_cursor` before freeing
the page with `marmot_body_removal_page_free`; it deep-frees the
nested array and strings. Calls block. Follow the shared
[reset and reconciliation contract](../marmot-uniffi/ATTACHMENT-ACCESS.md#derivative-cache-removal-journal)
before persisting cursors.

## Custom reaction artwork

`marmot_reaction_attachment` performs a bounded local lookup using the exact
reaction event ID. It blocks off the UI thread and writes a standalone owned
`MarmotAttachmentEntry`, or NULL with `MARMOT_STATUS_OK` when unavailable. Free
the standalone result with `marmot_attachment_entry_free`; never use that free
for an entry borrowed from a page. Use its original source target with ordinary
attachment acquisition and local reads. See the
[shared reaction contract](../marmot-uniffi/ATTACHMENT-HISTORY.md#reaction-artwork).

## Sticker pack sharing

`marmot_sticker_pack_share_link(account_ref, coordinate)` follows the shared
[sticker sharing contract](../marmot-uniffi/README.md#stickers). It runs synchronously without network I/O and
returns an owned string through its output pointer. Free that string with `marmot_string_free`.

## Emoji set installs

`marmot_install_emoji_set` blocks for the whole install and borrows a host-owned `MarmotEmojiSetInstallControl`.
Create it with `marmot_emoji_set_install_control_new`, pass it to one install, and free it with
`marmot_emoji_set_install_control_free` only after the install has returned and every other call on the handle has
finished. From another thread, `marmot_emoji_set_install_control_cancel` makes the install return
`MARMOT_STATUS_EMOJI_SET_INSTALL_CANCELLED` (too late once the final write has started),
`marmot_emoji_set_install_control_is_cancelled` writes a `uint8_t`, and `marmot_emoji_set_install_control_progress`
fills a caller-provided `MarmotEmojiSetInstallProgress` with plain values that need no free. A NULL control returns
`MARMOT_STATUS_NULL_POINTER`. Pass the `expected_event_id_hex` the user was shown; a different stored version returns
`MARMOT_STATUS_EMOJI_SET_CHANGED`.

## File-backed media upload

`marmot_upload_media_files` and its token-aware twin take borrowed
`MarmotMediaFileUploadRequest` inputs with private regular-file paths instead of
plaintext arrays. See the [shared contract](../marmot-uniffi/README.md#file-backed-media-upload).
`MarmotMediaAttachmentReference.source_epoch_identity` is a nullable local upload
identity. Preserve the returned string when saving and sending a reference;
NULL references remain readable but require a fresh upload before sending. See
the [shared upload provenance contract](../marmot-uniffi/README.md#file-backed-media-upload).
The field changes the reference layout, including records embedding it.
Calls block; run them off the UI thread. Strings and request arrays must remain
valid until return. Create one `MarmotMediaFileTransferControl` per call, query or
cancel it from another thread, and free it only after all calls on the handle
have returned. `marmot_media_file_transfer_control_progress` writes the phase, its
bytes and the attempt to a caller-owned `MarmotMediaFileTransferProgress`, which
holds no memory to free. Results use the existing upload/submission deep-free functions.
No host path is included in published attachment metadata. A source the disk
cannot hold returns `MARMOT_STATUS_STORAGE_FULL` before any upload.
File-backed calls have no fixed worker-response timeout; per-endpoint network
deadlines still apply. Cancellation observed before message admission starts
prevents publication; admission is not interruptible once started.

## Account attachment history

`marmot_account_attachment_history_page` blocks off the UI thread and borrows its query arrays and cursor. Deep-free the result with `marmot_account_attachment_page_read_free`; its cursor and version are borrowed fields and must not be freed separately. Clone a version baseline with `marmot_account_attachment_version_clone` when it must outlive a page. Query flags use `uint8_t`, and arrays are capped at 100 before decoding. See the [shared contract](../marmot-uniffi/ACCOUNT-ATTACHMENT-HISTORY.md).

## Discarding a failed send

`marmot_discard_failed_send(client, account_ref, group_id_hex, message_id_hex, &out)` follows the shared
[contract](../marmot-uniffi/README.md#discarding-a-failed-send) and publishes nothing. Inputs are borrowed; free
`*out` with `marmot_discard_failed_send_result_free`, which also frees its `media_ciphertext_sha256` array.

## Local sends

The [local-send contract](../marmot-uniffi/LOCAL-SENDS.md) (0.10.4) adds token-aware
send/reply/draft/upload calls. C calls block until local acceptance (or upload then
acceptance), rather than relay completion. Free their results with
`marmot_local_send_acceptance_free`, `marmot_media_upload_submission_free`, or
`marmot_local_send_status_free`. The nullable timeline `client_token` is owned by
its row and released by the row's existing deep-free.

`marmot_submit_tagged_text`, `marmot_submit_tagged_reply`,
`marmot_submit_tagged_media`, `marmot_submit_thread_message`,
`marmot_submit_tagged_sticker`, and `marmot_submit_tagged_poll` also return
`MarmotLocalSendAcceptance`. Tag and attachment arrays and sticker reference
strings are borrowed for the call.

Since 0.11.0, `marmot_edit_local_message_with_client_token` provides
durable revisions of pending text or replies. Each revision needs a new edit token;
the C call returns local acceptance and uses the same status and free functions.

## Public event verification

`marmot_verify_public_nostr_event_json` is a stateless public-event check: it requires no client, returns a `uint8_t`
result through a required out-pointer, and returns `MARMOT_STATUS_OK` with zero
for malformed or invalid cryptographic input. Null/invalid UTF-8 pointers are
argument errors. Callers still enforce their author, kind, tag, and JSON-size
policy. See the [shared contract](../marmot-uniffi/README.md#public-nostr-event-verification).

## Host performance stages

`marmot_record_host_performance` accepts 28 shared and nine Linux-specific host
stages in addition to the existing readiness and visibility milestones. Read these
37 stages by their `host_*` operation name in
`MarmotAppPerformanceSnapshot.runtime_operations`. Splash readiness, foreground
readiness and outbound/inbound message visibility remain in `host_splash_ready`,
`host_foreground_local_ready`, `host_outbound_message_visible` and
`host_inbound_message_visible`, respectively. Free snapshots with `marmot_app_performance_snapshot_free`. Stage
boundaries are defined in the [runtime telemetry catalog](../../docs/marmot-architecture/runtime-latency-telemetry.md#boundaries).
See the [diagnostics contract](../marmot-uniffi/README.md#localization-privacy-and-diagnostics).

## Markdown rendering

`MarmotMarkdownInline::Timestamp` carries signed `int64_t` Unix seconds and a
`MarmotMarkdownTimestampStyle`, with no allocated display string. The tag follows
`NostrUri`, preserving existing inline tag values. Style values are `ShortTime`
(`t`), `LongTime` (`T`), `ShortDate` (`d`), `LongDate` (`D`), `ShortDateTime`
(`f`, the parser default), `LongDateTime` (`F`), `CompactDateTime` (`s`),
`CompactDateTimeSeconds` (`S`), and `Relative` (`R`).

Format timestamps at render time using the device locale and time zone. Refresh
labels after locale, time-zone or clock changes and when the app resumes; visible
`Relative` nodes also need updates as time passes. An absolute-time tooltip or
accessibility label is optional. Timestamp payloads require no separate free;
`marmot_markdown_document_free` releases the containing tree. See the
[shared Markdown contract](../marmot-markdown/README.md) for host
rendering guidance and [Binary compatibility](#binary-compatibility) for adopting
the new union tag.

The `Link` and `Autolink` inline tags end with `verdict`, an owned, never-NULL `MarmotMarkdownLinkVerdict *` that
decides what a tap does: `Inert`, `InApp { url }`, or `External { url, display_host, confirmation_reasons,
confirmation_reasons_len }` (`display_host` is NULL only for a `mailto` link without recipients). Open the verdict's `url`, never `dest` or `url` on
the inline, and confirm first when `confirmation_reasons_len` is not zero. The field grows those variants and the
inline union stride, so rebuild against the matching header. The rules are in the shared
[Link safety](../marmot-uniffi/README.md#link-safety) contract.

`MarmotMarkdownBlock` includes a `Details` tag (bounded `<details>` / `<summary>` blocks) whose fields live behind
`MarmotMarkdownDetails`. It was appended without changing existing discriminants or union stride; clients built
against an older header cannot render it.

## Identity references and pseudonyms

`marmot_account_id_hex` and `marmot_normalize_member_ref` accept
`nprofile` and `nostr:nprofile` references (plus hex/`npub`/`marmot://profile/` forms) and discard relay hints.
Duplicate type-0 TLV entries keep the first key. After wrapper
normalization, encoded tokens longer than 1023 UTF-8 bytes are
rejected; a valid 1023-byte token still decodes when wrapped. The app
helper's legacy NIP-21 parser may still accept a colon-suffixed
`nostr:<npub>:` form, but C/UniFFI wrapper normalization rejects it.

`marmot_default_profile_pseudonym` hashes the supplied canonical hex account-id text; decode a scanned
reference first. Passing uppercase hex or an undecoded `npub` silently
produces a different name, not an error. `marmot_random_profile_pseudonym` is a cosmetic
random roll from the same wordlists. Free those strings with
`marmot_string_free` and normalized records with `marmot_member_ref_free`.

## KeyPackage inventory

`marmot_account_key_packages` returns the current KeyPackage winner per
addressable slot plus local-only rows. `marmot_account_key_package_relay_events`
returns observed relay history from the same validated fetch window, including
superseded events. Free that list with
`marmot_account_key_package_relay_event_list_free` and the existing list with
`marmot_account_key_package_list_free`.

`marmot_local_account_key_packages` is the local-first inventory. Call it
immediately, then independently await `marmot_refresh_account_key_packages` and
replace the displayed snapshot. The local read is synchronous SQLCipher I/O on
the calling thread; do not invoke it on a UI or main thread. A retained package
stays `MARMOT_ACCOUNT_KEY_PACKAGE_LOCAL_STATE_RETAINED_PRIVATE_MATERIAL` even
when that exact event is observed; `relay` becomes true while `local_state`
remains retained. On refresh failure, keep the local result.
Free either list with `marmot_account_key_package_inventory_entry_list_free`.
Each entry embeds the existing `MarmotAccountKeyPackage` record plus `MarmotAccountKeyPackageLocalState`.


## Invitation lookup outcomes

`MARMOT_STATUS_OK` from creation or invitation does not mean every account was
selected. Inspect `member_outcomes` (`invite.member_outcomes` for detailed
invitations) using the
[shared lookup and result contract](../marmot-uniffi/README.md#invitation-lookup-outcomes).
Optional C operation fields (`group_id_hex`, `created`, or `summary`) are NULL when
no operation occurred. Free the whole result even when its operation is absent.

`marmot_start_direct_chat` still requires its peer, as does
`marmot_start_direct_chat_with_options`, which takes a borrowed
`MarmotDirectConversationOptions` for the founding disappearing-message
duration. Both and explicit directory
lookups can return `MARMOT_STATUS_MISSING_KEY_PACKAGE` when the lookup found nothing
invitable; the detail ends in `[obsolete_only]` when the recipient must update their
app. `MARMOT_STATUS_DIRECTORY_LOOKUP_INCOMPLETE` means the lookup ran out of time or
relay coverage and nothing is known to be missing; offer retry. Authorization and
other global failures still return error statuses, not partial recipient outcomes.

## Undelivered Welcomes

Use `marmot_pending_welcome_deliveries` for the [shared Welcome delivery contract](../marmot-uniffi/README.md#undelivered-welcomes).
It returns an owned `MarmotPendingWelcomeDeliveryList`; release the whole result with
`marmot_pending_welcome_delivery_list_free`. In records and the `MARMOT_EVENT_WELCOME_DELIVERY_PENDING` payload, read
`size_class` only when `has_size_class` is true; false means Unknown. The event payload layout changes, so
rebuild against the matching header and library. Each list owns its strings; do not free individual fields.

## Invite delivery

Use `marmot_invite_deliveries` for the [shared invite delivery contract](../marmot-uniffi/README.md#invite-delivery);
pass NULL `group_id_hex` for every group. Only invites sent after the device upgraded are listed; an older Welcome
stays visible through `marmot_pending_welcome_deliveries` until its delivery deadline. It returns an owned `MarmotInviteDeliveryList`; release the whole result
with `marmot_invite_delivery_list_free`. `MARMOT_EVENT_INVITE_DELIVERY_CHANGED` embeds the same
`MarmotInviteDelivery`, released with the event. `MarmotInviteDeliveryState` is flattened: read `problem` only when
`has_problem` is true (`Sending`'s latest problem, or `Undeliverable`'s cause), and `cancel_reason` only when `kind`
is `Cancelled`. `RelayAccepted` means a relay stored the Welcome (it met its configured acknowledgement count, one
relay today, and MDK recorded it delivered), not that the recipient received it or joined. The
query is the source of truth; a missed, late or repeated event is harmless. The relay counts mean what the shared
contract says: `refused` relays answered and said no for any reason, `unreachable` relays gave no answer. `Sending`
can briefly show an accepted relay until MDK marks the Welcome delivered.

## Selected chat-list presentation

`marmot_presented_chat_list` and `marmot_presented_chat_list_row` return complete existing row fields
plus MDK-selected title/avatar descriptors. `MarmotPresentedChatRow` also embeds `preview` and `actions`
(0.10.3; this changed its binary layout). The Draft preview owns its text; the parent row/snapshot free releases it.
Message selection refers to the same row's `last_message`. See the
[shared chat-list row contract](../marmot-uniffi/CHAT-LIST-ROWS.md).

`marmot_open_presented_chat_list` returns an attached handle; take its `*_snapshot` once, then use `*_next` for
whole-list replacements. The initial item has sequence zero. A repeated snapshot call returns CLOSED with NULL.
This fallible subscription offers blocking next with timeout and typed storage/preparation errors. It has no callback
pump: hosts drive next on their own worker and decide how to retry errors. Timeouts preserve the refresh obligation.
Free each result with `marmot_presented_chat_list_update_free` and the handle with
`marmot_presented_chat_list_subscription_free`. See the [shared native contract](../marmot-uniffi/README.md#selected-chat-list-presentation)
for version ordering, localization, readiness, and account-switch behavior.

## Chat screens and avatars

Live Chats/Unread/Archived/Left windows and independent account attention follow the
[native handoff contract](../../docs/marmot-architecture/further-context/chat-projections-native.md)
for paging, sequence handling, cancellation, C ownership, and compatibility. Prepared conversation windows (history,
header/capabilities, visible identities, read state and revisioned draft descriptors) follow the
[native conversation contract](../marmot-uniffi/CONVERSATION-WINDOW.md) for opening, paging, cancellation, timeout,
ownership and draft migration.

Avatar screen metadata is mirrored as `MarmotAvatarAsset`; resolved chat/conversation records carry an optional
avatar metadata pointer. Use `marmot_request_avatar_assets` for up to 16 visible
opaque targets, `marmot_request_explicit_avatar_assets` for explicit user taps that bypass automatic fetch policy holds
and persist owner approval, `marmot_read_avatar_assets` for bounded local bytes (at most 16 references / 16 MiB), and
`marmot_clear_avatar_cache` for explicit local removal. Free returned lists with their matching
`marmot_avatar_asset_list_free` / `marmot_avatar_bytes_list_free` functions. A held chat's avatars (a pending
invitation, an ended membership) wait for an explicit tap unless the owner is followed, already in an accepted chat,
previously approved, or hosted on a deployment-trusted origin; a blocked account's avatars never load while blocked.
## Advanced timeline search

`marmot_timeline_messages` takes a borrowed `MarmotTimelineMessageQuery`. See the
[shared search contract](../marmot-uniffi/README.md#advanced-timeline-search) for filters, ordering, and cursors.
Initialize the entire struct with `{0}` before setting fields. The search fields have these C types and defaults:

| Field | C type | Unset or default |
| --- | --- | --- |
| `sender` | `const char *` | `NULL` |
| `has_since`, `since` | `uint8_t`, `uint64_t` | `has_since = 0` |
| `has_until`, `until` | `uint8_t`, `uint64_t` | `has_until = 0` |
| `attachment_type` | `uint32_t` | `0` (Any) |
| `search_wall_clock` | `uint8_t` | `0` (canonical group order) |
| `cursor_group_id` | `const char *` | `NULL` |

These fields are appended after `limit` in the input layout. `sender` and `cursor_group_id`
strings are borrowed for the call, like the other query strings. Nonzero flags are true, including
`has_since` and `has_until` when their corresponding timestamp is zero. Invalid `attachment_type` values
outside `0..=5` return `MARMOT_STATUS_INVALID_ARGUMENT` before querying the runtime.
Free the returned page with `marmot_timeline_page_free`; the library does not free query inputs.

## NIP-46 accounts

Keep one `MarmotNip46Session` per remote-signer account. Local-key accounts use
their normal login path in the same client. C handles wrap the same MDK-owned
session used by Swift and Kotlin, without retained host signer callbacks. See the
[shared session contract](../marmot-uniffi/README.md#nip-46-accounts) for identity,
permission, status, and credential ownership.

NIP-46 sessions use the shared [SOCKS5 routing policy](../marmot-app/README.md#socks5-routing).
Invalid `WN_SOCKS5_*` configuration makes `marmot_nip46_new` fail with
`MARMOT_STATUS_INVALID_ARGUMENT`, without connecting directly. The process policy is frozen at first use;
clearing or correcting the environment afterward does not unblock it.

1. Create an offline handle with `marmot_nip46_new`. Configuration accepts a bunker
   link in `uri`, or a `relays` array with an optional `name` for client pairing.
2. Call `marmot_nip46_review_grants`; display its JSON `version` and `grants`.
   After user consent, pass the exact version and borrowed grant array to
   `marmot_nip46_approve_grants`. Imports, including unversioned descriptors,
   need explicit approval too. Review does not approve. For client-initiated
   pairing, await `marmot_nip46_pairing_offer` on a background worker before
   displaying its credential-bearing URI. It waits for relay subscription
   acknowledgements; `marmot_nip46_uri` alone does not install the listener.
3. Run `marmot_nip46_connect` on a background worker while the pairing UI is
   visible. Bunker links can connect directly. It verifies `get_public_key`
   and adopts policy-checked `switch_relays` results for this signer transport
   only. Messaging relays are unchanged. An unsupported-method error leaves the
   previous signer relays in place; other errors fail connection.
4. After `marmot_nip46_connect` succeeds, call `marmot_nip46_login` off the UI
   thread to create or reopen the external account. Login requires an already-verified
   `Ready` session; otherwise it rejects without connecting, discovering relays, or
   creating an account. It signs real MLS identity proofs and KeyPackages through the signer.
   Supply default messaging relays for lists the account has not published. Set
   `inbox_relays` separately, or pass `NULL, 0` to use the defaults for both lists. Login
   publishes those defaults only for lists that discovery confirms absent. An
   incomplete directory read fails login with a retryable error instead of
   overwriting lists it could not see. Signed lists, including explicit-empty
   declarations, are kept.
5. MDK persists verified signer credentials through the configured secret store.
   On restart, call `marmot_client_start`, then `marmot_nip46_resume` to obtain an
   account handle. Local startup restores credentials before activating workers;
   a missing account-identity proof can require bounded remote signing.
   No descriptor or host callback is needed.
   `marmot_nip46_export` remains an optional encrypted-vault backup. To import one,
   use new/review/approve/connect/register. To switch an existing pairing, pass
   the resumed handle and a fresh connected handle for the same account to
   `marmot_nip46_replace`. Keep both handles live until the call returns.
   Older MDK versions cannot resume a pairing stored in the alternate key slot after replacement.

`MARMOT_STATUS_NIP46_ACCOUNT_BOUND` (143) means another session owns the account.
`MARMOT_STATUS_NIP46_CLIENT_KEY_IN_USE` (144) means the communication key is
already bound. For NIP-46 requests `MARMOT_STATUS_RUNTIME_BUSY` (42) means the
local queue is full. Wait for a request to finish before retrying.

Poll `marmot_nip46_state` for compatibility JSON fields `state`, `detail`, and
`auth_url`, plus typed `last_error`, `request_id`, and `generation`. Existing state
strings remain; `permission_approval`, `listening`, `disconnected`, and `reconnecting` describe
additional lifecycle states.
During login, poll the same session for [login progress and signer activity](API-GUIDE.md#marmot_nip46_state).
Free each JSON string with `marmot_string_free`.
`marmot_nip46_status` returns a typed `MarmotNip46Status` with the full
`MarmotNip46State`/`MarmotNip46Error` vocabulary. Only read `last_error` when
`has_last_error` is true; auth URL and request ID strings are nullable. Release the
whole record with `marmot_nip46_status_free`, never its embedded strings separately.
An approval URL is an intermediate response, not failure or completion. Show
pending work until the final response; let the user review the URL before opening
it. Pass its matching request ID to `marmot_nip46_complete_auth`; this acknowledges
the challenge but does not complete the RPC. `marmot_nip46_cancel_request` cancels
only the named pending request. Stale IDs return `MARMOT_STATUS_INVALID_ARGUMENT`.
RPC requests have a 90-second budget; MDK account setup can time out sooner.

Login/register adoption follows the shared runtime-owned contract: once admitted,
loss of the waiter does not cancel adoption. Pairing is a separate bounded,
caller-cancellable connect call and makes no account changes while unbound. Cancel
and discard abandoned pairing UI; call adoption explicitly only after verification
succeeds. Account signout does not cancel unrelated unbound sessions. Use explicit session cancellation, disconnect, or logout
to interrupt; client shutdown interrupts and settles owned adoption before returning.
An explicit reconnect cannot resume adoption retired by an earlier disconnect.
Rollback does not reset newer-generation transport state or cancel its pending requests.
This does not permit freeing a handle during an active C call.

`marmot_nip46_ping` checks the remote signer; `marmot_nip46_disconnect` interrupts
transport work but permits explicit reconnection. `marmot_nip46_cancel` permanently
interrupts the shared session, including its account signer and other handles,
without removing its persisted credentials or saved export.
`marmot_nip46_free` releases only the C handle. Attached sessions remain owned by
MDK, so freeing a login or resumed handle does not stop account signing or other
handles. An unbound session stops when its final owner drops. Join every borrower
before freeing a handle, and free all handles before their creating client.
MDK account signout removes its owned signer credentials and leaves attached
handles logged out; remove any optional host vault export too.
`marmot_nip46_logout` is direct session revocation, not account signout. Its
five-second courtesy request clears local client keys even without acknowledgement.
If vault deletion fails, signing remains stopped and cleanup can be retried with
logout or `marmot_nip46_remove` after the vault recovers.
After account signout it reports an already logged-out session rather than sending
another remote request. Do not free a handle while calls are in flight. Returned
strings use `marmot_string_free`.

New-account publication retries retain pairing credentials across restart;
a post-commit journal cleanup error does not revoke the ready account.
Completed-account rebinds do not reopen setup, including when adoption fails.
An unavailable signer can still stop the account's worker.

## Linked devices

See the [shared linked-device guidance](../marmot-uniffi/README.md#linked-devices) for invitation decisions,
compatibility and retained-state limits.

`marmot_linked_devices` blocks on the account worker, reads local group state only, and writes an owned
`MarmotLinkedDeviceList`; free it with `marmot_linked_device_list_free`. Each `MarmotLinkedDevice` has its
`slot_id_hex` handle, `is_this_device`, `label`, `client` and `platform` (empty until set), `linked_at`, a
`linked_by_slot_id_hex` that is NULL for the founder, a `MarmotLinkedDeviceStatus` and three setting flags. The list
is empty until this device trusts a device group. Re-read it on `MARMOT_EVENT_LINKED_DEVICES_CHANGED`.
`marmot_rename_linked_device` blocks on the account worker and renames one device by its `slot_id_hex` with one roster
commit; an empty label clears it.

`marmot_device_security_status` blocks on the account worker, reads local state only, and writes an owned
`MarmotDeviceSecurityStatus`; free it with `marmot_device_security_status_free`, which also frees its nullable
`device_group`, the group's `required_app_components` and `devices` arrays, and the `key_package_slots` array. See the
[shared guidance](../marmot-uniffi/README.md#linked-devices) for what each field means.

`marmot_update_linked_device_settings` blocks on the account worker and patches any linked device's settings.
Each `has_<setting>`/`<setting>` pair uses `uint8_t`: zero presence leaves the setting unchanged; nonzero presence
supplies a value, with zero false and nonzero true. No structs or returned allocations are involved. Re-read the
list on `MARMOT_EVENT_LINKED_DEVICES_CHANGED`; see the [shared settings and recovery contract](../marmot-uniffi/README.md#linked-devices).

`MarmotDeviceLinkSnapshot.moves` owns its move views, sibling labels and overridden-slot strings; its existing
`marmot_device_link_snapshot_free` releases them all. `marmot_dismiss_device_group_move_sibling` blocks on the account
worker and returns another owned snapshot. Treat `move_id` as opaque. The status enum appends `MARMOT_LINKED_DEVICE_STATUS_MOVED`.
See the [shared move guidance](../marmot-uniffi/README.md#moving-this-device-to-another-device-group).
`marmot_reset_device_group_for_repair` is the explicit local reset action; free its returned snapshot with
`marmot_device_link_snapshot_free`. Offer it when `MarmotDeviceLinkSnapshot.device_group_stalled` is set (rebuild
against the matching header/library: the field is appended). Follow the [shared reset and admission limits](../marmot-uniffi/README.md#explicit-local-device-group-reset-before-fresh-pairing).
The additive `MarmotUnrecognizedSignIn.previously_linked_here` is qualified local context, and the appended
`other_pq_key` flags a sign-in under another post-quantum key; rebuild against the matching header/library. See [shared sign-in guidance](../marmot-uniffi/README.md#unrecognized-sign-ins).

`marmot_chat_history_imports` blocks on the account worker and writes an owned `MarmotChatHistoryImportList`; free it
with `marmot_chat_history_import_list_free`. Each entry's tagged `state` is `Receiving` or `Imported`. Imported
`MarmotTimelineMessageRecord`s name their source in the nullable `imported_from`. Re-read on
`MARMOT_EVENT_CHAT_HISTORY_IMPORTS_CHANGED`.

When another of the account's devices removes this one, `MARMOT_EVENT_DEVICE_UNLINKED` fires once and the account
stops on this device: `MarmotAccountSummary.unlinked` and `signed_out` stay set, and `marmot_sign_in_account` returns
`MARMOT_STATUS_ACCOUNT_UNLINKED`. `marmot_sign_out_and_wipe` skips leaving its chats and deleting its slot. See the
[shared contract](../marmot-uniffi/README.md#this-device-unlinked).

With a linked device that is not signing out too, `marmot_sign_out_and_wipe` first asks the account's other devices
to take this one out, which can block for about 30 seconds, and leaves them the chats they can.
`MarmotWipeOutcome.groups_left_to_siblings` counts those chats, and `siblings_not_reached` says it could not ask
them in time, so it tried to leave every chat itself, reporting any it could not in `group_leave_failures`; tell the
user. In a chat the account administers with another account, it steps the account down first and can block about
30 seconds more for its removal. See the
[shared contract](../marmot-uniffi/README.md#signing-out-with-linked-devices).

`marmot_key_package_refresh_overdue` blocks on the account worker, reads local state only, and writes whether this
device's device group has held its KeyPackage refresh back for a week. Re-read it on
`MARMOT_EVENT_KEY_PACKAGE_REFRESH_OVERDUE_CHANGED`. See the
[shared contract](../marmot-uniffi/README.md#overdue-keypackage-refresh).

## Unrecognized sign-ins

`marmot_unrecognized_sign_ins` blocks on the account worker, reads local state only, and writes an owned
`MarmotUnrecognizedSignInList`; free it with `marmot_unrecognized_sign_in_list_free`. `marmot_check_sign_ins` checks
the account's slots now, over the network, and writes the list after the check. Each `MarmotUnrecognizedSignIn` has
its `slot_id_hex` handle, `client` (empty when none), `appeared_at`, `last_seen_at`, `before_this_device`,
`signed_in`, a `MarmotUnrecognizedSignInState`, and a `linked_by_slot_id_hex` set only for `LinkedElsewhere`.
`marmot_answer_sign_in` takes a `MarmotSignInResponse` discriminant as `uint32_t`; an out-of-range value is
`MARMOT_STATUS_INVALID_ARGUMENT`. Re-read it on
`MARMOT_EVENT_UNRECOGNIZED_SIGN_INS_CHANGED`. See the [shared contract](../marmot-uniffi/README.md#unrecognized-sign-ins).

`marmot_start_fresh` answers every sign-in from before this device Not now, now and when one is listed later, without
rejecting any, and `marmot_started_fresh` writes whether the device did so and still has no device group; re-read it
on `MARMOT_EVENT_LINKED_DEVICES_CHANGED`.

## Compromise warning

`marmot_compromise_warning` blocks on the account worker, reads local state only, and writes the account's open
compromise warning on this device as an owned `MarmotCompromiseWarningItemList`; free it with
`marmot_compromise_warning_item_list_free`. An empty list means no warning is open. Each `MarmotCompromiseWarningItem`
has its `reason`, the `slot_id_hex` the item names, a `key_package_ref_hex` set only for
`MARMOT_COMPROMISE_WARNING_REASON_FOREIGN_OWN_SLOT_KEY_PACKAGE`, and `occurred_at`. `reason` is a
`MarmotCompromiseWarningReason` discriminant carried as `uint32_t`: later releases add values, so show one the host
does not know as a generic reason. `marmot_dismiss_compromise_warning` closes the warning on this device only. Re-read
it on `MARMOT_EVENT_COMPROMISE_WARNING_CHANGED`. See
the [shared contract](../marmot-uniffi/README.md#compromise-warning).

## Peer key alerts

`marmot_peer_pq_key_alerts` answers from the account's last published state, without a wait for running work, and
writes its peer key alerts as an owned `MarmotPeerPqKeyAlertList`; free it with `marmot_peer_pq_key_alert_list_free`.
The list can miss an alert that running work raised but has not published yet; `marmot_accept_group_invite` checks the
keys itself. Until the opening account publishes its first state, the call waits for it.
`source` is a `MarmotPeerPqKeyAlertSource` discriminant carried as `uint32_t`. While a
`MARMOT_PEER_PQ_KEY_ALERT_SOURCE_WELCOME` alert stands,
`marmot_accept_group_invite` fails with `MARMOT_STATUS_PEER_PQ_KEY_UNCONFIRMED`. `marmot_confirm_peer_pq_key` accepts
the key seen, adding it to the account's pinned keys; `marmot_dismiss_peer_pq_key_alert` hides the alert and keeps the
pins. Re-read on `MARMOT_EVENT_PEER_PQ_KEY_ALERTS_CHANGED`. See the [shared contract](../marmot-uniffi/README.md#peer-key-alerts).

## External ratchet-tree invite consent

`marmot_pending_external_tree_invites` blocks on the account worker, performs no network I/O, and writes an owned `MarmotPendingExternalTreeInviteList`; free it with `marmot_pending_external_tree_invite_list_free`. Each entry carries `external_hosts` (`MarmotExternalTreeInviteHost` with `ascii` and `unicode` strings) and nullable unverified metadata strings (`unverified_group_id_hex`, `unverified_group_name`, `unverified_group_description`). `marmot_accept_external_tree_invite` performs the consent-approved Blossom fetch and returns an owned tagged union `MarmotExternalTreeInviteAcceptOutcome` (`JOINED`, `REJOIN_OFFER_CREATED`, or `ALREADY_PROCESSED`); free it with `marmot_external_tree_invite_accept_outcome_free`. `marmot_decline_external_tree_invite` declines without network I/O or KeyPackage consumption. Re-read on `MARMOT_EVENT_PENDING_EXTERNAL_TREE_INVITES_CHANGED`. See the [shared contract](../marmot-uniffi/README.md#external-ratchet-tree-invite-consent).

## Linking a new device

Read `chat_progress` and `chat_progress_len` on the returned snapshot. For an entry with `on_new_device` set, show the
joining banner while `remaining` is positive. On the approver the count measures Adds still owed. `closed` counts the
approver's chats that take no device of this account, which `total` leaves out; the approver lists them through
`marmot_chats_closed_to_linked_devices`. An empty list means progress is unavailable. Re-read on `MARMOT_EVENT_DEVICE_LINK_CHANGED`.

`marmot_start_device_link`, `marmot_confirm_device_link_match`, `marmot_report_device_link_mismatch` and
`marmot_cancel_device_link` (on the new device), `marmot_link_device`, `marmot_report_device_link_prompt_mismatch` and
`marmot_decline_device_link` (on a device already signed in) and `marmot_device_link_snapshot` each block on the
account worker and write an owned `MarmotDeviceLinkSnapshot`; free it with `marmot_device_link_snapshot_free`.
`new_device` is NULL unless this device asked to be linked. Both
`MarmotNewDeviceLinkState` and each prompt's `MarmotDeviceLinkPromptState` are tagged unions: `Comparing` carries
`code`/`code_len` emoji with screen-reader descriptions, `CannotLink` carries `missing`/`missing_len`,
`UpdateNewDevice`/`UpdateThisDevice` (and the end reason `UpdateOtherDevice`) name the device whose
app must update for post-quantum linking, and `AddedElsewhere` carries both labels. `marmot_link_device` takes the label and two `uint8_t` setting flags. Re-read on
`MARMOT_EVENT_DEVICE_LINK_CHANGED`. See the [shared contract](../marmot-uniffi/README.md#linking-a-new-device).

`marmot_pending_post_link_sender_work` reads whether outbound post-link sender work is still pending or in flight from local state and writes `bool *out`. Computing the answer performs no network round-trip, though a cold read before the account's worker is running starts the worker and activates its relay transport. Keep maintenance resumed while `*out` is true, even after `MarmotLinkChatProgress.remaining` drops to `0` (this value can stay `true` for days while a relay or Blossom server is unreachable, so hosts must cap how long they stay awake for it), and refresh on `MARMOT_EVENT_PENDING_POST_LINK_SENDER_WORK_CHANGED` (when device groups are enabled, fires once each time the worker opens or reconnects and on active/idle transitions; when device groups are disabled, no event is emitted). See the [shared contract](../marmot-uniffi/README.md#linking-a-new-device).

## History may be incomplete notices

`marmot_history_notices` blocks on the account worker, reads local durable state only, and writes an owned
`MarmotHistoryNoticeList`; free it with `marmot_history_notice_list_free`. Each `MarmotHistoryNotice` has an
opaque `notice_id`, a `MarmotHistoryNoticeCause`, a `group_id_hex` that is NULL for an account-wide occurrence,
and `has_parked_at_ms`/`parked_at_ms`. `marmot_dismiss_history_notice` writes `true` when it durably retired
that occurrence and `false` for a stale id; a malformed id returns `MARMOT_STATUS_INVALID_HEX`. Re-read the list
on `MARMOT_EVENT_HISTORY_NOTICES_CHANGED`; a group's own occurrences also set
`MarmotGroupRecoveryStatus.history_may_be_incomplete` and fill its `history_notice_ids` array, released by
`marmot_group_recovery_status_free`. See the
[shared contract](../marmot-uniffi/README.md#history-may-be-incomplete-notices) for when notices appear,
disappear and return.
`marmot_account_recovery_status` writes an owned `MarmotAccountRecoveryStatus`: the groups still catching up
(`catching_up_group_ids_hex`/`catching_up_group_ids_hex_len`), `inbox_catching_up`, and every notice
(`notices`/`notices_len`); free it with `marmot_account_recovery_status_free` and re-read it on
`MARMOT_EVENT_RECOVERY_STATUS_CHANGED`. The recovery runner supplies the catching-up fields.
Current epoch-gap exhaustion emits `MARMOT_HISTORY_NOTICE_CAUSE_EPOCH_GAP`; a rejoin emits one
`MARMOT_HISTORY_NOTICE_CAUSE_BEFORE_REJOIN` per new copy of the group. Other cause labels preserve compatibility:
`MARMOT_HISTORY_NOTICE_CAUSE_UNPROVEN_HISTORY` is no longer emitted, so keep exhaustive switches.
Group changes for a group whose unresolved epoch-gap recovery covers its current local epoch
return `MARMOT_STATUS_GROUP_CATCHING_UP`. Call `marmot_catch_up_group` (with `has_max_wait_ms = 0`
for the default 5 s budget, or a clamped custom `max_wait_ms` up to 30 s) to run one bounded
targeted catch-up for that group's routes and retry the change once if `*out` is
`MARMOT_GROUP_CATCH_UP_OUTCOME_CAUGHT_UP` or `MARMOT_GROUP_CATCH_UP_OUTCOME_NOT_BEHIND`.
Otherwise wait for it to sync, or, once the user accepts that the change may split the group,
call `marmot_acknowledge_group_catching_up` and retry. See the
[shared contract](../marmot-uniffi/README.md#history-may-be-incomplete-notices).
Group changes can return `MARMOT_STATUS_GROUP_COMMIT_UNDELIVERED` when the group's last change
has not reached every group relay; `marmot_group_commit_delivery` reports the owed relays
immediately (free with `marmot_group_commit_delivery_free`), and
`marmot_acknowledge_group_commit_undelivered` lets one change through. See the
[shared contract](../marmot-uniffi/README.md#history-may-be-incomplete-notices) for when the
status is returned.
While the group's last commit from this device has not confirmed, group changes return
`MARMOT_STATUS_GROUP_COMMIT_PENDING`, ahead of the catching-up and undelivered statuses.
`marmot_group_pending_commit` reports the commit, its `Sending` or `Stuck` state and its relays
(free with `marmot_group_pending_commit_free`). See the
[shared contract](../marmot-uniffi/README.md#a-group-change-still-being-sent).
A group change that answered `CompletionUnknown` (or `AcceptedPending`, queued) and that MDK
later gave up is kept for the host: `marmot_group_changes_not_delivered` lists the group's records
(free with `marmot_group_change_not_delivered_list_free`), `MARMOT_GROUP_EVENT_KIND_GROUP_CHANGE_NOT_DELIVERED`
announces a direct one, and `marmot_acknowledge_change_not_delivered` clears one by its
`commit_id_hex`. A record names the change by its group, kind and time only. See the
[shared contract](../marmot-uniffi/README.md#group-changes-that-were-not-applied).

Automatic Unrecoverable rejoin runs inside the account workers; C hosts keep their existing group-state
subscriptions. See the [shared automatic rejoin contract](../../docs/marmot-architecture/invitation-recovery.md#automatic-rejoin-of-an-unrecoverable-copy)
for authorization, history retention and availability requirements.

## Sibling device-group chat healing

`marmot_request_sibling_chat_resync`, `marmot_confirm_sibling_chat_resync`, and `marmot_cancel_sibling_chat_resync`
block on the account worker, validate `group_id_hex` as a variable-length opaque MLS `GroupId`, and write an owned
`MarmotGroupRecoveryStatus` to required `out` (cleared before client work). `marmot_request_sibling_chat_resync`
broadcasts a read-only probe inside the account's trusted device group; `marmot_confirm_sibling_chat_resync` confirms a
pending pre-grant offer (`MARMOT_SIBLING_CHAT_RECOVERY_STATE_AWAITING_GRANT_CONFIRMATION`) after explicit user consent
and signs/sends its grant; `marmot_cancel_sibling_chat_resync` cancels an active episode without discarding the local
chat copy (marking any live grant cancelled while retaining its private keys). `MarmotGroupRecoveryStatus` appends an
embedded nullable `MarmotSiblingChatRecoveryStatus *sibling_recovery` (NULL when no sibling recovery episode exists
for the group), carrying `MarmotSiblingChatRecoveryState state`, `MarmotSiblingChatRecoveryTrigger trigger`,
`uint64_t started_at`, `uint64_t updated_at`, `char **confirmed_missing_own_message_ids` with
`uintptr_t confirmed_missing_own_message_ids_len` (reserved for upgrade compatibility; empty on new episodes),
`bool delivery_unverified`, and `bool requires_admin_resync`. `MarmotSiblingChatRecoveryState` appends
`MARMOT_SIBLING_CHAT_RECOVERY_STATE_AWAITING_GRANT_CONFIRMATION` and `MARMOT_SIBLING_CHAT_RECOVERY_STATE_CANCELLED`
after the existing discriminants so earlier enum values stay unchanged. Release the entire `MarmotGroupRecoveryStatus`
root (including `sibling_recovery` and its message-id array) once with `marmot_group_recovery_status_free`; do not free
`sibling_recovery` directly. Re-read `marmot_group_recovery_status` on `MARMOT_EVENT_GROUP_STATE_UPDATED`. See the
[shared contract](../marmot-uniffi/README.md#sibling-device-group-chat-healing).

## Blocked leaves

When `leave_blocked` is set on `MarmotAppGroupRecord`, `MarmotChatListRow` or `MarmotGroupManagementState`, the
account is the chat's last active admin and the leave cannot finish. While `can_cancel_leave` is true, offer Cancel
and call `marmot_cancel_leave`; it allocates nothing, applies to this device only, and returns
`MARMOT_STATUS_LEAVE_NOT_BLOCKED` in any other state. See the
[shared leave contract](../marmot-uniffi/README.md#linked-devices).

## Group reporting

The C ABI mirrors the [shared reporting operations](../marmot-uniffi/README.md#group-reporting). Pages are capped at
100 and cursors are exclusive. Deep-free returned pages with `marmot_content_report_page_free` or
`marmot_report_dismissal_page_free`; the reported message uses the ordinary timeline record and its free function.

## Turning on account devices

The C ABI mirrors the [shared flow](../marmot-uniffi/README.md#turning-on-account-devices). Call
`marmot_account_devices_activation`, from any member, to show what the group waits on, and offer
`marmot_enable_account_devices` only when its `activation` is `MARMOT_ACCOUNT_DEVICES_ACTIVATION_ELIGIBLE`. The
returned `MarmotAccountDevicesReadiness` also says when this account's own devices hold activation back, and, for an
active admin only, which accounts do; free it with `marmot_account_devices_readiness_free`. A refused activation
returns `MARMOT_STATUS_ACCOUNT_DEVICES_ACTIVATION_REFUSED`; the last-error detail names the group reason.

## Audit v5 recording and delivery

v5 replaces v4 as the audit format. Recording remains opt-in through `MarmotAuditLogSettings`,
and new recordings write only v5 JSONL files. Hosts that record audit logs must configure v5
delivery, or new evidence never leaves the device. Call `marmot_set_audit_otlp_config_v5` with a
dedicated OTLP `/v1/logs` destination and bearer token on every launch, because it is held in
memory only. The returned config redacts the token; free it with `marmot_audit_otlp_config_v5_free`.
Call `marmot_post_audit_log_tracker_update_v5` for a manual pass and free its result with
`marmot_audit_log_tracker_update_result_v5_free`. The result's `v5` member reports accepted,
pending, blocked, and idle counts, and is NULL when no destination is configured. The tracker's
activity triggers use the same in-memory v5 config with their batching and retry policy.
Set `enabled` to false to clear the destination. Loopback requires the explicit
`allow_loopback_dev` flag, while public destinations require HTTPS.

`marmot_audit_delivery_status_v5` returns a `MarmotAuditDeliveryStatusV5List` with one row per
account; free it with `marmot_audit_delivery_status_v5_list_free`, which also frees each row's
nullable `last_failure` and `backlog`. `has_http_status` tells whether the receiver answered. The
fields and the pause/retry semantics match the
[shared description](../marmot-uniffi/README.md#audit-v5-recording-and-delivery).

Local audit retention (maximum age and per-account size budget, shared with the Swift and Kotlin
bindings in [`marmot-uniffi/README.md`](../marmot-uniffi/README.md#audit-v5-recording-and-delivery))
is read with `marmot_audit_log_retention` and replaced with `marmot_set_audit_log_retention`,
which takes a borrowed `MarmotAuditLogRetention` and returns the clamped stored value. Free both
results with `marmot_audit_log_retention_free`.

## Audit source metadata and legacy files

Call `marmot_set_audit_log_source` with a borrowed `MarmotAuditLogSource` at startup, before opening
accounts, to supply the optional system `hardware_model`, `platform` and `app_version` that each new
audit recorder writes into its source row. It is held in memory, so set it on every launch. It
returns the trimmed stored copy; free that with `marmot_audit_log_source_free`. Never pass a device
name, hostname or serial number as the model.

v5 OTLP delivery is the only remote audit path. Historical v4 files are never delivered; they stay
listable and deletable until local retention expires them.

## Backup recovery

See [backup recovery and background conditions](../marmot-uniffi/README.md#backup-recovery-and-background-conditions)
for the shared setup, current-membership restore, background eligibility and secret-handling contract. The C functions
use the same names with the `marmot_` prefix and snake case; Wi-Fi and charging inputs are `uint8_t` booleans.
All operations block according to the usual ABI rules.

`marmot_set_runtime_backup_background_conditions` reports once for the runtime and starts no worker. The
account-shaped function remains a validating compatibility wrapper. `marmot_run_due_backup_pass` blocks through one
current/newly admitted due pass and writes `MarmotBackgroundBackupOutcome` by value; no allocation or free is needed.
`FinishedAttempt` is settlement-attempt completion, not publication success. Use the call off the host UI thread;
if the OS opportunity ends, stopping the worker/runtime from another thread ends the wait with
`MARMOT_STATUS_TRANSPORT_CLOSED`. New exports need the matching generated header/library; existing parameter layouts
are unchanged.

Free recovery-word output with `marmot_recovery_words_free` after clearing displayed and caller-owned copies.
The free erases MDK's returned word buffers before releasing their C allocations. It does not erase host copies
or earlier managed/FFI copies.
Confirmation answers and restore phrases are borrowed inputs. Keep them valid for the call, then clear the host's
buffers; MDK never retains the caller's pointer. Do not print words or entire recovery output records.

`marmot_watch_backup_restore` returns an observer handle. Its snapshot is available once; subsequent `next` calls use
the standard timeout/closed statuses or callback interface. Freeing or clearing this observer never cancels the
operation: call `marmot_cancel_backup_restore` with its exact account-scoped operation token. Snapshot and `next`
outputs are owned and must be freed; callback output is borrowed for the callback's duration. Free status and
availability-list outputs with their matching generated free functions.

`MarmotTimelineMessageRecord.history_import_provenance` is a nullable tagged union. Device and Backup payloads are
embedded allocations released by the timeline record's deep-free; do not free them separately. Preserve the legacy
sibling-only `imported_from` field when supporting older rendering paths. The additional timeline field changes its
layout, including records that embed it.

## ReInit lifecycle and continuity

`MarmotAppGroupRecord` includes `reinitialized: bool` and `MarmotGroupLifecycleState` includes `MARMOT_GROUP_LIFECYCLE_STATE_REINITIALIZED` (changing the C struct layout of `MarmotAppGroupRecord` and embedding types such as `MarmotGroupDetails` and `MarmotGroupInviteDeclineResult`). Hosts treat either flag as terminally unavailable alongside `disbanded`, hiding the composer and disabling group management actions while awaiting a successor join; once an authenticated successor stitches, callers passing a predecessor `group_id_hex` resolve transparently to the live head. Until its successor joins, a reinitialized group's `MarmotAppGroupRecord` also carries `successor_group_id_hex` and `successor_status` (`has_successor_status` set): show the "successor group not received" notice while it is `MARMOT_RE_INIT_SUCCESSOR_STATUS_NOT_RECEIVED`, and offer `marmot_dismiss_reinit_successor_notice`. See the [shared ReInit continuity contract](../marmot-uniffi/README.md#reinit-lineage-and-continuity).

## Push v2 server KEM configuration

See [push v2 server KEM configuration](../marmot-uniffi/README.md#push-v2-server-kem-configuration) for the trust model and validation rules. In C:

- `marmot_push_server_kem_config` and `marmot_set_push_server_kem_public_key` write an owned `MarmotPushServerKemConfig`; free it (including its `server_kem_pk` byte buffer) with `marmot_push_server_kem_config_free`.
- `marmot_upsert_push_registration_v2` takes an optional `(server_kem_pk, server_kem_pk_len)` buffer: pass `(NULL, 0)` when omitting an inline KEM key, or a valid pointer and byte count (non-`1,216` lengths fail closed, and `(NULL, >0)` returns `MARMOT_STATUS_NULL_POINTER`).

## Smoke test and example

`examples/smoke.c` is a worked example covering lifecycle, Markdown
tagged-union walking, offline reads, the error taxonomy, and best-effort
identity creation. `just c-smoke` generates the header and runs the example
against both linkage models (valgrind when available). For a debug build, run
`just c-header` and then `./crates/marmot-c/c-smoke.sh --debug`.

On macOS both build scripts pin release `strip=none`, matching MarmotKit's Apple policy: Rust's
debug-stripping path can emit a misaligned Mach-O string table that Xcode 27
rejects. On Linux/BSD both scripts set release `strip=debuginfo` (stripping residual
`std` DWARF while keeping `.symtab`) and request `--crate-type cdylib,staticlib`
(without `lib`) so thin LTO runs and omits unused dependency `.llvmbc` bitcode from
`libmarmot_c.a`. Revisit the macOS strip pin after a Rust toolchain upgrade incorporating
[rust-lang/rust#158410](https://github.com/rust-lang/rust/pull/158410), and remove it
only after the default optimized shared/static smoke passes without the override.
The C CI workflows run on Linux; the Darwin branch has local smoke
evidence only. Changing `strip` changes Cargo's release-profile fingerprint, so
alternating these scripts with an unpinned `cargo build --release` can rebuild
release dependencies.

On OpenBSD `c-bindings.sh` builds SQLCipher with `OMIT_MEMLOCK` and routes its
`malloc`/`calloc` to `malloc_conceal`/`calloc_conceal`, so a host can run under
`pledge(2)`, which forbids `mlock`. Concealed pages stay out of core dumps and
are wiped on free, but are not pinned in RAM: swap protection follows the
host's swap encryption. Flags already in `LIBSQLITE3_FLAGS` are kept.

## Regenerating the header

Cargo generates the Rust bindings under `OUT_DIR` before compiling `marmot-c`. Building from source needs
Python 3.10 or later and the workspace Rust toolchain, including `rustfmt`. A clean build also compiles
`marmot-uniffi` and the generator for the build machine, even when targeting another platform.
Run `just c-generate` to print the generated source directory. Commit changes to the UniFFI interface,
C policies and `abi.json`, not the generated Rust.
For a wrapper migration, `just c-migration-check <base>` compares the ABI with a Git revision and runs
the ownership tests. See [marmot-c-bindgen](../marmot-c-bindgen/README.md) for the supported types.
The [native runtime](../marmot-ffi-runtime/README.md) manages allocations and subscription tasks.
It is linked into the library. C consumers do not need another package.

To produce the header from those bindings:

```sh
just c-header
```

The generator writes Rust definitions for records, lists and enums. `just c-header`
inlines those generated modules for cbindgen directly on the stable toolchain.
CI builds the header and tests it against the library. On pull requests that
change C declarations, the CI bot links the diff against the tested base commit.
The notice flags declaration changes; it does not judge ABI compatibility. See the
[repository README](../../README.md#build-an-app-on-mdk) for the generated references.
