# marmot-uniffi

MarmotKit: UniFFI bindings for the Marmot app runtime (`marmot-app`), generated as Swift for iOS/macOS and Kotlin for
Android from one Rust API. This README is the entry point for app developers integrating MDK: what MDK owns, which
API to choose, the contracts behind each feature family, and how to build bindings locally. C and other raw-FFI hosts
should also read the [C ABI guide](../marmot-c/README.md), which adds ownership and blocking-call rules.

Read the documentation at the tag matching your binaries; `master` can describe unreleased APIs.

## Contents

- [Integration guide and API reference](#integration-guide-and-api-reference): documentation map, ownership, API
  selection, lifecycle, snapshots, diagnostics and compatibility
- Runtime setup: [runtime options and client label](#runtime-options-and-client-label),
  [device groups](#device-groups), [linked devices](#linked-devices),
  [unrecognized sign-ins](#unrecognized-sign-ins), [compromise warning](#compromise-warning),
  [linking a new device](#linking-a-new-device), [peer key alerts](#peer-key-alerts),
  [external ratchet-tree invite consent](#external-ratchet-tree-invite-consent),
  [exclusive root ownership](#exclusive-root-ownership), [threading model](#threading-model),
  [service endpoint defaults](#service-endpoint-defaults)
- Accounts and identity: [interactive account onboarding](#interactive-account-onboarding),
  [NIP-46 accounts](#nip-46-accounts),
  [identity references and profiles](#identity-references-and-profiles),
  [KeyPackage inventory](#keypackage-inventory), [KeyPackage selection](#keypackage-selection),
  [invitation lookup outcomes](#invitation-lookup-outcomes), [account relay health](#account-relay-health),
  [direct-follow availability](#direct-follow-availability),
  [public Nostr event verification](#public-nostr-event-verification),
  [public event previews](#public-event-previews)
- Screens: [selected chat-list presentation](#selected-chat-list-presentation),
  [bounded chat screens](#bounded-chat-screens),
  [chat-list select all and filtered queries](#chat-list-select-all-and-filtered-queries),
  [prepared conversation windows](#prepared-conversation-windows),
  [advanced timeline search](#advanced-timeline-search), [live timeline updates](#live-timeline-updates),
  [durable avatar access](#durable-avatar-access)
- Messages and moderation: [replies and thread messages](#replies-and-thread-messages),
  [deletion provenance and custom events](#deletion-provenance-and-custom-events),
  [group-system previews](#group-system-previews),
  [device-local membership events](#device-local-membership-events), [members are accounts](#members-are-accounts),
  [a group change still being sent](#a-group-change-still-being-sent),
  [queued sends the group refuses](#queued-sends-the-group-refuses),
  [group changes that were not applied](#group-changes-that-were-not-applied),
  [discarding a failed send](#discarding-a-failed-send), [undelivered Welcomes](#undelivered-welcomes), [invite delivery](#invite-delivery),
  [turning on account devices](#turning-on-account-devices),
  [backup recovery and background conditions](#backup-recovery-and-background-conditions),
  [group reporting](#group-reporting),
  [moderation reports to the operator](#moderation-reports-to-the-operator),
  [stickers](#stickers), [emoji sets](#emoji-sets),
  [history may be incomplete notices](#history-may-be-incomplete-notices),
  [sibling device-group chat healing](#sibling-device-group-chat-healing),
  [ReInit lineage and continuity](#reinit-lineage-and-continuity),
  [Push v2 server KEM configuration](#push-v2-server-kem-configuration)
- Media: [file-backed media upload](#file-backed-media-upload),
  [account attachment history](#account-attachment-history),
  [bounded attachment history](#bounded-attachment-history), [local attachment access](#local-attachment-access)
- Audit logs: [audit v5 recording and delivery](#audit-v5-recording-and-delivery),
  [audit source metadata and legacy files](#audit-source-metadata-and-legacy-files)
- Building and packaging: [building local bindings](#building-local-bindings), [build phases](#build-phases),
  [Kotlin / Android](#kotlin--android), [release profile](#release-profile),
  [Apple privacy resources](#apple-privacy-resources)

## Integration guide and API reference

This is the current integration entry point for Swift/iOS, Swift/macOS and Kotlin/Android.

| Document | Use it for |
| --- | --- |
| [Method guide](API-GUIDE.md) | Purpose and API-selection guidance for every exported constructor, runtime method, object method, free function, and host callback. |
| [Release integration index](../../docs/integration/README.md) | Per-release upgrade guides: required changes, changed defaults, optional adoption, examples and acceptance checks. Read every intervening guide when skipping versions. |
| [Changelog](CHANGELOG.md) | Binding-level changes per release. Unreleased work on `master` is in `changelog.d/`, one file per change. |
| [Distribution](DISTRIBUTION.md) | Exact artifact layout, platform setup, checksums, Apple resources and source/binary pairing. |
| [Native-host tests](NATIVE-HOST-TESTS.md) | Runnable Swift XCTest with a local MockRelay, injected test-only secret storage, delivery assertions, and same-root reopening; corresponding Android configuration. |
| [Chat lists](../../docs/marmot-architecture/further-context/chat-projections-native.md) | Bounded list windows, account attention, navigation and sequence handling. |
| [Chat-list rows](CHAT-LIST-ROWS.md) | Selected previews, per-message expiry handling, live draft updates and row-action availability. |
| [Conversation windows](CONVERSATION-WINDOW.md) | Initial unread/latest positioning, live snapshots, paging, drafts and cancellation. |
| [Durable local sends](LOCAL-SENDS.md) | Early local acceptance and retry by token for text, replies, threads, stickers, and media. Includes draft consumption and pending edits. |
| [Polls](POLLS.md) | Encrypted NIP-88 creation, replacement votes, bounded validation and deterministic timeline results. |
| [Attachment history](ATTACHMENT-HISTORY.md) / [attachment access](ATTACHMENT-ACCESS.md) | Media discovery, local bytes, atomic interactive promotion, genuine outgoing retention, progress, policy and ownership, including [host-managed automatic downloads](ATTACHMENT-ACCESS.md#host-managed-automatic-acquisition-0104) and Android WorkManager migration. |

### What MDK owns and what the host owns

MDK owns account storage, cryptographic state, relay work, durable chat presentation,
message interpretation, read state, drafts, avatar bytes and retained attachment acquisition.
A screen projection is a coherent local view, not a request to fetch every profile or
message individually. Background work updates those projections as new information arrives.

The host owns navigation, localization, accessibility, layout, visible pixel anchors,
image/audio/video decoding, temporary exports, and OS scheduling/notification delivery.
Keep bounded decoded/display caches; do not assume an MDK byte cache is an image decoder
or that starting a runtime grants indefinite background execution on iOS or Android.
A successful send or publication is not proof that another person received or read it.

One runtime can serve several accounts. Each account-device identity has its own encrypted
database; every account-scoped handle/result must stay with the account that created it.
`groupIdHex` identifies opaque MLS group bytes (commonly 16 bytes), not a 32-byte Nostr
routing ID. Use canonical member/account references from MDK. Treat opaque cursor, revision,
asset and stream handles as their documented types, never as parseable persistent identifiers.

### Choose the right level of API

These are recommendations for new chat clients, **not Rust deprecation annotations or
scheduled removals**. Compatibility methods remain callable. Lower-level methods remain
supported for custom clients and non-chat uses; they are not obsolete merely because a
screen API exists. The method reference marks explicit alternatives individually.

| Use case | Recommended starting point | Existing alternative and when to use it |
| --- | --- | --- |
| Runtime construction | `newWithConfiguration` with `MarmotOptions` | `new` with only a deployment; specialized constructors remain compatibility conveniences. Preserve secret store and cursor policy when migrating. |
| Main Chats/Unread/Archived/Left screens | `openChatListWindow` | `presentedChatList` / `openPresentedChatList` for a full selected list; `chatList` / `subscribeChatList` for raw rows and custom filters. Do not filter a loaded page to implement full-account search. |
| One chat row | `presentedChatListRow` | `chatListRow` when raw fields are specifically required. Avoid account-wide reads for one row. |
| Account badges | `subscribeAccountAttention` | `accountUnreadSummary` remains a one-shot lower-level unread query, not a substitute for the prepared attention contract. |
| Conversation screen | `openConversationWindow` | `timelineMessages` / `subscribeTimelineMessages` for a custom timeline; `messages` / `subscribeMessages` for raw stored messages. |
| Reaction details | `messageReactions` for complete effective participants | Window references contain bounded previews only. See [complete reaction details](CONVERSATION-WINDOW.md#complete-reaction-details). |
| Custom reaction artwork | `reactionAttachment` using the reaction's `reactionMessageIdHex`, then ordinary attachment acquisition/local reads | Resolves one reaction's matching encrypted artwork without a group-wide media scan. See [reaction artwork](ATTACHMENT-HISTORY.md#reaction-artwork). |
| Composer | `selectedMessageDraft`, revision-conditional save/clear/attachment reads, file-backed draft attachments (`stageMessageDraftAttachmentFile`, `uploadMessageDraftAttachments`), `sendMessageDraft` | Unconditional `messageDraft` / `saveMessageDraft` / `deleteMessageDraft` for older single-owner flows; new concurrent composers should use revisions. `sendText` and other direct send methods remain supported. |
| Visible avatars | `requestAvatarAssets` then `readAvatarAssets` using screen metadata | `downloadProfileImage` / `downloadGroupBlossomImage` for explicit low-level downloads; new screens should use MDK's durable cache. |
| Media library | `attachmentHistoryPage` / `attachmentHistoryVersion` | `listMedia` is the older accepted-only listing; it omits rejected source slots and lacks the new cursor/version contract. |
| Display received media | `attachmentLocalAssets` then `readAttachmentAsset`, plus transfer observation/controls | `downloadMedia` is a supported one-shot network download returning full transient bytes. It is not a retained-cache read. |
| KeyPackage settings | `localAccountKeyPackages`, then `refreshAccountKeyPackages` | `accountKeyPackages` for the existing network-oriented inventory; `accountKeyPackageRelayEvents` remains useful for observed publication history. |
| Interactive imported-account onboarding | `beginOnboarding` / `beginExternalSignerOnboarding`, workflow snapshots and revision/epoch-aware approvals | `login` / `loginExternalSigner` remain compatible direct flows; they do not implement the interactive repair/notice UI for you. |
| Group administration | Detailed mutation methods where available, plus `groupManagementState` | Shorter mutation methods remain supported; use detailed results when the UI needs operation outcomes. |
| Start a direct chat | `startDirectConversation(accountRef, peerAccountId)` | `existingDirectConversation` is lookup-only. Generic `createGroup` remains supported and retains creator-only founding admins. |
| Decode a Nostr reference token | `decodeReference(reference, context)` for a typed target plus untrusted relay/author/kind hints, with no network I/O | Feature methods parse only their own reference arguments; use `decodeReference` to decode any supported `npub`/`nprofile`/`note`/`nevent`/`naddr`/hex token per context. |

### Start a direct chat

`startDirectConversation` requires its peer and never reports a creator-only success.

Use `startDirectConversation` with a hex or npub peer identity. MDK serializes lookup and creation on the account worker.
It reuses the deterministic local direct-conversation selection, or creates an unnamed group with both accounts as admins
in the founding state and Welcome. Reuse preserves existing roles and sends no admin-policy update.

The returned hex MLS group id confirms canonical local state, not delivery of the Welcome. Observe pending Welcome
deliveries separately. Cancelling the foreign call detaches the wait while admitted creation and retained delivery continue.
Retry after cancellation, response loss, or delayed projection reuses the canonical group, including engine state not yet
projected into the chat list. Concurrent starts for the same account return one local group. Simultaneous starts by different
accounts can produce two groups, each with symmetric founding admins.

MDK has no immutable cross-client DM provenance and does not automatically repair legacy or generic groups based on an
unnamed two-member roster. Those groups retain their authoritative roles. Generic creator-only clients remain interoperable,
but their new groups stay asymmetric until they adopt this operation. A non-admin recipient cannot self-promote.
To found the chat with a disappearing-message duration, such as the user's default, call
`startDirectConversationWithOptions` with `DirectConversationOptionsFfi(disappearingMessageSecs:)`. The duration is part
of the founding state and Welcome; a reused or retried start keeps the existing chat's duration and roles. Do not follow
the start with `updateMessageRetention`, which would overwrite a reused chat's policy.
If the start returns `IncompatibleKeyPackage`, ask the recipient to update their client and publish a compatible
KeyPackage. An unusable recipient inbox route has its own `MissingMemberInboxRoute` result.
See the [method contract](API-GUIDE.md#marmotstart_direct_conversation) and the
[options variant](API-GUIDE.md#marmotstart_direct_conversation_with_options).


### Direct-follow availability

`followAvailabilityPage(accountRef, after, limit)` reads the selected account's direct follows from its encrypted
cache without networking. Pass the returned `nextCursor` as `after` for the next page; `limit` clamps to 1 through
100. Rows use canonical account ids and remain stable in keyset order. Keep synchronous page reads off the UI thread.

`ready` means MDK selected a current compatible KeyPackage that has not reached its MLS `not_after`. It does not prove
that the person installed White Noise or any other client. `unknown` covers absent, stale, incomplete, malformed,
replaced, and expired results. A completed clean, deleted, or obsolete miss is `not_found` for 15 minutes. Each row
carries its check time, expiry, selected publication id when applicable, and network provenance, never KeyPackage
bytes.

Call `refreshFollowAvailability(accountRef)` to check at most 100 follows. MDK runs four target lookups at once, with
a 10-second target deadline, a five-minute overall deadline, and at most two relay fetches per target. Results commit
per target, so pages can show partial progress while the call runs. Concurrent calls share one refresh and completed
refreshes have a 60-second cadence. Poll `followAvailabilityStatus` for aggregate counts and pass its
`operationId` to `cancelFollowAvailability`; a stale or terminal id returns false and cannot cancel a newer
operation. Cancelling keeps committed rows and does not change account scope.

### Feature map

All methods, including less common management/diagnostic operations, are listed in the
[method guide](API-GUIDE.md). These are the responsibilities of the main API families:

| Family | Integration boundary |
| --- | --- |
| Accounts and onboarding | Identity creation/import, setup readiness, local sign-in/out, wipe/export and external signers. Keep local removal, leaving groups, remote publication and wiping credentials distinct; inspect returned cleanup/send outcomes. Interactive onboarding is a persisted approval workflow, not a series of unconditional setters. |
| Directory and profiles | Canonical member-reference parsing, safe names, cached identities, profile/relay refresh and user search. Cached reads and explicit network refresh are separate. Use prepared identity references on chat screens instead of per-row lookups. |
| Groups and administration | Creation, staged/prepared images, invitations, membership/admin changes, retention, archive/leave/disband, recovery, quarantine and maintenance. Use current capabilities; a displayed roster is not authorization. Queued operations and uncertain publication require result-aware UI. "History may be incomplete" notices report parked recovery; see [History may be incomplete notices](#history-may-be-incomplete-notices). |
| Messages, edits, reactions and polls | Send/reply/edit/custom events, reaction changes, encrypted NIP-88 polls, deletion and edit history. Render effective prepared content and viewer reaction/poll state; use raw history only when the feature needs it. Every client must render and answer polls, because peers can send them. |
| Moderation and blocking | Typed reports, individual dismissals, deletion-masked report targets and live block lists. Reports are not deletion evidence; the host designs moderation queue UI from the provided records. |
| Screens, read state and drafts | Prepared bounded lists/conversations, account attention, read markers, manual unread, pins, mutes and revisioned composers. MDK owns persistent projection state; the host owns viewport/layout. |
| Chat-list selection and filters | Select-all ID lists over a whole view and typed filter queries for windows and ID lists. The host keeps checkbox state and revalidates a selection before a bulk action; see [chat-list select all and filtered queries](#chat-list-select-all-and-filtered-queries). |
| Stickers and emoji sets | Sonar-compatible sticker packs and NIP-51 emoji sets: discovery, install, validated asset reads and sticker sends. MDK fetches and validates images; the host renders pickers and asks before any fetch that reveals the user's IP address. See [stickers](#stickers) and [emoji sets](#emoji-sets). |
| Media and avatars | Sending/uploading media is separate from discovery, receiving, retained-byte access and decoding. Use original source slots and current opaque references; preserve rejected attachment positions. |
| Notifications and push | Notification preferences, native registration, bounded wake/catch-up and notification subscriptions. To end a wake early, open [the notification event stream](API-GUIDE.md#notificationssubscriptionnext_event) before catch-up and match its drain marker to the exact ID from `catch_up_accounts_with_id`. Keep a deadline for incomplete drains. The host owns OS tokens, permission prompts, background budgets and notification presentation. |
| Relays and maintenance | Relay safety/classification, account/user relay lists, health, connectivity restoration, KeyPackage rotation and periodic group updates. Loopback development policy is explicit; connectivity recovery is not permission to reset user settings. |
| Diagnostics | Fixed performance milestones/snapshots, consent-gated product events, relay telemetry, audit recording/files/v5 delivery. Keep each configuration and consent boundary explicit; do not dump secrets or DTOs into logs. |

### Runtime lifecycle, threads and errors

1. Install matching generated sources, native libraries and platform resources. Android must
   initialize `MarmotAndroid` before construction; Apple wrappers must carry the privacy resource.
2. Construct with the intended root, relay policy, cursor persistence and secret store. For White
   Noise publications, supply `clientName: "whitenoise"` in every foreground/background runtime.
   A frozen notification-extension cursor must remain frozen when adding options.
3. Use local reads for initial UI where their contracts allow it. Start the runtime for live
   account workers, relay synchronization and acquisition. Local data and send readiness are
   distinct: render a conversation's available history while honoring its composer capabilities.
   If one account worker fails to start, another ready account remains usable. A failed account
   is retried on a later trigger after bounded in-memory backoff; repeated commands during the
   delay report unavailability without reopening it. The runtime's aggregate start/reconcile
   result still reports the partial failure.
4. Keep synchronous storage reads off the UI thread. Async Swift/Kotlin calls may suspend;
   C methods are blocking unless documented otherwise. Host signer/secret-store callbacks may
   run concurrently on worker threads and must be thread-safe. See
   [threading model](#threading-model) for which threads run MDK work.
5. Bind one receive loop to each subscription. On account/view change discard late results from
   the old handle, cancel waiting tasks and release handles. Some handles have explicit `cancel`;
   consult the reference rather than assuming all handles share that method.
6. Before terminal suspension or transfer of root ownership, await `shutdownAndClose()`.
   It closes storage and releases locks even if host references remain. Reads on the closed
   runtime fail; reconstruct a runtime and its handles on foreground. `shutdown()` only stops
   work and does not by itself provide the terminal storage/root-release contract.

`RuntimeBusy` is contention for the exclusive root lease, not an empty account set. Handle
storage/closed/stopping/not-ready errors separately from successful empty results. On a timeout
or task cancellation, a durable mutation may already be queued; refresh authoritative state
before retrying. Do not translate every error into an empty list, restart the entire runtime on
every subscription update, or delete lock/database files to recover ownership.

`EventTooLarge { artifact, sizeClass }` reports a size refusal of one serialized event by every requested relay on
the observed attempt, whether the relay refused it or MDK refused to send it over the relay's
[known limit](#deployment). The artifact is Commit, Welcome, ApplicationMessage or Other; size classes are coarse diagnostic
buckets from under 64 KiB through over 4 MiB, not relay limits. Do not infer this error from generic relay text, a
timeout, or one refusal among mixed outcomes. Frozen native fanouts retain their strong proof: no accepted,
outstanding or ambiguously exposed targets in their retained history, and complete matching typed refusals.

A legacy Welcome's first attempt visible to its coarse bookkeeping can also carry this explanation. A crash before
finish bookkeeping, or expiry of an older attempt record, can hide earlier exposure. Thus a Welcome `EventTooLarge`
does **not** prove that the recipient never received it or that delivery is terminal: keep native retries, pending
work and confirmed state. The error has no frozen-versus-legacy discriminator; hosts must use this limited Welcome
meaning. Once the retained legacy record shows a prior attempt, its cause stays Unknown/generic rather than being
reconstructed. Unknown relay formats remain generic, and direct signed helpers may too. A KeyPackage publish
(`rotate_key_package`, `republish_key_package`, account setup), `block_user`, `unblock_user` and
`sync_sticker_packs` return this error when every relay refused their event for size; a sticker install or uninstall
still succeeds and leaves its list for the next sync. An explicit retry can return this error; a confirmed create/invite instead exposes
the later Welcome failure through its pending query/notice without undoing the Add. No retirement or retry policy
is added.

`NoUsableRelay` reports a group send none of whose relays MDK may send to: MDK refuses each of them before sending
anything, as it refuses a relay at a private-network address. Nothing was sent: a commit rolls back, a message
fails, and MDK retries neither. Retrying fails the same way while the group's relays stay the same, so do not offer
a plain retry. A send that relays refused themselves still fails as `Publish`, and a send waiting for a relay to
come back is not an error: MDK keeps sending it.

`Refused { code }` reports that MDK declined a request and why, such as `device_group_busy` from the
[linked-device calls](#linked-devices). Switch on `code`; it carries no message to show. A code keeps its meaning once
released. The [API guide](API-GUIDE.md) names the codes to act on under each method. Methods can gain codes, so handle
any other as a plain failure.

### Screen snapshots, paging and ownership

Prepared list/conversation updates are complete replacements for their bounded window.
Apply generation/sequence ordering; do not append a replacement as if it were a page delta.
Pass current navigation tokens and preserve the visible row's pixel offset in the host.
The unread/latest anchor chooses content to load; the host still performs scrolling after layout.
Mark messages read when actually visible, not simply because an API returned them.

Legacy `nextUpdate` methods have different delta semantics; never mix them with `next` on the
same handle. Attachment-history cursors/versions have their own restart rules. Recreate opaque
runtime-scoped objects after reconstruction. Swift uses ARC; Kotlin hosts close disposable
UniFFI handles after cancelling/joining consumers. C hosts use only the matching deep-free and
never free handles during concurrent use. Returned plaintext and copies made by host decoders
remain the host's responsibility, including removal of downstream copies after local deletion.

In Swift, cancelling the task that awaits a throwing async call cancels its native future and throws
`CancellationError`, for commands and receives alike. Subscription receives generated without
`throws` cannot report cancellation, so observation tasks use their throwing `nextCancellable()` or
`nextUpdateCancellable()` adapters. Cancellation does not close the subscription. Keep one receive
active per subscription, and cancel and await the old task before starting another. A call that
completed before the cancel took effect returns its result or error instead; after
`CancellationError`, refresh state a cancelled command may have changed. See the
[Swift adapter signatures](API-GUIDE.md#swift-cancellation-adapters).

### Localization, privacy and diagnostics
Native startup investigation can explicitly call `set_startup_diagnostics_enabled(true)` before the first account query, then read `startup_diagnostics_snapshot()` while a call remains unfinished. The snapshot uses independent bounded memory and fixed phases, including key lookup, database-open waiting and migration numbers; it contains no paths, account identifiers or error text. Keep normal builds disabled, bound host serialization separately, and revoke capture with `false` when it is no longer needed. Neither method changes upload consent or database state. See the [method guide](API-GUIDE.md).


`record_host_performance` accepts 28 shared host stages for runtime/UI initialization,
accounts, lists, profiles, timelines, sending/search, media and preferences, plus
nine Linux-specific vault/startup and event-loop stages. `MessageSend` covers host
send task execution, including attachment work. `ConversationSearch` finds
conversations containing matching messages. `MediaApply` installs prepared media
in the UI; this is UI resource application, not network publication.

All stages are readable by their `host_*` operation name in the existing
`AppPerformanceSnapshotFfi.runtime_operations` array, including the Linux stages.
They use the runtime registry's `app_runtime_host_*` OTLP series with the same
started/completed counters, five outcomes, histogram and live gauges. Hosts report
the actual outcome; merely leaving a scope does not establish success. These
completed-duration reports have no live observation, so their live gauges are zero.
Hosts should record every stage they can observe, and only those. Nested stages overlap and
must not be summed. See the [operation definitions](../marmot-observability/src/app_telemetry.rs) and
[metric catalog](../../docs/marmot-architecture/telemetry.md#registered-host-stage-metrics).

Use typed presentation, capability, deletion and group-system fields rather than parsing English
strings or guessing from membership counts. Clients localize fallback labels and system wording.
Preserve unknown variants/provenance as neutral presentation rather than inventing an actor.
Configure consent-gated analytics, audit delivery and relay telemetry deliberately; endpoint URLs
are not credentials. Never log message bodies, asset references, keys, account/group identifiers,
raw DTO stringification or relay URLs as performance labels. Use bounded performance operations
and aggregate snapshots; keep secrets out of diagnostics and host callback errors.

### Relay liveness

`accountRelayLiveness(accountRef)` reads one row per configured relay, keyed by canonical URL.
Root URLs omit the trailing slash; path trailing slashes retain their endpoint identity.
The rows combine the account's cached NIP-65 read/write, inbox, default, and bootstrap lists.
Malformed cached URLs are excluded, as in transport routing; they do not block receive startup or valid retries.
`RelayStatusFfi` has `Unknown`, `Connecting`, `Connected`, and `Offline` variants for host localization.
State comes from that account's pool, including receive/history and WRITE-only publication sockets, not another
account or a separate directory pool. Configured URLs with no observed session are `Unknown`; closed sessions
retain `Offline` and available attempt/error details while configured. Reads never dial or add receive sources.

`subscribeRelayLiveness(accountRef)` returns a `RelayLivenessSubscription` with a one-shot initial `snapshot()`
and complete replacement lists from `next()`. Updates cover socket transitions, account-pool replacement,
and cached relay-list changes without polling. Slow readers may skip intermediate states.
Snapshot production runs on MDK's runtime; cancellation does not consume an update.
`cancel()` wakes pending receives and stops this observer without disconnecting relays.
Release the foreign object separately; Kotlin's generated `close()` destroys its handle.
Runtime shutdown ends receives; read failures propagate through `MarmotKitError`.

`lastAttemptUnix` is a session-local Unix-seconds timestamp, and `lastError` is an optional, bounded SDK
connection-error category rather than raw transport text. A new attempt clears the previous error.
Attempt times require the transport tap. Errors the SDK does not expose, including external cancellation,
remain absent.
The rows are private settings data: do not log them or send their URLs through diagnostics exports.

`reconnectRelay(accountRef, url)` accepts only a relay configured for that account and applies the normal
dial-safety policy. The account must be running. Its worker serializes reconnect with configuration reconciliation;
after dispatch, the dial wait is capped at five seconds. The next observed attempt state may still be `Connecting`;
the watch reports the outcome.
Existing sockets keep their roles and owners. A missing socket gets manual ownership without inherited REQs or
receive routing. Managed account workers release that ownership when the URL leaves the configured union,
even without a liveness observer; other actors keep their subscription, history, and publication ownership.
Removing a URL from only one list does not release it while another configured list still contains it.
Neither `Connected` nor a successful reconnect return proves subscription readiness or message delivery.

### Markdown rendering

Render the typed Markdown tokens on message, timeline and reply-preview records.
`parseMarkdown` returns the same AST for draft previews and custom renderers.
`MarkdownInlineFfi.Timestamp` carries signed `unixSeconds` (Swift `Int64`, Kotlin
`Long`) and a `MarkdownTimestampStyleFfi`, with no formatted text. Timestamp syntax
is `<t:UNIX_SECONDS>` or `<t:UNIX_SECONDS:STYLE>`; the parser resolves an omitted
style to `ShortDateTime`. Invalid timestamp syntax remains literal text.

| Style token | Enum variant | Display |
| --- | --- | --- |
| `t` | `ShortTime` | Time without seconds |
| `T` | `LongTime` | Time including seconds |
| `d` | `ShortDate` | Short date |
| `D` | `LongDate` | Long date |
| `f` (default) | `ShortDateTime` | Long date and time without seconds |
| `F` | `LongDateTime` | Weekday, long date and time without seconds |
| `s` | `CompactDateTime` | Short date and time without seconds |
| `S` | `CompactDateTimeSeconds` | Short date and time including seconds |
| `R` | `Relative` | Time relative to the current clock |

Use native date/time formatters with the device's current locale and timezone at
render time, including its date order and 12/24-hour preference. The parser and
bindings do not own a clock, timezone, formatter or refresh task. Refresh displayed
timestamps when locale, timezone or system clock changes and when the app resumes;
visible `Relative` nodes also need time-driven refresh even if the message tokens
are unchanged. A host may provide a localized absolute-time tooltip or accessibility
description. Keep the timestamp and typed style in display caches rather than
persisting formatted strings. The native renderer is supplied by the host app,
not this crate.

#### Link safety

Every `Link` and `Autolink` carries a `MarkdownLinkVerdictFfi` that decides what a tap does, so every client treats a
hostile link the same way. This covers message text and the Nostr event text a host renders through `parseMarkdown`.
Act on the verdict alone; do not reclassify the destination.

- `Inert`: render the label as plain text with no tap action. Only `http`, `https` and `mailto` open outside the app,
  and only the app's own routes open inside it. `tel:`, `intent:`, `file:`, `smb:`, `afp:`, `javascript:`, `data:`,
  custom schemes, relative paths, private-key references and unparseable web URLs are all inert.
- `InApp { url }`: a `marmot:`, `whitenoise:`, `whitenoise-staging:` or `nostr:` route, or a bare public Nostr entity.
  Navigate without confirmation; any state change behind the route needs its own confirmation screen. Other schemes
  that carry a Nostr reference (`web+nostr:`) are inert.
- `External { url, displayHost, confirmationReasons }`: open `url`, never the source `dest`. It is the destination as
  the WHATWG URL parser serializes it, so the host the user confirms is the host that opens even where platform URL
  parsers disagree. With no reasons, open on tap. Otherwise show a confirmation naming `displayHost` (both `ascii` and
  `unicode` when they differ) and `url`, and open only when the user confirms. For `mailto` the display host is the
  first recipient's domain, and the host reasons below cover every recipient in the address list and in `to`, `cc`
  and `bcc`; a recipient without a parseable domain, or a `mailto://host` authority, makes the link inert.

`confirmationReasons` lists every reason that applies, in this order:

| Reason | When |
| --- | --- |
| `LabelNotUrl` | The visible text is not the URL (below). |
| `LabelHiddenCharacters` | The visible text has bidirectional controls, invisible characters or other control characters. |
| `InternationalizedHost` | A host label is punycode (`xn--`). Every mixed-script host is internationalized. |
| `IpAddressHost` | The host is an IPv4 or IPv6 literal, in any form the URL parser accepts (`0x7f.1` is `127.0.0.1`). |
| `NonPublicHost` | The host is outside MDK's public address set, a single-label name, or a local-only name (`localhost`, `.local`, `.internal`, `home.arpa`). |
| `Userinfo` | The URL has a user name or password before the host. |
| `NonDefaultPort` | The URL names a port other than the scheme's default. |

The visible text is the URL when, trimmed, it parses to exactly `url`, either as written or with the destination's
scheme in front. `[example.com](https://example.com)` and `[HTTPS://Example.com](https://example.com/)` open on tap.
A bare host counts only for that host's root, so `[github.com](https://github.com/someone/repo)` asks.
`www.example.com` does not stand for `example.com`, an explicit `http://` label does not stand for an `https`
destination, and text with whitespace or anything besides text, code and emphasis (an image, mention, timestamp or
math) never counts as the URL. Autolinks show their own destination by construction.

### Compatibility

Generated source, DTOs, enums, errors, headers and native code form one versioned contract.
An additive Rust method, record field or enum case does not imply that an old generated binding
can call or decode a new library: regenerate Swift/Kotlin bindings from the native library you ship
and update both together. For example, older generated sources cannot render the `MarkdownBlockFfi`
`Details` variant (bounded `<details>` / `<summary>` blocks) or record newer host-performance stages.
C record layouts are especially sensitive; C consumers rebuild against the matching header and library.
Database upgrades are separate from source-level API compatibility, and rolling back only the
library can be unsupported.

For exact signatures and source links, see the
[generated references](../../README.md#build-an-app-on-mdk). Every release from
0.10.2 has release notes and a separate integration guide. See the
[release checklist](../../release.md#release-documentation).

## Runtime options and client label

`MarmotOptions` combines `relayPolicy`, `cursorPersistence`, `clientName`, `devicePlatform`, `secretStore` and
`attachmentAcquisitionMode` with the required [`deployment`](#deployment) in `Marmot.newWithConfiguration`.
Every other field is optional in generated Swift/Kotlin: omitted policies mean public-only endpoints and an advancing cursor;
an omitted label stays untagged, omitted storage uses the platform keychain, and an omitted
acquisition mode keeps native automatic acquisition (see
[host-managed acquisition](ATTACHMENT-ACCESS.md#host-managed-automatic-acquisition-0104)).
Existing constructors take the deployment as their last argument and delegate to this
same configuration path. Use the options constructor when combining a label with a
custom relay policy.
C hosts use `marmot_client_new_with_configuration` and a `MarmotClientOptions`
struct; zero initialization selects the same defaults. Use the matching header
and library for that struct's layout.

```swift
let options = MarmotOptions(clientName: "whitenoise", deployment: marmotDeploymentWhiteNoise())
let marmot = try Marmot.newWithConfiguration(
    rootPath: rootPath, relayUrls: relayUrls, options: options
)
```

Host applications opt into public KeyPackage tagging at construction. Existing constructors
remain untagged. `newWithClientName` is the older single-purpose constructor:

```swift
let marmot = try Marmot.newWithClientName(
    rootPath: rootPath,
    relayUrls: relayUrls,
    clientName: "whitenoise",
    cursorPersistence: .advance,
    secretStore: nil,
    deployment: marmotDeploymentWhiteNoise()
)
```

Kotlin exposes `Marmot.newWithClientName` with the same arguments; C exposes
`marmot_client_new_with_client_name`. Rust hosts set
`MarmotAppConfig::with_key_package_client_name(Some("whitenoise".into()))`.
Supply the name on every host runtime construction, including background and
notification-extension entry points (which retain their frozen cursor policy).
Absent, whitespace-only and over-long names (more than 64 bytes of UTF-8 once
trimmed) omit the tag; MDK never truncates one. New initial publications and normal
rotations carry the configured label. Existing events are not republished, and
already-signed pending publications retry with their original tags even if the
configuration changes.

Native construction/default checks: `./crates/marmot-uniffi/options-smoke.sh swift`
and `MDK_KOTLIN_CLASSPATH=<JNA:Android:annotations:coroutines jars>
./crates/marmot-uniffi/options-smoke.sh kotlin`.

For a generated Swift end-to-end test without platform-keychain credentials or public relays, run
`bash crates/marmot-uniffi/native-host-smoke.sh`. See the [native-host recipe](NATIVE-HOST-TESTS.md)
and its checked [XCTest source](tests/native_host_smoke.swift).

### Deployment

Every constructor requires a `MarmotDeploymentFfi`: `MarmotOptions.deployment` has no default, and the other
constructors take it as their last argument. It holds the services a deployment's users rely on: the
recovery-operated relays, discovery indexers, new-group media servers, group- and profile-image servers, Open
Ranking, the moderation label namespace, and the keychain service used when no `secretStore` is given. Start from `marmotDeploymentWhiteNoise()` or `marmotDeploymentNeutral()` and change what
differs. White Noise apps pass `marmotDeploymentWhiteNoise()` in every entry point, including background and
notification-extension runtimes. Never change `keychainService` for an existing install: secrets stored under the old
name are stranded.

Nothing an unset value configures falls back to White Noise's services. With no `newGroupMediaEndpoints`, new groups
carry no encrypted-media component and stay text-only. With no group-image server, setting or fetching an encrypted
group image fails; with no profile-image server, `uploadProfileImage` needs an explicit server. No recovery relays
means every route's history needs all its relays to certify, no discovery indexers means onboarding searches the
discovery relays the host passes plus the account's declared relays, no Open Ranking turns that directory-search tier off, and no moderation label namespace leaves reporting
unconfigured. The neutral keychain service
is `org.marmot-protocol.mdk`.

`relayEventLimits` lists the largest event, in bytes of serialized event JSON, that relays accept when they do not
advertise it; the White Noise preset sets 2 MiB on its two relays. For events over 64 KiB, MDK also reads the
WebSocket message limit a relay's NIP-11 document advertises, and uses the smaller known value. It sends no group
event, Welcome or account-signed event to a relay over that relay's limit. A send that fits none of its relays reaches
none, and a call that returns relay errors then fails with `EventTooLarge`
(see [errors](#runtime-lifecycle-threads-and-errors)); a relay with no known limit gets every event, and
its own size refusal reaches such a call as the same error. A group create or invite whose Welcome fits none of an
invitee's inbox relays fails the same way before anything is created or sent.

`pushServerKems` lists each push server's `marmot-push-v2` key (`0x647a`) as the server publishes it: its Nostr
pubkey, KEM public key and key id, in hex. A key that does not hash to its key id is dropped. A device registered
with a listed server encrypts its token to that key with no `setPushServerKemPublicKey` call; a key set that way wins
(see [push v2](#push-v2-server-kem-configuration)). The White Noise preset lists its staging and production push
servers. A post-quantum group takes push v2 only, so while native push is registered with a server the
device has no key for, the device founds new groups on a classical suite and holds its automatic post-quantum
upgrades, logging the reason `push_v2_server_kem_missing`.

```swift
let options = MarmotOptions(clientName: "whitenoise", deployment: marmotDeploymentWhiteNoise())
let marmot = try Marmot.newWithConfiguration(
    rootPath: rootPath, relayUrls: relayUrls, options: options
)
```

## Exclusive root ownership

Every `Marmot` constructor acquires a nonblocking exclusive lease on
`.marmot-runtime.lock` in `rootPath`. The lease prevents the foreground app and
an independently launched notification service extension from hydrating and
writing the same Marmot state at the same time. The lock is owned by an open
file descriptor, so the kernel releases it if iOS terminates the process; the
lock file itself is stable and must not be deleted.

When another process or runtime owns the root, construction throws the typed
Swift error `MarmotKitError.RuntimeBusy`. An NSE should take its bounded
fallback path, while a foreground app can retry after the current owner exits.
Calling `shutdown()` stops runtime work but intentionally does not release the
lease while the `Marmot` object or one of its runtime handles is still alive.
Await `shutdownAndClose()` before suspension or root handoff; it terminally closes
storage and releases the lease without waiting for every host reference to disappear.
Reconstruct the runtime and its handles for the next foreground session.

Exclude each account directory under `rootPath`, including its `media/` and `handoff/`
folders, from iCloud and Android auto-backup. Attachment files are encrypted with
device-bound keys, so a restored copy cannot be read, and `handoff/` holds plaintext
copies lent to OS surfaces.

## Threading model

MarmotKit runs MDK on a Tokio runtime it owns, not on the threads that call it.

- **Async methods** run their work as a task on that runtime. The Swift task or Kotlin coroutine
  awaiting the call only waits for the task to finish, so awaiting from the main actor or
  `Dispatchers.Main` does not run MDK work on the UI thread. Cancelling a Kotlin coroutine frees
  the call, which aborts the task at its next suspension point. Calls whose work must finish keep
  running regardless, and their docs say so: `shutdownAndClose()`, `removeAccount()`, `signOut()`,
  `signOutAndWipe()`, `signInAccount()`, `login()`, `loginExternalSigner()`,
  `loginRecoveringIncompleteSetup()`, `setAuditLogSettings()`, `nip46Remove()`,
  `releaseAttachmentHandoff()`, `startDirectConversation*`, and Nip46 `approvePermissions()` and
  `logout()`. Cancelling a Swift `Task` awaiting any other throwing call
  does the same and throws `CancellationError`. Swift still waits for the result of those must-finish
  calls, even from a cancelled task, and of non-throwing methods: several subscription receives
  (which have throwing [adapters](API-GUIDE.md#swift-cancellation-adapters)), `relayHealth()`,
  `shutdown()` and `ConversationWindowSubscription.cancel()`.
- **Subscription receives** (`next()`, `nextUpdate()`) are the exception: they wait on the calling
  thread, with the runtime entered, because a receive that ran ahead on the runtime could consume
  an update that a cancelled caller never collects. They only wait and convert; the work that
  produces updates runs on the runtime.
- **Synchronous methods and constructors** run on the calling thread. Some are SQLCipher reads;
  keep them off the UI thread. Constructors enter MarmotKit's runtime, so background tasks they
  start run there too.
- **One runtime per process**, created by the first constructor and shared by every `Marmot`
  object. If it cannot start, construction throws `MarmotKitError.Runtime` rather than falling
  back. It has half as many worker threads as the device has CPUs, at least 2 and at most 4,
  plus Tokio's blocking pool for storage and file work, whose threads start on demand and exit
  when idle. All are named `marmotkit-rt` in crash reports and profilers. `shutdownAndClose()`
  stops MDK's work and releases its files; the idle threads remain for the next `Marmot`.
- **What runs in parallel:** account workers, the relay plane, subscription forwarders, timers
  and the work behind concurrent host calls are separate tasks spread over the worker threads.
  Each account's worker still handles its own commands one at a time, in order, so a slow
  operation delays that account's later worker-routed calls but not other accounts.
- **Host callbacks** (`SecretStore`, `ExternalAccountSignerFfi`) can be invoked from runtime
  threads or the calling thread, possibly concurrently. Implementations must be thread-safe and
  must not wait for the main thread.

The C bindings block the calling thread on a runtime owned by each client; see
[`marmot-c`](../marmot-c/README.md). The [app runtime threading
model](../../docs/marmot-architecture/overview/marmot-app-runtime.md#threading-model) compares
every binding.

## Service endpoint defaults

`marmotkit-endpoints.env` sets the public build-time defaults consumed by Marmot's compiled endpoint config:

- `MARMOT_RELAY_TELEMETRY_OTLP_ENDPOINT`
- `MARMOT_PRODUCT_ANALYTICS_EVENTS_ENDPOINT` (optional full Aptabase events URL; no default)

These are route URLs only. Host apps still supply audit and telemetry bearer tokens and analytics app keys at
runtime. Set any of these environment variables before invoking a build script to override the default for staging
or local testing.

Public profile-image uploads use the deployment's `profileImageEndpoint`
(`https://blossom.primal.net` in White Noise's), or an explicit Blossom server
passed to `uploadProfileImage`. With neither, the upload fails. Peers' avatars
always load from the URL in their own profile.

## NIP-46 accounts

`Marmot.nip46New` returns a `Nip46SessionFfi` shared by Swift, Kotlin, and the C
ABI. MDK owns its transport, request correlation, identity checks, and
account-scoped credential storage. It does not retain a host signer callback.
Local-key accounts and separate remote signers can run in the same runtime.

1. Create an offline session with a bunker link in `uri`, or `relays` and an
   optional `name` for client-initiated pairing.
2. Call `reviewPermissions`, display its version and grants, and pass the exact
   snapshot to `approvePermissions` only after user consent. New sessions and
   imported exports require this review, including old unversioned descriptors.
   Do not approve an expanded permission set automatically. `uri` and `connect`
   refuse unapproved sessions.
3. For client-initiated pairing, await `pairingOffer` before showing its
   credential-bearing URI as a QR code or copy action. It installs the relay
   listener and enters `Listening`; the offline `uri` accessor alone does not.
   Never log either URI. Await `connect` to verify the user's account identity
   (bunker links can connect directly), then call `nip46Login`
   with messaging and bootstrap relays. Login requires an already-verified `Ready`
   session; otherwise it rejects without connecting, discovering relays, or creating
   an account. Login persists the verified communication
   key through the configured secret store and nonsecret metadata in the account
   home. `nip46Register` attaches a restored descriptor to an existing account.
4. On restart, call the ordinary runtime `start`; MDK restores account sessions
   before starting their workers. Restoration reads local credentials; a missing
   account-identity proof can still require bounded remote signing.
   Use `nip46Resume` to obtain the restored handle, not a host-managed signer
   callback or exported client secret. Resume retains the persisted grant snapshot;
   a changed required set needs another explicit review.
5. To switch signers, resume the current session and connect a new one for the
   same user. Call `nip46Replace` with both handles. Until commit the old signer
   stays active. On success discard the retired handle. If another replacement
   won, resume again before asking the user to confirm another switch.
   Older MDK versions cannot resume a pairing stored in the alternate key slot after replacement.

`AccountBound` means the account already has another pairing. `ClientKeyInUse`
means the communication key is already bound. Create a fresh pairing instead of
reusing an export. `Busy` means the local request queue is full. Retry after a
request completes.

`status` returns `Nip46StatusFfi`: typed state, optional `Nip46ErrorFfi`, auth URL,
request ID, and generation. It contains no keys, pairing URI, or request payload.
Poll `stateJson` on the session for [login progress](../../docs/external-signer-accounts.md#nip-46-sessions)
and signer activity. A `Ready` signer does not mean login has finished.
Read status locally. Async `connect` and `ping` use the independently driven
transport; cancelling a pending foreign call cancels its scoped request.
Permission persistence and bounded `logout` run on blocking workers and complete
even when the foreign caller cancels the call. An `Approval` state is an intermediate auth challenge,
not successful completion. Review its URL before opening it; `completeAuth` takes
the matching request ID and acknowledges only that challenge. The RPC still waits
for the signer's final response.

`cancelRequest` affects one matching request; stale IDs return `RequestNotFound`.
`disconnect` interrupts transport work and allows explicit reconnection in a new
generation. `cancel` permanently cancels that session. Neither removes stored
credentials. `export` remains an optional encrypted-vault backup containing secret
communication credentials; never put it in logs or ordinary preferences.
`nip46Remove` detaches the session and removes its account-scoped credentials;
ordinary account sign-out/wipe applies its own lifecycle cleanup. `logout` attempts
a bounded remote courtesy request and erases this session's local communication
key even when the signer is unavailable. It detaches the revoked signer so fresh
pairing can be registered after local erasure succeeds. A vault deletion error
leaves signing stopped; retry `logout` or `nip46Remove` after the vault recovers.
It does not replace MDK account sign-out.

Once `nip46Login`, `nip46Register`, or `nip46Replace` is admitted, cancelling the
foreign call only stops waiting. Runtime-owned adoption continues without rollback
on caller cancellation. Pairing is a separate bounded, caller-cancellable `connect`
call and makes no account changes while unbound. Cancel and discard abandoned pairing
UI; call adoption explicitly only after verification succeeds. Account sign-out does
not cancel unrelated unbound sessions.
Use session `cancel`, `disconnect`, or `logout` to interrupt adoption explicitly.
An explicit reconnect cannot resume adoption retired by an earlier disconnect.
Rollback does not reset newer-generation transport state or cancel its pending requests.
Shutdown interrupts and settles owned adoption before returning.

Failed completed-account Native rebinds restore the prior local callback, grant
record, and activation state while preserving setup readiness. Already-published
KeyPackages are not retracted. Account sign-out cleanup remains explicit. This
does not make legacy host-callback/NIP-55 failed login transactional.
An unavailable signer can still stop the account's worker.

Local-key and arbitrary host callback APIs are unchanged. For C ownership and
blocking-call rules, see [NIP-46 accounts in the C guide](../marmot-c/README.md#nip-46-accounts).
The [shared session contract](../../docs/external-signer-accounts.md#nip-46-sessions)
lists the required permission kinds and storage/recovery behavior.

## Interactive account onboarding

Imported identities can use the durable preflight API instead of `login`:

1. Call `begin_onboarding(nsec, options)` or
   `begin_external_signer_onboarding(public_key, signer, options)`. Supply the
   same `default_relays` (and optional `inbox_relays`) as new-account creation
   and a separate set of trusted `discovery_relays`. Set `selected_relays_only`
   to [keep setup off public indexers](#keeping-an-account-off-public-indexers).
   Two more opt-in flags on
   `OnboardingOptionsFfi` default to `false`: `create_missing_inbox_list` lets
   MDK automatically publish the recommended kind-10050 inbox list after
   complete discovery (including the recommended inbox relay) confirms no
   signed kind-10050 exists, reporting the accepted list in
   `snapshot.created_inbox_list`; `pass_device_notice_when_none_found` lets
   `SingleDevice` pass automatically when complete discovery returns
   `NoneFound`, while still populating `snapshot.single_device_notice`. These
   methods return a persisted account and snapshot before fetching or
   publishing Nostr records.
2. Display the snapshot steps in their returned order (profile, follows, general
   relays, inbox relays, sign-in chat/history notice (`SingleDevice`), KeyPackage). Use step identities,
   not enum discriminants, as positions. Subscribe with `subscribe_onboarding`, read its initial
   `snapshot`, and drive `next` concurrently with `run_onboarding`.
3. Localize the typed status, findings, and actions. A healthy account advances
   automatically until the notice acknowledgment. `NeedsInput` offers a repair or, for profile/follows, an
   explicit `continue_onboarding_without`. Empty follow lists are valid.
4. `propose_onboarding_relay_repair` previews the smallest safe change to a
   general or inbox relay declaration, preserving the original ordered tags,
   duplicate/custom entries, direction markers, and content. NIP-65 read/write
   markers are interpreted case-insensitively; their spelling and trailing
   extension fields remain unchanged in the preview and published event. Show its typed
   before/after diff and repair mode. `ManualReview` cannot be approved; prefill
   a manual editor from the original tags or offer a separately labeled reset.
   A step offers `RemoveUnusableRelays`, even after it passed, when this preview
   is approvable and removes declared relays the check showed cannot serve
   their role. Each `Removed` change's `removal_reason` gives the class for
   localized copy: `Retired`, or `AuthenticationRequired` / `PaymentRequired`
   when the relay refused the account's own authenticated check (local keys
   only; a host or remote signer's failure looks the same, so it never counts).
   Timeouts, unreachable relays and other refusals may pass and are never
   suggested. On a passed step the preview only removes entries and keeps a
   role's last allowed route; on a failing step it may also add a default.
   It is advice: `ready` never depends on it, and declining costs nothing.
   No proposal signs or publishes until explicit approval. The older
   `propose_onboarding_recommended_relays`, `propose_onboarding_relays`,
   `propose_onboarding_profile`, and `propose_onboarding_follows` only prepare
   a proposal. Recommended relays append missing defaults to the observed list,
   preserving every original relay tag, including private-network, `ws://` and `wss://` onion,
   retired, and unparseable entries. Dial policy filters connections, not published
   declarations. Both onion schemes require a Tor transport and are excluded from direct dialing.
   Defaults are deduplicated against raw tags, including unknown roles.
   If every default already has a read-only or unknown role, the general-relay step
   offers explicit editing instead of recommending an append that cannot add a write route.
   Relay findings are advisory once a usable outbox/inbox route is
   confirmed. Proposals require a policy-allowed write route (or inbox route);
   reachability is checked after publication. Explicit relay selections edit known
   endpoint roles, preserving retained tag occurrences and unrelated fields in a
   typed preview, and require every selected endpoint to pass dial policy. Approval
   re-fetches the record and requires every lookup source to complete, unless the
   proposal has `inconclusive` set (below).
   This bounded check cannot rule out newer records on unreachable or unqueried sources.
   A missing discovery result is not global proof of absence: hosts must
   not automatically approve publication for imported identities.

   A general or inbox relay step whose check was inconclusive also offers `EditRelays`
   and, when appending the defaults can change the list, `UseRecommendedRelays`. That
   covers two `RetryableFailure` states: no declared route answered (`NoUsableRoute`
   in the `DeclaredRoute` context), or no record was found while one lookup source
   failed and another answered (`DiscoveryIncomplete` in the `RecordDiscovery`
   context). Only the account's declared relays and the public indexers count as
   answering sources there. The host's discovery relays count only when no indexer
   was searched (explicit discovery relays). The propose methods, including
   `propose_onboarding_relay_repair`, accept those states. A proposal built on any
   inconclusive check, including a `NeedsInput` or `Passed` step that retains
   lookup-source failures, has `inconclusive` set. Before approving one, show an
   explicit at-your-own-risk confirmation: a newer record may sit on a source that did
   not answer, and the declared relays may work for other clients. Its approval goes
   past failed sources, but at least one source that counts must answer, and the
   proposal's record must still be the newest any answering source holds. Otherwise it
   fails with `RecordChanged` or the source failures, as before. When a non-inconclusive
   relay proposal hits a partial lookup failure during approval while an authoritative
   source still confirms its basis is newest, MDK renews the proposal in place with
   `inconclusive` set and a bumped snapshot revision without signing so the host can
   show the confirmation instead of discarding the edit. If publishing an approved
   repair fails because every target definitively refused the event (`RateLimited`,
   `AuthenticationRequired`, `AccessRestricted`, or other non-ambiguous refusals),
   MDK records per-relay refusal findings and offers `CancelRepair` (and `EditRelays`
   on relay steps) alongside `Retry`. Cancelling a relay
   proposal keeps the step's status.
   When initial `KeyPackage` publication fails because the declared write relays
   refused the write, `KeyPackage` surfaces per-relay refusal findings and offers
   `EditRelays` so the host can open the general-relay editor (`OnboardingStep::Relays`)
   and retry once the write relays are updated.
   Profile fields left unset preserve their current values; an
   explicit empty string clears a field. Display the proposed edits, then pass the returned
   snapshot revision to `approve_onboarding_repair`. For an inbox proposal use
   `read_relays` and an empty `write_relays`. `cancel_onboarding_repair` dismisses
   a proposal until approval has been recorded.
5. `retry_onboarding_step` requires an offered `Retry` action; `set_onboarding_discovery_relays`
   retries with explicitly chosen discovery sources without changing existing
   published declarations (when `create_missing_inbox_list` is enabled, a
   complete empty lookup can trigger automatic inbox creation).
   After process restart, read `onboarding_snapshot`, register the external
   signer again if applicable, and run/resume or retry the indicated step.
6. Enter the normal app only when `snapshot.ready` is true. Normal worker
   commands reject unfinished onboarding; the workflow alone can publish its
   initial KeyPackage. `account_setup_readiness` stays `Initializing` until the
   interactive workflow is complete.

Findings carry typed `context`, `purpose`, `outcome`, `declared_capability`,
`actions`, and `observed_revision` alongside `issue` and `endpoint`. Render
each finding separately, even when endpoints match. Use its actions as the
authoritative subset applicable to that finding; an empty list offers no
finding-specific action. The step's `actions` remain the full set, including
single-device consent and KeyPackage setup actions outside relay diagnostics.
`InspectionCompleted` with `DirectoryQuery` success records only a successful
directory inspection, not relay write support or event publication. Timeouts,
incomplete discovery, and unreachable queries leave the outcome unknown.
Retained findings keep their original observed revision and step `checked_at`;
interpret revisions only within the snapshot's account and recovery epoch.
Observations outside relay diagnostics may have unknown context/purpose/outcome
and no finding actions. Legacy checkpoints also have no observed revision;
rechecking supplies a fresh revision without upgrading retained evidence.

### Explicit recovery and checkpoint compatibility

When `begin_*_onboarding` or cancellation returns `OnboardingActionUnavailable`,
query `onboarding_recovery_required(account_ref)`. A true result means an
unreadable/unsupported checkpoint, an exhausted revision counter, or an
interrupted recovery needs attention. Invalidate the old UI attempt and obtain
the user's acknowledgment of latest-only evidence retention, then call
`recover_onboarding(account_ref, true)`. It supports local and external-signer
accounts and does not wait for the signer or publish any repair.

Recovery durably records the exact opaque active/cancelled bytes in the private
`onboarding-recovery.json` before replacing their gates. It preserves identity,
credentials, setup journals/context and unrelated account data, signs out,
reaps the worker and establishes a random 256-bit approval epoch. Unknown
counters are never interpreted as zero within their old epoch. A later explicit
begin starts with fresh checks and no inherited proposal, approval, or signed
repair. The new epoch is returned by recovery and included in future snapshots;
use the epoch-aware approval and device-acknowledgment methods described below.

An interrupted recovery remains gated and resumes through retry or reconcile;
dropping its caller cannot detach a removed worker. The latest recovery journal
is readable through `AccountHome::account_onboarding_recovery`; an unreadable
previous recovery journal is retained as opaque evidence there. A subsequent
explicit recovery may replace older evidence. Keep any evidence needing longer
retention outside this latest-only workflow before acknowledging recovery.

Ordinary checkpoints start at version 3, with supported version 1/2 upgrades.
Version 3 is a semantic barrier: old version 2 code rejects approved cancellation
and cannot safely restart it. Recovery checkpoints use version 4 because a
version 3 reader cannot validate epoch-scoped approvals. Completed recovery
leaves a version 4 cancellation tombstone even before a new begin, so older
readers fail closed. Preparing an additive relay proposal upgrades its checkpoint
to version 5, with or without a recovery epoch. This prevents older readers from
resuming an approved, unsigned proposal as a destructive replacement. Preparing
an exact lossless relay repair upgrades the checkpoint to version 6, preserving
that version through approval, signing and completion. Version 3/4/5 readers
reject it rather than discard the typed preview and publish replacement tags.
Explicit relay edits return the same typed before/after preview. Retained
endpoint roles keep their original tag occurrences, order and extension fields,
even when selected with equivalent URL spelling; unrelated tags and content remain unchanged. An unchanged selection returns
`ManualReview` without an approval action. These manual previews use checkpoint
version 7 because version 6 readers can only revalidate automatic minimal repairs.
In-flight automatic missing-inbox creation uses checkpoint version 8 so earlier
readers cannot discard persisted signed bytes or bypass pre-send freshness checks.
No binding signature changes are required. Downgrading once any of these formats
is used is unsupported; use a build that supports
the checkpoint version. Do not relabel versions or delete checkpoints to
force a downgrade. Restore/upgrade to a supporting build, or explicitly recover
unsupported evidence with this API.

### Single-device notice

The historical `SingleDevice` step pauses before initial KeyPackage publication
by default. When `OnboardingOptionsFfi.pass_device_notice_when_none_found` is
enabled and complete discovery returns `NoneFound`, the step passes
automatically while keeping `snapshot.single_device_notice` populated so hosts
can still display the notice; incomplete discovery, malformed packages, or
`OtherInstallationPossible` still pause for explicit acknowledgment.
It explains what signing in alone restores, rather than declaring all multi-device
use unsupported. Suggested localized copy:

**Chats on this device**

> Signing in alone does not restore your existing chats or messages. If you use another
> device, keep its app and data until you've checked your chats here.

The snapshot's `single_device_notice` adds advisory evidence. For
`OtherInstallationPossible`, explain: "Other sign-in records were found. They may
belong to another installation or an earlier one." For `Unknown`: "Other sign-ins
could not be checked." `NoneFound` needs no extra warning and does not prove there
are no other installations. Reinstallation or cleared local state can produce the
same evidence; do not claim to have identified a physical device or a particular app.

Each `other_packages` entry may carry `client`, the app name the record's publisher
wrote in its `client` tag (for example "Example Chat"). Hosts can use it to explain
the most likely source, such as "We found messaging keys from Example Chat and
another app", which reads less like a warning to stop for someone moving from that
app. Phrase it as what the records say, not as a verified fact: the label is
peer-controlled public data that any signer can set to any value. Render it only
as plain, untrusted text, never as markup or a link, and never use it for trust,
identity, deduplication, or security decisions. Keep it out of logs, telemetry and
analytics. MDK reads only the first value of the first `client` tag (never the
NIP-89 handler address that may follow), removes control, bidirectional and
invisible formatting characters, collapses whitespace, keeps at most 64 whole
grapheme clusters and 1024 bytes, and returns `None` when the tag is missing or
nothing visible remains.
Several entries can share a label; checkpoints saved before this field existed
report `None`.

`MultiDeviceUnsupported` remains a legacy issue value for checkpoint and binding
compatibility; current checks and resumed projections omit it. Render the notice
from its step, DTO and actions instead of using that historical identifier as a
capability claim. Existing apps need to adopt the updated localization against a
published, immutable binding artifact; the MDK update cannot replace installed UI
strings. Discovery, consent and publication policy stay in MDK.

Linking starts once setup is complete: until then `start_device_link` fails with
`OnboardingRequired`. So do not add a working Link action to this notice, and do
not promise automatic chat/history restoration.
Acknowledging it does not approve a sign-in, link devices, or replace sign-in and
code-comparison prompts.

Offer **Cancel** and **Continue** (the existing `ContinueAnyway` action). For Cancel, invalidate the current UI
attempt first, then await `cancel_onboarding(account_ref)` before any new
`begin_*_onboarding`. Cancellation is legal at every interactive step, including
an approved but unconfirmed repair and a ready checkpoint that the host has not
yet opened with Open Chats. Success signs the identity out, reaps its worker,
delivers a terminal non-ready snapshot, and closes that subscription. It retains
local data, credentials, setup journals, and the latest cancellation checkpoint,
including its signed publication evidence. A subsequent cancellation replaces
`onboarding-cancelled.json` even if the earlier publication is still uncertain.
This is a latest-only retention limit, not proof of remote reconciliation.
Previously written content-addressed archives are left untouched; new
cancellations do not create them. It does not delete, replace, or prove non-publication of
events that may already be on relays. A later explicit interactive begin starts
a new attempt with the supplied options and no old proposal, approval, or
signed repair; observing a previously published record is not replay permission.
Legacy `login` remains available and does not consume archived onboarding
choices. Reconcile, runtime start, signer attachment, and connectivity
restoration are not explicit sign-in. If the call returns
`AccountWorkerResponseTimedOut`, the pending fence remains and the host should
retry the same cancel; dropping the waiter does not abort cleanup. Do not treat
`ready` as an Open Chats command — the host still owns that transition.

For Continue, call `acknowledge_onboarding_single_device(account_ref, snapshot.revision)`.
If `snapshot.recovery_epoch` is present, use
`acknowledge_onboarding_single_device_in_epoch(account_ref, snapshot.revision, epoch)`
and `approve_onboarding_repair_in_epoch(account_ref, snapshot.revision, epoch)`
for approvals. Pass the epoch from the same displayed snapshot. The original
revision-only methods reject recovered attempts, even when the number matches.
MDK rejects a stale revision, persists the acknowledgment, and resumes setup.
The acknowledgment survives KeyPackage publication failure, task interruption,
and restart. It also survives the automatic recheck of reachability older than
five minutes: discovery runs again, and the notice returns only when it shows
another slot, a slot newly carrying a usable package, a new finding, or a less
complete result. Explicitly retrying an earlier prerequisite or `SingleDevice`,
changing discovery sources, approving another repair, or signing in again after
signing out a completed account invalidates it and requires a fresh notice.
Retries preserve optional steps the user skipped unless that skipped step is the
explicit retry target. Older checkpoints refresh their derived retry hints on
read, and package records without a `usable` field default to `false`.

Detection reads verified kind-30443 records through the validated relay routes
without starting an account worker. It compares the newest record per slot with
the local stable slot and durably owned private packages, including retained
rotation material. `other_packages` retains signed foreign-slot evidence even
when the payload is malformed or expired. `usable` describes package validity;
the reference and expiration are optional when validation cannot extract them.
The publication timestamp comes from the verified event. No recency cutoff
excludes a foreign slot:
republication retains the original event timestamp, so it is not last-active time.
No public device identifier is introduced, and continuing never deletes another
installation's packages.

`discovery_complete` describes only the bounded queries to the selected sources;
it is false for failed, malformed, future-dated, or potentially truncated results.
Positive evidence can accompany incomplete discovery. `Unknown` means discovery
was inconclusive; `NoneFound` means none were found on those sources. Neither is
an assurance that multi-device use is safe. Both still require the general notice.
Completed pre-notice checkpoints remain ready; incomplete checkpoints acquire
the notice before KeyPackage publication when upgraded.

### Snapshots, discovery and relay checks

Snapshots are complete states, not deltas. A slow subscriber may miss
intermediate states but receives the latest persisted state. Interrupting an
async check can leave a step `Checking`; `run_onboarding` resumes it. Once a repair is approved,
a retry resumes that repair before other checks. It cannot be cancelled as if
nothing had been published: a relay may already have accepted it. Signed bytes
are retained before the first send and replayed unchanged on retry.

Discovery reads require a completed relay query. Failed/partial empty discovery
is distinct from absence and never offers automatic replacement. A valid record
from a partially successful lookup may pass while retaining `DiscoveryIncomplete`
and source failures in its findings; a passed step is not necessarily warning-free.
Off-filter records are ignored. Single-device discovery remains incomplete if
any selected source fails, even when another source returns an empty result. Fresh signed
records remain available for inspection even when their contents are malformed;
a newer malformed record does not silently fall back to an older valid one.
Repairs re-fetch the source before signing and reject a changed record. Nostr
has no conditional replace operation, so simultaneous edits after this check
remain subject to its normal replaceable-event ordering.

Relay checks include syntax, local safety/retirement policy, read/write roles,
and bounded queries through the relevant routes. Inbox queries filter for the
account's recipient tag and use an isolated account-bound signer. They retain no
inbox payloads. Read permission and KeyPackage publication are checked separately;
these checks do not guarantee future availability or every relay's acceptance of
future third-party inbox messages. Incomplete workflows recheck reachability
older than five minutes. Completed onboarding is retained and reruns when a
signed-out account enters the identity-only flow again.

### Adoption and legacy accounts

The existing `login` and generated-account APIs remain compatible. Apps must
adopt the identity-only APIs and screen to enable this experience. Legacy
accounts without an onboarding checkpoint are not retroactively blocked. Active
legacy accounts and accounts with unfinished legacy setup are not silently
enrolled: finish or resume their existing setup first. Signed-out legacy accounts
without pending setup can explicitly opt in. Completed checkpoints defer to normal
setup/recovery readiness. Corrupt or newer-version checkpoints gate only their own
account; they must be restored or opened with a compatible runtime, not silently
discarded because they may contain approved publication intent. C
consumers have equivalent methods and subscriptions, except the external-signer
entry points, which have no C callback interface yet.

## Identity references and profiles

New generated identities publish kind `10002`, kind `10050`, and kind `0` to
their account relays and send separate best-effort copies to the built-in public
directory indexers. Later relay-list and profile edits through MarmotKit do the
same. The indexers are never inserted into the advertised relay lists or used
for KeyPackages, contact lists, or messaging. Acknowledgement from an account
relay establishes setup success; indexer copies are scheduled after bootstrap
confirmation, before initial KeyPackage publication, and an outage is reported
only as an aggregate warning. Shutdown or account removal cancels pending copies.
Existing identities are not automatically republished to the indexers and need a
client-initiated backfill of their current lists and profile.

### Keeping an account off public indexers

By default, setup asks the deployment's public indexers for an existing
identity's relay lists and profile, and copies new ones to them. To let a user
avoid that before the first request leaves the device:

1. Call `account_setup_destinations(account_ref, declared_relays,
   selected_relays, selected_relays_only)`. Pass no `account_ref` for a new
   account. For one that exists, pass it: a resumed setup uses the relays its
   first call saved and those of a repair awaiting approval or publication, so
   the preview adds them. The call contacts nothing. It returns each relay setup
   may contact, marked `declared` (the account's relay lists will name it),
   `selected` (you chose it for lookup or first publication) and
   `public_indexer`. One relay can have several roles. A relay that is only
   `public_indexer` disappears when you pass `true`; one the user also declared
   or selected stays, because it is still contacted.
2. Pass the user's choice as `selected_relays_only` to `create_identity`,
   `create_identity_with_profile`, `create_identity_with_initial_profile`,
   `login`, `login_recovering_incomplete_setup`, `login_external_signer` or
   `nip46_login`, or in `OnboardingOptionsFfi`.

MDK saves the choice with the account before setup contacts a relay. It holds
through retries, restarts, resumed setup, later relay-list and profile edits, and
relay repair. A later call that leaves the argument at `false` does not lift it:
only `set_account_selected_relays_only(account_ref, false)` does, and
`account_selected_relays_only` reads it. An existing account keeps the choice even
when the call that made it fails. Removing the account, or a failed setup
that rolls a new account back, removes the choice too, so pass it again on the
next attempt.

On each interactive onboarding lookup or repair, MDK leaves the deployment's
public indexers out of a restricted account's saved `discovery_relays`. If
none remain, MDK uses the saved `default_relays`. Relays named by the account
or explicitly chosen with `set_onboarding_discovery_relays` stay in use even
when they also serve as public indexers. Changing the restriction preserves
completed steps and pending repairs.

A restricted lookup asks fewer places, so it never replaces a list it did not
find. A signing `login` and the signer logins fail when the named relays do not
serve the lists: with `DirectoryLookupIncomplete` when a relay did not finish
answering, or a `Runtime` error naming the missing lists when all did. An `npub` login that only tracks an
identity publishes nothing and succeeds. Interactive onboarding shows its normal repair proposal and waits for
approval, even with `create_missing_inbox_list`. Publishing or rotating a
KeyPackage while this device has no copy of the lists also fails with the
missing-lists error, without asking the app's own relays or publishing them as
the account's lists. Offer the user another discovery
relay, or `set_account_selected_relays_only(account_ref, false)` and a retry,
before they approve a new list.

What the choice does not do:

- Every relay contacted still sees the device's IP address (unless a proxy hides
  it), the time, the public key being looked up or published, and the published
  events. Anyone can copy a public event to an indexer.
- Setup still contacts the relays named by an imported account's own published
  relay lists. The preview cannot list them, because nobody knows them before the
  first lookup.
- It covers this account's own lists and profile on this device. Finding other
  people's KeyPackages and opening public event previews can still ask the
  indexers, and a linked device keeps its own choice.
- It withdraws nothing already published. A lookup or copy already under way when
  you set it may finish, and a `login` or identity-creation call already running
  keeps the relay-list choice it started with, though it starts no new indexer
  copy.

`accountIdHex` / `normalizeMemberRef` accept `nprofile` and
`nostr:nprofile` mentions and QR scans in addition to hex, `npub`,
`nostr:npub`, and `marmot://profile/` links. Relay hints inside an
nprofile are discarded and never used for routing or directory mutation.
Duplicate type-0 TLV entries keep the first key. After FFI wrapper
normalization, the nprofile fallback rejects encoded tokens longer than
1023 UTF-8 bytes (the locked Bech32/Bech32m ceiling); a valid 1023-byte
token still decodes when wrapped in `nostr:` or `marmot://profile/...`.
The app helper strips one lowercase `nostr:` prefix itself; profile-link
and whitespace normalization belong to FFI. The app helper's legacy NIP-21
parser may still accept a colon-suffixed `nostr:<npub>:` form before the
fallback runs; FFI normalization rejects that form.

Decode a scanned reference first, then pass the canonical lowercase hex account id to
`defaultProfilePseudonym` so the shared text-hash seed is preserved. Passing uppercase hex
or an undecoded `npub` silently produces a different name, not an error. `randomProfilePseudonym`
replaces client-owned random-roll wordlists; it is cosmetic, may collide, and does not create
an account.

`userProfile` returns the cached kind:0 projection. `about` from a fetched
profile keeps normalized LF line breaks; `name`, `displayName`, `picture`,
`banner`, `nip05`, and `lud16` stay single-line. Tab and other controls are
removed on ingest. `publishUserProfile` caches the submitted local value
without reparsing it, so a same-instance publish/read does not show incoming
sanitization. Read another account through `refreshProfile`, then
`userProfile` or `cachedIdentityProjections`. A bio already stored without
line breaks stays until a newer event replaces it.

## KeyPackage inventory

`accountKeyPackages` lists the current KeyPackage winner per addressable slot
plus local-only rows. `accountKeyPackageRelayEvents` is the additive observed
history for that same fetch window: current and superseded kind-30443 events,
with `isCurrent` set only among those observed valid events. Hosts can pass a
superseded `eventIdHex` and its `sourceRelays` to the existing delete API.
This does not change the Published-list filter (`relay == true`).

`localAccountKeyPackages` is the local-first inventory: render it immediately.
It is a synchronous SQLCipher read on the calling thread; do not invoke it on a
UI or main thread. `refreshAccountKeyPackages` is the explicit network merge;
replace the displayed snapshot with its result. On refresh failure or
cancellation, keep the local result. Both return
`AccountKeyPackageInventoryEntryFfi` (`record` plus `localState`). Existing
`AccountKeyPackageFfi` is unchanged. `localState` and `record.relay` are the
authoritative display distinctions; empty event IDs and `publishedAt` are not
publication proof. A retained package stays `RetainedPrivateMaterial` even when
that exact event is observed; `record.relay` becomes true while `localState`
remains retained. Empty bootstrap relays remain network-enabled. After a
mutation, re-read the local inventory instead of applying an out-of-order
refresh.

## KeyPackage selection

Creating a group or inviting adds every device of each recipient account, and the group shows the account as one
member with its `deviceCount`. MDK reads the account's KeyPackages and KeyPackage deletion requests from relays, then
adds every valid, compatible package published in the last 30 days, at most 20 per account; with none that recent, it
adds the single best valid one. Each publication slot (`d` tag) contributes at most one package: the slot's newest
publication supersedes older ones even when it is invalid or deleted, so an older package never comes back. A package
a deletion request covers, by slot address or by event id, is skipped. Packages not marked last-resort rank first,
then the most recently published, then the lower KeyPackageRef. Packages sharing a leaf signature key (one device
publishing in several slots) count once. The `client` tag never affects selection; it is only a publication label
(see [runtime options](#runtime-options-and-client-label)).

Directory lookup (including `wn-cli key-package`) returns the best package of the same selection. Composition prewarm
checks existence from a batched read. Create and invite read each account on its own, because a read bounded across
accounts cannot prove that it saw every slot. If that read fails, valid, compatible packages from the batch remain
usable; previously cached packages are never substituted. Prewarm has no proposed group configuration, so it does not
guarantee capability compatibility; creation and invitation check the actual group's requirements.

## Invitation lookup outcomes

Group creation returns `GroupCreationResultFfi` with an optional `groupIdHex`;
detailed creation returns `DetailedGroupCreationResultFfi` with an optional `created` row.
Invites return `InviteMembersResultFfi` with an optional `summary`. Detailed invites
return `GroupInviteResultFfi`, whose `invite` contains that result alongside refreshed
details and management state. Other detailed mutations keep `GroupMutationResultFfi`.

Inspect `memberOutcomes` even when an operation is present. Each canonical account
appears once, in request order. `selected` means its fresh KeyPackages were eligible,
not that the recipient joined or received a Welcome. `selectedDeviceCount` counts
devices, not accounts. Unavailable accounts do not prevent eligible accounts from
being included. A nonempty roster with no eligible account returns no operation and
does not mutate a group. An empty creation roster creates a creator-only group;
an empty invitation remains an error.

Invalid input, authorization, lifecycle and storage failures remain errors. Native
membership-edit refusals, including an invitation that adds no device, are not
converted to successful partial results.

`CreatedGroupMemberReportUnavailable` identifies a legacy prepared-image upload that
already created a group but lacks its original member report. Use the error's
`groupIdHex` to open the existing group. Do not create a replacement group or present
current directory results as the original creation outcome.

Direct-chat creation remains atomic. A peer that cannot resolve produces an error:

- `MissingKeyPackage { account, reason }`: the lookup completed and found nothing
  invitable. `reason` is `NotFound`, or `ObsoleteOnly` when the recipient has only
  outdated KeyPackages and must update their app.
- `DirectoryLookupIncomplete { account }`: the lookup for `account` ran out of time
  or relay coverage, so nothing is known to be missing. Offer retry.
  `fetch_latest_key_package_for_account_id` and relay-list lookups report the same
  outcome.
- `MissingMemberInboxRoute { account }`: the recipient has no usable inbox relay.

## Account relay health

`account_relay_health(account_ref)` reports what MDK already holds about the account's published inbox (kind 10050) and
NIP-65 (kind 10002) relay lists: the cached lists, the relay policy that `classify_relay_endpoints` exposes, persisted
reachability observations and warning dismissals from `app-cache.sqlite3`, and any in-flight check state. It never
dials or waits on a relay. A sender on another install sends an invitation (Welcome) to the relays of the published
inbox list; an MDK sender finds no route when that list is empty or the policy allows none of it, and never falls back
to defaults. This device's inbox route is the entries of the list the policy allows, or the configured defaults when it
allows none. A sender on this same install (another local account, or this account linking a new device) resolves the
route through the same fallback to the defaults and may still get through. The answer describes the route MDK builds
from the held lists: a running device takes a changed route at its next routing refresh, so a warning that clears says
the lists are fixed, not yet that this device listens on them. Without a check it says nothing about whether an allowed
relay is up or serves invitations; `liveness` is only the connection state.

`AccountRelayHealthFfi` holds:

- `inbox_list`: `Published` when MDK holds an inbox list, possibly an empty one, or `Unknown` when it holds none.
  `Unknown` covers both "not loaded yet" (a fresh start, an empty cache) and "never published": MDK keeps no record that
  a read found none, so it cannot tell them apart, and raises no inbox-list warning for it.
- `rows`: one `RelayHealthRowFfi` per relay the inbox and NIP-65 lists name, ordered by `url`. `url` is the canonical
  URL that `account_relay_liveness` rows use; an entry that does not parse appears as published. `roles` lists `Inbox`,
  `Write` (NIP-65 write or unmarked) and `Read` (NIP-65 read or unmarked), in that order. `state` is `NotAllowed` (the
  policy refuses it; this device never dials it), `Unchecked` (allowed, and no check established anything), or one of
  the check states below. `fault` says why for `NotAllowed` (`Retired`, `Invalid` or `Unsafe`: plaintext, a private
  address, localhost or onion), `Failing` and `Suspected`, and is `None` otherwise. `liveness` is the row's
  `account_relay_liveness` status. `checked_at_unix` is when the check that decided `state` asked the relay, `checking`
  says a check of it is running, `last_healthy_unix` is when it last answered cleanly (`Healthy`),
  `unhealthy_since_unix` is when its current continuous non-healthy streak started, `consecutive_failures` is the
  number of consecutive failed checks in that streak (persisted across restarts), and `capabilities`
  (`RelayCapabilitiesSummaryFfi`) projects cached NIP-11 metadata and effective event/PoW limits locally without
  dialing: `nip11_status` (`RelayNip11StatusFfi`: `Unknown`, `Available`, `Unavailable`, `Malformed`),
  `effective_max_event_bytes` (minimum of deployment override, `max_message_length - 10`, `max_content_length`, and
  fresh runtime-learned `TooLarge` refusal), `max_content_length`, `min_pow_difficulty` (maximum of NIP-11
  `min_pow_difficulty` and fresh runtime-learned `pow:` refusal), `auth_required`, `payment_required`,
  `restricted_writes`, `supports_negentropy`, and sanitized optional display strings `name`, `software`, and `version`.
  Render `name`, `software`, and `version` as static plain text only (never Markdown, HTML, or auto-linked URLs) and
  keep the canonical relay `url` as the primary title.
- `warnings`, ordered from the most severe; `highest_severity`, the highest severity across all warnings (`None` without
  warnings); and `active_highest_severity`, the highest severity among non-dismissed warnings (`None` when no active
  warnings remain).
- `falls_back_to_defaults`: no inbox relay MDK holds is allowed, so the inbox route MDK builds is the configured
  defaults. It is also true while `inbox_list` is `Unknown`, when the real list may name those same relays, so on its
  own it says nothing about invitations; the warnings do.

Each warning has a `kind`, a `severity`, the `relays` it is about (row URLs), the `actions` that would fix it, optional
`observed_value` and `recommended_value` metrics in matching units (so hosts render MDK's exact thresholds without
hardcoding them), `dismissed` (whether a non-expired dismissal matches the warning), `affected_relays_fingerprint`
(opaque token identifying the warning's affected relay set, passed back to `dismiss_relay_warning`), and
`dismissed_until_unix` (Unix timestamp when an active snooze expires, `None` when not dismissed). Inbox-list kinds need
`inbox_list == Published`; NIP-65 and total-count kinds apply whenever matching rows exist; "allowed" means the policy
allows it, counting each canonical URL once:

| Kind | Severity | Condition | `relays` | `actions` | Metrics (`observed` / `recommended`) |
| --- | --- | --- | --- | --- | --- |
| `InboxListEmpty` | `Critical` | The published inbox list names no relay: an invitation sent through it has nowhere to go | none | `AddInboxRelay` | none |
| `NoAllowedInboxRelay` | `Critical` | It names relays and each is not allowed or `Failing`: this device never listens on a refused one, and each failing one refused to serve this account's inbox when checked | every entry | `RemoveInboxRelay`, `AddInboxRelay` | none |
| `AllInboxRelaysUnreachable` | `Critical` | Every allowed, non-failing inbox relay has been persistently unreachable or timing out for at least 12 hours across at least 2 corroborated failed checks (including mixed lists with refused or failing entries; suppresses lower-severity inbox warnings) | the unreachable entries | `RemoveInboxRelay`, `AddInboxRelay` | shortest unhealthy seconds / `43200` |
| `InboxRelaysNotAllowed` | `Warning` | Some inbox entries are not allowed, beside at least one usable inbox relay | the entries not allowed | `RemoveInboxRelay` | none |
| `InboxRelayFailing` | `Warning` | Some inbox entries are `Failing`, beside at least one usable inbox relay: each refused to serve this account's inbox when checked | the failing entries | `RemoveInboxRelay` | none |
| `InboxRelayUnreachable` | `Warning` | Some inbox entries have been persistently unreachable or timing out for at least 12 hours across at least 2 corroborated failed checks, beside at least one other usable inbox relay | the unreachable entries | `RemoveInboxRelay` | max unhealthy seconds / `43200` |
| `InboxRelayRestrictsSenders` | `Warning` | Allowed inbox relays advertise NIP-11 `auth_required`, `payment_required`, or `restricted_writes`, beside at least one usable inbox relay | restricted inbox entries | `RemoveInboxRelay` | none |
| `RelayEventLimitTooSmall` | `Warning` (Inbox < 128 KiB, NIP-65-only < 64 KiB) / `Notice` (Inbox < 512 KiB) | Allowed account relays have `effective_max_event_bytes` below their role's framing-adjusted floor (`threshold - 10` so advertised 64 KiB / 128 KiB / 512 KiB `max_message_length` values pass): Inbox `< 128 KiB - 10` (`Warning`) or `128 KiB - 10..512 KiB - 10` (`Notice`), NIP-65-only `< 64 KiB - 10` (`Warning` only); emitted separately per severity tier (at most one `Warning` and one `Notice`); never emitted when unknown | matching account relays | `RemoveInboxRelay` and/or `RemoveNip65Relay` (dual-role relays include `RemoveNip65Relay` only below the 64 KiB NIP-65 floor) | smallest limit bytes / `131072` (`Warning` when any Inbox relay is affected), `65536` (`Warning` when only NIP-65-only relays are affected), or `524288` (Inbox `Notice`) |
| `SingleInboxRelay` | `Notice` | Exactly one inbox entry is usable (allowed, not `Failing`, and not persistently unreachable): an invitation sent through the list reaches this device at most there | that relay | `AddInboxRelay` | `1` / `2` |
| `TooManyInboxRelays` | `Notice` (> 4) / `Warning` (> 10) | The published inbox list names more allowed relays than recommended (MDK truncates inbox checks and fanout at 16) | allowed inbox entries | `TrimInboxRelays` | allowed inbox count / `4` |
| `TooManyRelays` | `Notice` (> 8) / `Warning` (> 16) | Combined inbox and NIP-65 lists name more distinct relays than recommended | every row | `TrimRelays` | total count / `8` |
| `Nip65RelayUnreachable` | `Warning` | One or more NIP-65-only relays (not also in the inbox list) have been persistently unreachable or timing out for at least 12 hours across at least 2 corroborated failed checks | the unreachable NIP-65 entries | `RemoveNip65Relay` | max unhealthy seconds / `43200` |
| `Nip65RelaysNotAllowed` | `Warning` | The NIP-65 list names relays refused by policy | the refused NIP-65 entries | `RemoveNip65Relay` | none |
| `RelayRequiresHighPow` | `Warning` (> 22 bits) / `Notice` (16..=22 bits) | Allowed account relays require NIP-13 PoW above 22 bits (`Warning`) or in 16..=22 bits (`Notice`); emitted separately per severity tier when both buckets match | matching account relays | `RemoveInboxRelay` and/or `RemoveNip65Relay` (by role) | highest required bits / `22` (`Warning`) or `15` (`Notice`) |

`Unchecked` and transiently `Suspected` entries (< 12 hours or < 2 failed checks) count as usable: only a refusal a
check established takes an entry out for `NoAllowedInboxRelay`, and persistent unreachability (>= 12 hours and >= 2
corroborated failed checks) takes an entry out of the usable set (so 1 healthy + 1 persistently unreachable inbox relay
also emits `SingleInboxRelay`, and all remaining allowed inbox relays persistently unreachable emits
`AllInboxRelaysUnreachable`). The `Critical` inbox kinds are about senders that use the published list; a sender on this
same install (another local account, or this account linking a new device) resolves the route through the same fallback
to the defaults and may still get through. Severity is for presentation: for example a non-dismissible banner for
`Critical`, a dismissible one for `Warning` and a settings badge for `Notice`. Actions name what the user would change;
MDK never edits, removes or republishes a list on its own. For `NoAllowedInboxRelay` and `AllInboxRelaysUnreachable`,
make `RemoveInboxRelay` and `AddInboxRelay` one `set_account_inbox_relays` call: removing every entry first would save
an empty inbox list, which that call rejects.

### Warning dismissals

`dismiss_relay_warning(account_ref, kind, affected_relays_fingerprint)` snoozes the matching non-`Critical` warning of
`kind` for 14 days in the account's encrypted `app-cache.sqlite3`, keyed by `(warning_kind,
affected_relays_fingerprint)` and the warning's severity, and returns the updated `AccountRelayHealthFfi`. Attempting to
dismiss a `Critical` warning (`InboxListEmpty`, `NoAllowedInboxRelay`, `AllInboxRelaysUnreachable`) fails with
`MarmotKitError.RelayWarningNotDismissible`. If `affected_relays_fingerprint` does not match the currently active
warning of `kind`, the call is a no-op and returns the current health. A matching dismissal sets `dismissed = true`,
populates `dismissed_until_unix`, and lowers `active_highest_severity` while leaving `highest_severity` unchanged.
Dismissals auto-clear when the snooze window expires, when severity escalates (for example `Notice` to `Warning`), or
when the warning's affected relay set changes. `clear_dismissed_relay_warnings(account_ref)` clears all stored
dismissals for the account and returns the updated `AccountRelayHealthFfi`. Both calls survive caller cancellation
(`survives_cancellation`, mdk#3670) and emit `RelayHealthChanged` when the announced health changes.

### Consent-gated relay repair

`propose_relay_repair(account_ref, scope)` computes a `RelayRepairProposalFfi` purely from locally held kind `10050`
(inbox) and kind `10002` (NIP-65) lists, dial policy, persisted relay health checks, cached NIP-11 capabilities
(flagging framing-adjusted `< 128 KiB` inbox and `< 64 KiB` NIP-65 event limits, inbox sender restrictions, and
`> 22`-bit PoW, ranking `< 512 KiB` inbox headroom and moderate-PoW entries first during excess trims, and filtering
replacement defaults by the same per-role capability rules), and deployment defaults. It performs zero network I/O and never signs or publishes, so remote or host signers (NIP-46, Amber) are
never prompted while previewing. `scope` selects `All`, `InboxOnly`, or `Nip65Only`. The returned `mode` is `Applicable` (ready to confirm),
`NoChanges` (held lists already match the recommended plan), or `ManualReview` (for example when fewer than two
repair-eligible inbox relays would remain, when a held event was truncated or has malformed relay tags, or when a
future-dated event blocks monotonic replacement). Modifying the inbox list always requires at least two repair-eligible
inbox relays; `Nip65Only` never blocks on inbox count. Proposals preserve non-relay tags and original event `content`
losslessly and carry staleness guards (`base_inbox_event_id`, `base_nip65_event_id`, `base_inbox_created_at`,
`base_nip65_created_at`) plus `inbox_changes`, `nip65_changes`, and summary lists (`adding`, `removing`, `retaining`).

`apply_relay_repair(account_ref, proposal)` revalidates locally before signing: if the held lists no longer match the
proposal's staleness guards, or re-planning `proposal.scope` against current policy and health no longer produces an
identical `Applicable` edit plan, it returns `MarmotKitError.StaleRelayRepairProposal` without prompting the signer or
publishing. Otherwise it signs and publishes the modified kind `10050` and/or kind `10002` list(s), updates the local
directory cache only for lists acknowledged by at least one relay, refreshes account routing, emits
`RelayHealthChanged`, and returns `RelayRepairApplyOutcomeFfi` with per-list `inbox_published` / `nip65_published`,
optional event IDs and privacy-safe error kinds, and the updated `health`. It survives caller cancellation
(`survives_cancellation`, mdk#3670). Keep a default branch over `RelayRepairScopeFfi`, `RelayRepairModeFfi`,
`RelayRepairTagDispositionFfi`, and `RelayRepairReasonFfi`.

### Inbox checks

A relay check probes each allowed inbox relay (the first 16 by URL) with one bounded authenticated read of this
account's gift wraps (kind 1059 addressed to it) and each allowed NIP-65-only relay (the first 16 by URL) with one
bounded unauthenticated read of kind 10002, each on an isolated connection of its own, never the live pool's, keeping
no event. The account worker runs it beside its loop. `check_account_relays(account_ref)` asks it for a check and
returns `account_relay_health` as it reads afterwards; that return value is the answer, and `RelayHealthChanged` follows
a changed answer from the worker. Without a running account worker the call fails as the account not being active and
dials nothing. Each relay gets at most 15 seconds; a relay the policy refuses is never dialed. One check runs per
account at a time: a call while one runs is refused at once with `MarmotKitError.RelayCheckRunning` (nothing was
checked; ask again once no row says `checking`). The worker also runs a check on startup (and reconnect) when the
account's own key signs, plus a bounded periodic check every 6 hours (with deterministic 0–30 minute jitter) while
running. For remote or host signers (NIP-46, Amber), startup skips unprompted checks, and periodic checks run
unauthenticated reachability-only probes that never prompt the signer (clearing prior unreachability back to
`Unchecked` when a relay answers, without claiming `Healthy` or `Failing`); call `check_account_relays` from a user
action for an authenticated check. NIP-65 reachability probes never prompt a signer. Observations persist per
`(canonical_relay_url, probe_kind)` in the account's `app-cache.sqlite3` so reachability state and >= 12-hour
unreachability hysteresis survive restarts. The account worker also runs bounded, non-blocking background NIP-11 warming
on worker startup, relay-list changes, `check_account_relays`, and periodic check cycles (skipping fresh cached entries
and respecting dial safety without prompting external signers or blocking `account_relay_health`), emitting
`RelayHealthChanged` when newly warmed capabilities change the announced snapshot.

| State | When |
| --- | --- |
| `Healthy` | The relay ended the read with EOSE (retried after authenticating when an inbox relay asked for that) without withholding events behind authentication. An EOSE carrying NIP-67 `auth` projects as `Suspected` (`AuthenticationRequired`). Resets `unhealthy_since_unix` and `consecutive_failures` and updates `last_healthy_unix` |
| `Failing` | An inbox relay checked under the account's own key gave an explicit policy refusal about this account: it required authentication and refused the AUTH as `restricted:`, `blocked:` or `payment-required:` (`AuthenticationRequired`), or it closed the read as `payment-required:` (`PaymentRequired`), `restricted:` or `blocked:` (`Restricted`). A refusal like that does not change by asking again |
| `Suspected` | The same refusals under a remote or host signer or on an unauthenticated NIP-65 probe; an authentication that ended any other way (accepted and still refused, refused for an unexplained or `error:` reason, no reply, a dropped notification, or a signer still signing at the deadline); no connection (`Unreachable`) or no answer in 15 seconds (`TimedOut`) while another relay in the run or an independent corroboration probe answered; or a close that names no refusal (`Unexplained`). Render it as "could not verify" |

When every target relay in a run is `Unreachable` or `TimedOut`, MDK checks for an independent online signal — first a
live `Connected` non-target relay, otherwise a bounded unauthenticated probe against up to 4 policy-allowed deployment
default relays (reference-only; never added to `rows` or warnings) — before counting the failures. If no relay answers,
the device may be offline and the check establishes nothing and changes no row, failure streak, or
`unhealthy_since_unix`. A relay that answers `rate-limited:` (or answers an unauthenticated reachability-only inbox
probe) clears any prior unreachability streak back to `Unchecked` without falsely claiming `Healthy`, and a failed
connection never makes a relay `Failing`.

`RelayHealthChanged { account_id_hex, account_label }` says to read the query again. It fires when the answer, apart
from each row's `liveness`, `checked_at_unix`, `checking`, `last_healthy_unix`, `unhealthy_since_unix`,
`consecutive_failures`, elapsed unreachable durations, and `dismissed_until_unix`, differs from the one last announced —
which a change to the account's held relay lists, a state/warning transition, or a warning dismissal change causes, and
once each time the account's worker starts. It follows meaningful health transitions, not connects and disconnects:
connection changes come from `subscribe_relay_liveness`. A check that confirms every state and warning, or one starting,
fires nothing; the check and dismissal commands return their answer. Only a running account worker sends check- or
list-driven events, so also read the query when the account starts and when the relay screen opens. It carries no
relays, and a missed, late or repeated event is harmless because the query is the source of truth.

Later versions add kinds, faults, actions, statuses and states. Keep a default branch in every `match`/`when`/`switch`
over `RelayWarningKindFfi`, `RelayHealthFaultFfi`, `RelayRepairActionFfi`, `RelayRoleFfi`, `RelayHealthStateFfi`, and
`RelayNip11StatusFfi`. Rows and warnings name the account's own relays: show them to the account's owner, and keep them
out of logs and diagnostics. Their `Debug` output omits URLs and NIP-11 display strings.

## Public Nostr event verification

The stateless `verifyPublicNostrEventJson` helper verifies public events through
MDK's Nostr/libsecp256k1 stack without constructing an account or supplying a
secret key. It checks both the canonical event ID and signature. A host must
still enforce its own allowed authors, kinds, tags, and input-size limits.
Malformed input and invalid signatures return `false`; it does not authenticate
an MLS group message or replace MDK's relay ingestion checks.

## Public event previews

Event cards for `nostr:` references in message content read from an
account-scoped cache, so a reopened chat renders prior previews in its first
frame, offline included. Call `cachedPublicEventPreviews` (at most 16
references, network-free) before layout, then `resolvePublicEventPreview` for
each reference shown; it touches the network only for missing or stale rows.
MDK fetches from safe relay hints and the configured directory relays; when
they miss, it asks once more on the deployment's discovery indexers and the
author's NIP-65 write relays (an `naddr` author or an `nevent` author hint). It stores
only verified events that match the reference, keeps the newest `naddr`
version, and turns an author's NIP-09 deletion into a `Deleted` row. Event JSON is the signed
event; shape its content for display on the host. Author names and avatars
come from `cachedIdentityProjections`. See
[the method reference](API-GUIDE.md#marmotcached_public_event_previews).

## Selected chat-list presentation

`openPresentedChatList(accountRef, includeArchived)` returns an account-bound subscription.
Take `snapshot()` once (generation plus sequence zero), then consume `next()` as complete replacement snapshots.
Each row contains the existing chat-list fields and MDK's selected title/avatar; hosts render the typed fallback text
with their own localization and load the selected avatar descriptor without a roster/profile lookup.
`presentedChatList` and `presentedChatListRow` provide the same local contract for one-shot and creation/rebind paths.

First use can await bounded local preparation. `ChatPresentationNotReady` means preparation did not advance and may be
retried after maintenance; it is not an empty list or missing group. Storage errors remain errors. Ready reads do no
network fetching or repair writes. Selected values survive offline reopen; visible avatar bytes should use
`requestAvatarAssets` / `readAvatarAssets` as described in [durable avatar access](#durable-avatar-access).

Order updates by the handle's generation and sequence. `presentationVersion` only versions selected presentation:
an unread, pin, archive or mute update can have the same presentation revision. Drop the old handle when changing
accounts; cancellation preserves a pending refresh, and shutdown ends the stream. Account-store replacement requires
opening a new handle. Do not log rows or avatar material, including generated host-language record stringification.
Existing chat-list APIs remain available.

## Bounded chat screens

`openChatListWindow` provides live Chats/Unread/Archived/Left windows, and `subscribeAccountAttention` provides
independent account attention. See the [native handoff contract](../../docs/marmot-architecture/further-context/chat-projections-native.md)
for paging, sequence handling, cancellation, C ownership, and compatibility.

## Chat-list select all and filtered queries

`chatListIds(accountRef, view)` returns every chat ID in a view, in display order, including chats beyond the open
window; use its length for select-all and bulk-action counts. Keep the result as host checkbox state and call
`revalidateChatListIds(accountRef, view, groupIds)` right before a bulk action: it returns the subset still in the
view, in the caller's order, and never adds chats. Then run the existing per-chat commands (archive, local delete,
leave), which check their own preconditions. While base rows are still being prepared, `chatListIds` fails with
`ChatPresentationNotReady` instead of returning a partial list; keep the action disabled and retry.

`openChatListQueryWindow(accountRef, query, initialRows)` is `openChatListWindow` narrowed by a `ChatListViewQueryFfi`:
a base `view` plus `filter`, a flat `ChatListFilterNodeFfi` list in which node 0 is the root and every other node is
the child of exactly one node listed before it (an empty list means no filter). `All`, `Any` and `Not` combine
`Condition` leaves (`ChatListConditionFfi`: scope, unread, mention, pinned, draft, send state, `Direct` / `Group`
kind, `Muted` and more), `GroupIds`, `Text` and `MessageText`. Folder include/exclude lists are ordinary nodes, for
example `All[Not(GroupIds(excluded)), Any[GroupIds(included), rule]]`. `chatListQueryIds` and
`revalidateChatListQueryIds` are the select-all pair for the same query; pass the same query value to all three so
list, count and selection agree.

- `Text` matches a chat's title, group name, description or a direct chat's peer profile name; `MessageText` matches
  chats with a visible message containing the text, by the same rule as timeline `search`. Both trim and lowercase the
  text and match a literal substring. Localized fallback titles are not searchable.
- `MessageText` scans message history, so only the ID queries accept it; a window fails with `InvalidChatListQuery`
  (`MessageTextInWindow`).
- A query with text fails with `ChatPresentationNotReady` while presentation, or for `MessageText` retained edits and
  deletions, are still being prepared; retry.
- A malformed node list or a query over 8 levels, 64 nodes, 500 group IDs or 1024 bytes of text fails with
  `InvalidChatListQuery { reason: ChatListQueryErrorFfi }` before any read; a malformed group ID fails with
  `InvalidHex`.

See [the API guide](API-GUIDE.md#marmotopen_chat_list_query_window) for the full matching rules.

Clients that apply folder rules to their own chat lists can intersect them with
[`folderUnreadMentions`](API-GUIDE.md#marmotfolder_unread_mentions) or
[`folderPendingSends`](API-GUIDE.md#marmotfolder_pending_sends). These local snapshots
do not apply a chat-list view or require a relay connection.

## Prepared conversation windows

`openConversationWindow` combines history, header/capabilities, visible identities,
read state and revisioned draft descriptors. See the [native conversation contract](CONVERSATION-WINDOW.md)
for opening, paging, cancellation, timeout, ownership and draft migration.

## Advanced timeline search

`timelineMessages(accountRef, query)` reads matching messages from local storage. `TimelineMessageQueryFfi`
combines `search`, `sender`, `since`, `until`, and `attachmentType` with AND before applying `limit`.
`search` is trimmed, lowercased by Unicode rules, and matched as a literal substring, not a wildcard expression.
`sender` accepts the same public-key and member-reference forms as `normalizeMemberRef` and matches the canonical account key.
`since` includes its `timelineAt` boundary, while `until` excludes its boundary. Both use Unix seconds.

`attachmentType` is an integer: `0` Any (no attachment restriction), `1` Image, `2` Video,
`3` Audio, `4` File, or `5` Attachment (any attachment type). Other values return `MarmotKitError::Runtime`.
Omitted optional filters, `attachmentType = 0`, and `searchWallClock = false` preserve the unfiltered query defaults.

Group queries use canonical conversation order unless `searchWallClock` is true. With that flag, searches use
`(timelineAt, messageIdHex, groupIdHex)` order, including account-wide searches with no `groupIdHex`.
Default account-wide queries keep their timestamp/message-id cursor semantics.
To continue an account-wide search with `searchWallClock = true`, pass that row's `groupIdHex` as `cursorGroupId`
alongside `before` and `beforeMessageId`, or `after` and `afterMessageId`. Group ids are non-empty opaque MLS
bytes encoded as hex, not fixed-size transport routing ids. Keep filters and ordering unchanged between pages.
`subscribeTimelineMessages` retains its group-and-limit interface; these filters apply to the one-shot query.

## Live timeline updates

`TimelineMessagesSubscription::next()` returns the complete bounded window on
every update. Its conversion cache avoids reparsing unchanged rows, but those
replaced, and expired results. A completed clean, deleted, or obsolete miss is `not_found` for 15 minutes. Each row
rows still get cloned and serialized across FFI. `next_update()` returns raw
projection deltas, or a replacement `Page` after a refresh. These methods consume
the same stream; use only one per subscription. Delta consumers must maintain
ordering, removals, and window limits themselves; raw projections do not report
which rows the runtime evicted from its bounded window.

Projection `messages` and upsert `changes` retain their existing wire format.
When corresponding source records are identical, conversion parses Markdown
and resolves media once, then clones the converted record for the second field.
Different records and removals retain independent conversion.

Run the conversion and wire-serialization benchmark with:

```sh
cargo test -p marmot-uniffi --release --lib bench_live_timeline_updates -- --ignored --nocapture
```

It compares cached full pages, current deltas, and the original independent
conversion of both delta fields. Each window has 25, 100, or 500 rows and one
edited Markdown message per update. Results include source cloning, conversion,
and UniFFI serialization: p50/p95 over 100 samples after 10 warm-up iterations,
plus serialized byte counts. They exclude storage, runtime window application,
FFI scheduling, and Swift/Kotlin decoding and rendering.

## Durable avatar access

Set `disablePublicAvatarAcquisition` on `MarmotOptions` when the host manages permissions for public
avatar URLs. The avatar worker skips public profile URLs and unencrypted group avatar URLs. Encrypted
group images remain eligible for acquisition.

Chat rows and conversation header/identity records include `avatarAsset` metadata. For visible content, batch its
opaque `target` values into `requestAvatarAssets`, then pass returned `reference` values to `readAvatarAssets`.
Under the default automatic fetch policy (`AllMembers` + `TrustedServersOnly`), `RemoteImage` profile avatars
auto-load from arbitrary HTTPS hosts (subject to dial safety) for accepted groups and DMs, members of any accepted
chat, locally cached Nostr follows (`kind:3`), own account, `trusted_fetch_senders`, and previously approved avatar
owners. For pending or ended chats from other strangers, the initial URL must match a deployment-trusted origin
(`HeldForPolicy` otherwise). Each redirect must reach a trusted origin or keep the redirecting host's registrable
domain, scheme and port. This can contact a different host, including one run by a different operator on that domain.
When a user explicitly taps a held avatar, call `requestExplicitAvatarAssets`
instead of `requestAvatarAssets`: it bypasses automatic fetch policy holds for that fetch, queues durable acquisition
into MDK's avatar cache, and persists per-account approval so future views and profile updates for that person load
automatically under `AllMembers` without tapping again. `requestAvatarAssets`, `requestExplicitAvatarAssets`, and
`readAvatarAssets` each accept at most 16 items. Byte reads additionally require a 1-byte to 16-MiB aggregate budget.
A `deferred` result means that the complete image did not fit the remaining budget. Ready or stale images can render
offline. Decode and render on the host, caching decoded images by reference plus content revision. Screen subscriptions
update metadata when acquisition completes. `clearAvatarCache` clears durable bytes and demand. Later visible requests
can acquire eligible avatars again.

MDK does not fetch a held chat's avatars on its own: a pending invitation, or a chat the account declined, left or was
removed from. Their `avatarAsset` stays without bytes until the host passes that target to `requestAvatarAssets`
(which auto-loads if the owner is followed, already in an accepted chat, previously approved, or hosted on a
deployment-trusted origin, and otherwise reports `HeldForPolicy`) or to `requestExplicitAvatarAssets` on the user's
tap. Accepting the invitation (or rejoining) restores automatic fetching.

A blocked account's pictures are never fetched while the block stands: a blocked member's own avatar, a direct chat's
whose peer is blocked, and `downloadProfileImage` for a URL from a blocked account's kind:0. The block list is read
when the fetch would start, so a request made before the block stops too; a fetch already running when the block
lands may finish. Avatar assets report the `HeldForBlockedAccount` acquisition state and `downloadProfileImage`
fails with `HeldForBlockedAccount`; show a placeholder. Bytes already held still read. Unblocking restores fetching;
request a member's own avatar again to refetch it.

Keep host persistent caches until migration and device validation are complete. See
[the avatar contract](../../docs/marmot-architecture/further-context/avatar-cache-storage.md)
for source/account fencing, result states and lifecycle rules.

## Replies and thread messages

An inline reply is kind 9, sent with `replyToMessage`. A thread message is a NIP-22 kind 1111, sent with
`sendThreadMessage`, which builds every thread tag from the parent's row. Timeline records, conversation-window
messages and reply previews carry `replyToMessageIdHex` (what a client without a thread view quotes: the reply target,
or a thread message's parent) and `thread` (`rootMessageIdHex`, `parentMessageIdHex`; null outside threads). A
client without a thread view shows thread messages inline with a one-level quote of their parent and answers
everything with `replyToMessage`. Thread messages count as chat activity and notify like kind 9. The wire format, the
older Linux forms MDK still reads and shared fixtures are in
[replies and thread messages](../../docs/marmot-architecture/overview/thread-messages.md).

## Deletion provenance and custom events

Timeline records (including conversation windows and `reportedMessage`), reply previews,
and chat-list previews expose `deletionSource: DeletionSourceFfi`:

- `Author`: the selected accepted deletion is an author-authorized kind 5.
- `Admin`: the selected accepted deletion is kind 4891, authorized by authenticated
  source-state evidence. An admin's own deletion is an author kind 5 (`Author`); only an older
  client's self-removal arrives as `Admin`.
- `Unknown`: no classified deletion evidence is available, including older projected tombstones
  and legacy kind-5 removals of another author's content.

Consult this field only when `deleted` is true. Use the existing ordinary-deletion wording
for `Author`, “This message was deleted by an admin.” for `Admin`, and a neutral deleted-message
fallback for `Unknown`. Clients own localization. The message's `kind` remains its original
inner event kind, never the deletion kind. Existing deletion IDs and content masking are retained.
`invalidationStatus` describes convergence separately and does not imply deletion.

See [deletion semantics](../../docs/marmot-architecture/overview/content-moderation.md)
for the storage and authorization contract.

When multiple accepted deletions apply, the largest `(authenticated event timestamp, event ID)`
pair wins, matching `deletedByMessageIdHex`. Arrival order, reports, and current admin status
play no part. Invalidated deletion evidence is withdrawn; projections update to the remaining
winner (or restore the undeleted state). Provenance-only changes participate in live projection
and conversion-cache updates.

Database migration 0082 adds provenance columns with an `unknown` default.
It preserves older tombstones, deletion IDs, and cached chat presentation without scanning or
reinterpreting history. No historical backfill is scheduled: existing tombstones can remain `Unknown` indefinitely.
If a later operation reprojects a target or rebuilds its group, it uses available accepted evidence.
Legacy serialized records with an absent field also default to `Unknown`. No client database
migration or deletion index is needed. Older MDK binaries reject the upgraded database schema;
do not roll back only the library. This is a binding layout change, not an MLS/wire-format change.

Custom events retain their numeric `kind` and verbatim `plaintext` content. Conversation windows
also carry their ordered `tags`, so clients can render app-defined event types without fetching
raw events. Deleted rows expose no raw tags in timeline reads, moderation reads, or conversation windows.
MDK-owned kinds continue to use prepared fields and references there. Custom-event tag changes invalidate
the conversion cache. Custom events do not change chat-list activity or notification policy, except a kind-1111
thread message, which is chat (see [Replies and thread messages](#replies-and-thread-messages)).
`sendCustomEvent` refuses every kind MDK owns, the device-group kinds 457, 458, 459, 460, 461, 473, 475 and 476 included. Those
are read only in the account's own device group, so a chat never shows one, as a row, a message or a notification.


## Device-local membership events

The group-event firehose distinguishes account-level timeline activity from
`LocalGroupCopyTerminated`, `LocalGroupCopyRestored`, and
`GroupMemberLeavesRemoved`. MDK applies their membership, pending-send and
notification effects before host delivery; these events create no system row.
Use them to refresh presentation, and handle the new variants when regenerating
Swift/Kotlin bindings. Retained-history engine rollback does not automatically
recover a local copy that has applied its own removal.

## Queued sends the group refuses

A send made while the group settles reports `AcceptedPending`, and MDK sends it
once the group settles. If the settled group refuses it (the user stopped being
an admin meanwhile, or the change no longer applies), MDK drops it and emits
`GroupEventKindFfi::QueuedIntentRefused { intent_id_hex, intent_kind, reason,
artifact, size_class }` for that group. Nothing retries it: tell the user, who
may try again. `reason` is a stable tag such as `not_group_admin`. With
`event_too_large`, the send's commit or an invitee's Welcome fits none of its
relays' known size limits, or every relay refused it for size: `artifact` names
that event and `size_class` its coarse size. Both are `nil` for other reasons.
With `not_delivered`, the send's commit reached no relay and was rolled back:
no relay accepted it, this device's record shows none can hold it, and at least
ten minutes after the first send a relay's answer showed the device online.

## A group change still being sent

A group takes one commit at a time. While this device's last commit in a group
has not confirmed, group changes fail with `MarmotKitError::GroupCommitPending`
(mdk#2332), and so do a member's leave and invite decline; messages still send,
and disbanding and an admin's leave are still accepted. No acknowledgement releases it, so it is checked before
`GroupCatchingUp` and `GroupCommitUndelivered`, whose acknowledgements stay
unspent. `group_pending_commit(account_ref, group_id_hex)` returns the commit,
or `None`. `GroupPendingCommitFfi` names the change it carries by `intent_kind`
(plus `queued_intent_id_hex` for a queued one; both are `nil` for a commit MDK
made on its own) and gives `first_attempt_at` in Unix seconds.

`state` is `Sending` for the commit's first ten minutes, and for as long as no
relay may hold it while MDK waits to reach one. It is `Stuck` once ten minutes
have passed, some relay may hold the commit and none has acknowledged it. MDK
keeps resending it, backing off to about hourly and reading it back from those
relays first, and never gives it up, because members may have seen it. Show the
user that the change is stuck and which relays are involved:
`unconfirmed_relay_urls` may hold it without having acknowledged it,
`owed_relay_urls` never received it, and `refused_relays` gave a final latest
answer with its cause, as `group_commit_delivery` reports causes. A relay that
refused a later attempt can still be unconfirmed from an earlier one.

A pending commit ends by confirming, which no event announces, or by being
given up, which the next section's record reports for a change of yours. Poll
while showing it.

## Group changes that were not applied

A group change can answer before MDK knows whether it reached the group: a
direct change whose summary says `CompletionUnknown`, or a queued one that said
`AcceptedPending`. MDK keeps sending it. When MDK later gives the change up
instead (no relay received it, none would take it for its size, or every relay
refused it), nothing reached members and nothing sends it again. MDK then keeps
a record of it, and announces it: a direct change with
`GroupEventKindFfi::GroupChangeNotDelivered { commit_id_hex, intent_kind,
reason }`, a queued one with `QueuedIntentRefused` as above.

The events are only notifications. `group_changes_not_delivered(account_ref,
group_id_hex)` returns the group's records, oldest first, so a host that was not
running, or missed the event, finds them on its next start. Each
`GroupChangeNotDeliveredFfi` carries the group, the change's `intent_kind`
(such as `update_group_data` or `remove_members`), `reason` (`not_delivered`,
`event_too_large` or `refused`) and `at`, when MDK gave it up, in Unix seconds.
It names the change only by `commit_id_hex`, plus `queued_intent_id_hex` for a
queued change: a direct change's send result carries no id, so tell the user
which kind of change failed, in this group, and when. A record stays until
`acknowledge_change_not_delivered(account_ref, group_id_hex, commit_id_hex)`
deletes it or the group's local state is removed. Another change confirming
does not clear it, and it survives restarts. A change rolled back inside the
call that made it is that call's own error and is never recorded, and neither
is a change MDK makes on its own, such as a scheduled self-update. Nor is a
direct change staged by an earlier MDK release and given up after the upgrade,
so an empty list does not cover those.

## Discarding a failed send

Offer `discardFailedSend(accountRef, groupIdHex, messageIdHex)` instead of `deleteMessage` on a row whose
`invalidationStatus` is `local_publish_failed`. It removes the send from this device and publishes nothing; a
delete would tell the group about a message nobody received. `DiscardFailedSendResultFfi.outcome` is `Discarded`,
`StillSending` (the group has a send the engine may still publish, which could be this one; nothing changed, try
again later) or `NotFailedSend` (the row is not a failed own send; nothing changed). A discarded send's row, edits
and media references are securely deleted, and timeline subscribers receive the removal with reason `Cleared`.
Purge any decrypted-media cache entries named by `mediaCiphertextSha256`. `erasurePending` means the send is gone
but secure WAL truncation is still pending; the next secure delete in the group retries it. A failed send the user
deletes with `deleteMessage` also leaves the timeline rather than staying as a deleted row.

## Undelivered Welcomes

An Add can already be confirmed while its Welcome remains unacknowledged. Subscribe before creating or
inviting, then use `pending_welcome_deliveries(account_ref)` to read the current repair handles. The
`WelcomeDeliveryPending` event and each handle carry optional `size_class`: a coarse serialized-event size explaining
the observed all-target refusal. It does not estimate any relay's configured limit or prove non-delivery; earlier
legacy exposure can be hidden by a crash or expired bookkeeping. The same [limited Welcome meaning](#runtime-lifecycle-threads-and-errors)
applies to a typed retry error. `None` means Unknown, including old records, lost diagnostic writes and unrecognized
future annotations; it is evidence of neither delivery nor non-delivery.

The event remains once per process/Welcome. Later cause changes are obtained from the query, not another event.
A later coarse legacy retry may replace a specific displayed cause with Unknown while the same debt persists.
MDK continues retrying transient and retryable relay failures, while skipping future scheduled retries to
relays that returned a terminal refusal (`invalid:` including oversized event refusals, `blocked:`,
`restricted:`, `unsupported:`) — a newly discovered inbox relay route can recover delivery automatically on
maintenance, and on the Rust app API and CLI manual `redeliver_welcome` can retry a refused relay while the
Welcome is still owed (UniFFI exposes the `pending_welcome_deliveries` and `invite_deliveries` queries, not
`redeliver_welcome`); this diagnosis neither removes the member nor adds another leaf, rolls back the confirmed
Add, or declares the obligation terminal. Hosts can distinguish
a known size refusal from an unexplained delivery problem without receiving relay details or another account's
device information.

The event gains a field and the pending query returns a new record. The account database adds one nullable
annotation to each existing repair row;
older native builds supporting only schema 0176 cannot reopen the migrated database. There is no wire change or
additional diagnostic network traffic.

## Invite delivery

`invite_deliveries(account_ref, group_id_hex)` answers "did my invite reach them?": one `InviteDeliveryFfi` per
group and invited account (`group_id_hex: None` lists every group), as that account's newest invite left it.
`InviteDeliveryChanged` carries the same record when an account's answer differs from the one last announced. The query
is the source of truth: it derives each state from MDK's own record of the Welcome on every read, answers after a
restart and for a group that is not loaded yet, and a missed, late or repeated event is harmless because a host can
always read the query again.

`state` is `Waiting` (the commit is not confirmed yet), `Sending { last_problem }`, `RelayAccepted`,
`Undeliverable { cause }` or `Cancelled { reason }`. **`RelayAccepted` means a relay stored the Welcome, not that the
recipient received it or joined.** Precisely, it means the Welcome met its configured acknowledgement count (one relay
today) and MDK recorded it delivered; it comes only from MDK's own record of the Welcome, never from a relay count.
Each invited device gets its own Welcome; the account reads `RelayAccepted` once any device's Welcome is, so show it
with `accepted_device_count` of `device_count` ("1 of 2 devices").

Only invites sent after the device upgraded to this version are listed. A Welcome that already existed then gets no
record and never appears in `invite_deliveries` or `InviteDeliveryChanged`; it is delivered and retried as before, until
its delivery deadline, and stays visible through `pending_welcome_deliveries` and `WelcomeDeliveryPending` until then.
`devices` gives each Welcome's attempts and relay counts; relays are never named. `total` is the relays it is sent to
and `accepted` those that stored it. Of the rest, by the latest attempt, `refused` counts relays that answered and
said no for any reason (including rate-limited and auth-required), `unreachable` relays that gave no answer, and
`untried` relays it did not try. `last_problem` says why the latest attempt fell short: `NoInboxRelays`,
`InboxLookupFailed` (no usable inbox relay is known and MDK's latest lookup of the recipient's inbox relay list
failed; MDK looks it up again at its next retry), `RefusedByRelays` (every relay tried said no, possibly only for now),
`ProofOfWorkRequired` (every relay tried refused the Welcome for insufficient NIP-13 proof of work even after MDK's
bounded PoW pre-check and retry), `RelaysUnreachable` or `Mixed`. `Sending` can briefly show an accepted relay: MDK saves a relay's acceptance before it marks the
Welcome delivered, and until that mark lands (in the same pass, or on the next maintenance pass if it failed) MDK may
still send it; the state then becomes `RelayAccepted` and an `InviteDeliveryChanged` follows.

MDK never removes an invitee because of this state: an invitee whose Welcome is not delivered is still a member.
`Cancelled { SupersededByGroupChange }` means the change that added them lost to another change, and
`Cancelled { Withdrawn }` that it was withdrawn or rolled back before reaching anyone; check the roster for who is a
member. An invite drops out once all its devices' Welcomes have settled and 30 days have passed since its last
activity; an account's newest invite is chosen first, so an older one never shows in its place.

Each Welcome has a delivery deadline: 7 days after it was staged with the invite (before the invite's commit is
published), or sooner when the invited device's KeyPackage expires first. A Welcome no relay acknowledged by then is
never sent again, at startup, by maintenance or by `redeliver_welcome`, and reads `Undeliverable { cause }`, announced
once by `InviteDeliveryChanged`; it leaves
`pending_welcome_deliveries`. `cause` is what its latest attempt found, in the same terms as `last_problem`
(`RelaysUnreachable` when no attempt finished): `RefusedByRelays` there means every relay that attempt tried said no,
possibly only for now, not that the refusal was permanent. A relay that stores it before the deadline still makes it
`RelayAccepted`, and so does an attempt started before the deadline and acknowledged after it. MDK records the end
durably the first time it sees the deadline passed while the Welcome is owed, so a device clock set back afterwards
does not reopen it. A Welcome still waiting for the invite's commit to be confirmed is read by the clock until that
commit settles, so a clock set back in that time can let it go out once the commit confirms. A Welcome
whose deadline passes while the app is closed is announced on the next start, while its invite is still listed. The `TooLarge` and
`KeyPackageRetired` problems are not produced yet. At startup MDK asks again only the relays it never asked and those
whose retry backoff (30 seconds, doubling to an hour) has passed, excluding relays that already returned a
terminal refusal (`invalid:` including oversized event refusals, `blocked:`, `restricted:`, `unsupported:`).
A newly discovered inbox relay can receive the Welcome automatically on maintenance; on the Rust app API and
CLI, manual `redeliver_welcome` can also retry a refused relay while the Welcome is still owed (UniFFI exposes
only the `pending_welcome_deliveries` and `invite_deliveries` queries). The account
database adds one table (schema 0225); older native builds cannot reopen it. There is no wire change.

## Members are accounts

An account can have several devices in one group, each its own MLS leaf. Member
rows, rosters, member-id pages and conversation snapshots list each account once,
and `member_count`, admin counts, last-admin checks and direct-chat detection count
accounts: a 1:1 chat stays a 1:1 whatever devices either person uses. A member row's
`device_count` is how many of that account's devices are in the group. The only other
information about another account's devices is what [invite delivery](#invite-delivery)
reports for accounts this account invited: one entry per invited device with its Welcome's
id, delivery state, attempt times and relay counts, never relay names. A group-system row marks only
an account's first device joining or its last device leaving.

## Turning on account devices

A group can require `marmot.group.account-devices.v1`, after which a member's own devices
may add and remove each other there without an admin. A new group requires it on its
own when every founding device supports it. An existing group gets it only through
`enable_account_devices(account_ref, group_id_hex)`: one admin Commit, sent only when
the user asks, which no member can ever undo. MDK never turns it on by itself.

Before offering the action, call `account_devices_activation(account_ref, group_id_hex)`.
Any member can call it to show what the group waits on. Offer the action only when its
`activation` is `Eligible`. Otherwise say why: `NotAdmin` (every device is ready and the group waits
only on an admin), `AlreadyEnabled`,
`LegacyGroup`, `MembersNeedUpdate` (some device in the group runs a client without
support; it becomes eligible as those clients update and refresh their leaves),
`DevicesNeedReplacement` (some device's leaf carries data under the component's id
that another client wrote; an update does not clear it, so that device has to replace
its leaf or leave and be added again) or `DeviceLimitExceeded`. `activation` is the same
for every member, with `NotAdmin` only once nothing else holds the group back. When this
account's own devices hold it back, `own_account` says why, so the user can update or
replace them. An active admin also gets `blocking_accounts`: each account that holds it
back with one reason (`NeedsUpdate`, `NeedsReplacement` or `DeviceLimitExceeded`), so the
admin knows whom to ask. Other members get an empty list, and no answer says which of an
account's devices hold it back, or how many. Disbanding follows the same rule:
`AppGroupMlsStateFfi.has_disbanding_blockers` and `own_account_blocks_disbanding` are for
every member, and `disbanding_blockers` lists accounts only for an active admin. It is
advisory: `enable_account_devices` checks again and fails
with `MarmotKitError::AccountDevicesActivationRefused` and the same reason. When the
group is still settling incoming changes, the call checks the current state, then
waits for the group to settle and checks once more before committing. If that second
check refuses, the activation is dropped rather than retried, so read
`account_devices_activation` again to show the outcome.

## Group-system previews

`ChatListMessagePreviewFfi.groupSystem` and timeline `groupSystem` carry
`GroupSystemEventProvenanceFfi`. MDK verifies local synthesis against the exact
stored row and payload. The optional commit link is for rollback invalidation;
self-removal and reorg-derived rows remain authenticated without it.
Render authenticated membership/admin changes
only for `AuthenticatedGroupState`; `MemberAuthored` is an assertion and carries
no trusted actor/subject IDs on projected records. Malformed, oversized and deleted
payloads have no typed event. Provenance records origin; timeline invalidation
status still applies. Raw plaintext remains available to narrow consumers.

Chat previews include separate actor/subject IDs and MDK-prepared display names
from local caches, with the same safe-name/pseudonym fallback used by conversation
identities. Subject profile updates refresh live chat lists without changing message
identity or activity order. Clients own localized wording and the viewer's “you” label.
Conversation windows continue to supply their bounded identity dictionary.

### Reactions on group activity

Use the existing reaction commands with the activity row's `messageIdHex`.
Authenticated system rows retain that deterministic ID across reaction changes,
replay and restart; the same timeline record exposes both `groupSystem` and
`reactions`. Retraction uses the reaction-removal commands, and subscriptions
update the target row without adding a second activity row. Do not synthesize or
send a kind-1210 event to react to local group activity.

`unreactFromMessageMatching(accountRef, groupIdHex, targetMessageId, emoji)`
removes every active reaction event by that account whose content exactly matches
`emoji`, including duplicates from its other devices already observed locally.
Other emoji and other accounts' reactions remain. `unreactFromMessage` removes
all of the account's active emoji reactions on the target.

Both removal commands return `MarmotKitError.ReactionNotFound` when MDK's local
projection has no matching active event. Refresh the conversation's authoritative
state before treating absence as an idempotent convergence outcome. A local
no-match does not establish that other devices or pending deliveries have caught
up. Cancellation also requires a refresh: an admitted account-worker command can
complete after the host stops waiting. Keep reaction selection in MDK rather than
reconstructing deletions from cached event IDs.

Reaction notifications use the supported system payload's text fallback, never
its JSON envelope. Only the stored target sender receives an alert; activity
without an attributable actor does not invent a recipient. Deleted or invalidated
targets and malformed or unsupported payloads expose no target preview.
For synthesized system rows, `reactedToPreview` is an English fallback. The
notification DTO has neither the target ID nor a structured system event, so this
field cannot support client localization; hosts can omit it and use their generic
localized reaction notification. Conversation rows still expose `groupSystem` for
client-localized rendering and layout. No client-owned reaction map is required.

## Group reporting

Swift/Kotlin expose `report_message`, `dismiss_reports`, `content_reports`,
`report_dismissals`, and `reported_message`; the C ABI mirrors these operations.
`ReportReasonFfi` supplies the NIP-56 categories. Timeline records carry
`has_reports`. Individual report records carry reporter, target author, category,
explanation and `dismissed`; each admin label carries its own event ID, admin,
explanation and timestamp. No aggregate queue, count, status, revision argument,
or winning review decision is imposed on hosts.

Pages are capped at 100 and cursors are exclusive. `reported_message` uses the ordinary
timeline record. Use existing projection subscriptions to refresh client review views.

## Moderation reports to the operator

`submit_moderation_report` privately reports an account to the deployment's
moderation team, in addition to in-group reporting. Group reporting is unchanged
and remains the primary path. The report is a NIP-56 kind-1984 rumor, sealed by
the account key and gift-wrapped per NIP-59 to the configured reports key. It
carries only the reported key, the report type from `ReportReasonFfi`, the
deployment's `report` label and the trimmed explanation (at most 1,000
characters), with a NIP-59-randomized `created_at` timestamp. It never carries
message or group identifiers or reveals whether the reporter also blocked the
account. "Block and Report" sends `BlockAndReport` with `Other` unless the user
chose a reason, and still calls `block_user` separately.

Set `MarmotOptions.moderation_report_config` per build flavor, or call
`configure_moderation_reporting` to see why a destination was rejected. Show the
report-to-operator action only when `moderation_reporting_available()` is true;
otherwise the call fails with `ModerationReportingNotConfigured`.
`ModerationReportOutcomeFfi.accept_disposition` uses the send-summary
vocabulary. Treat `AcceptedPending` and `CompletionUnknown` as submitted, because
`catch_up_accounts` retries them, and never resubmit them. A repeat within 10
minutes returns the same `report_id`. Each account may send 20 reports per hour
(`ModerationReportRateLimited`). Sign-out and wipe delete the account's queued
reports. The C ABI mirrors these calls. See the
[wire format](../../docs/marmot-architecture/moderation-reports.md).

## Stickers

Stickers follow Sonar's pack format. `syncStickerPacks` refreshes recent public packs and the account's installed
packs; `stickerPacks` and `stickerPack` read the local projection without network I/O. `fetchStickerPack` fetches one
pack by coordinate or Sonar link when the user opens a shared pack. `installStickerPack` and `uninstallStickerPack`
change the account's published installed list after a complete read of it; without one, the change stays pending for
a later sync.

Pack reads (sync, fetch, install, and resolving a received sticker) query the account's NIP-65 relays and the
runtime's configured relays together, plus any relay hints in a pasted link; the newest version among the relays that
answered wins. Pass the relays where your app's default packs live as configured relays. The installed list is read
from and published to the account's relays only, never to the configured relays.

Use `stickerPackShareLink(accountRef, coordinate)` for sharing rather than constructing a URL in the host.
It validates the coordinate and builds a canonical Sonar link without network I/O, using retained relay hints: the
relays that sent the stored version of the pack, newest read first. Packs without retained hints use the account's
current outbox relay candidates.
Links contain at most eight normalized, unique relay hints and stay within the parser's 2048-character limit;
hints that do not fit are omitted.

A sticker message is kind 9 and carries one exact `(coordinate, shortcode, plaintext hash)` reference, exposed as
`sticker: StickerRefFfi?` on message, preview and timeline records (`nil` for a deleted row). Hosts pass that typed
reference to `fetchStickerAsset` to get validated bytes and never parse tags or fetch a sticker URL themselves; a
reference the account has no mapping for fails with `StickerNotFound`. `sendSticker` sends only a reference the
account already holds. `sendTaggedSticker` accepts the same reference plus a final `messageTags` list for reply
`e`, NIP-22 `E`/`K`/`P`, and effects on that same message; `imeta` and extra `sticker` tags are rejected.
Context uses the tagged-text bounds of 64 tags and 16 KiB of tag values.
`importSignalStickerPack` validates a Signal pack link and then refuses before any network call.

## Emoji sets

Emoji sets are NIP-51 kind-30030 sets. `syncEmojiSets` and `fetchEmojiSet` fetch set text only, never images;
`emojiSets`, `emojiSet` and `userEmojiList` read without fetching images. Sets are read from the same relays as
sticker packs, plus any relay hints in a pasted `naddr`; the account's own emoji list is read from its relays only.
Any call that downloads images reveals the user's IP address to the image hosts the set's author chose, so call it
only after the user acts:

- `fetchEmojiSetAsset` and `fetchEmojiSetCover` download and validate one image for a preview after the user opens a
  set. Nothing is stored.
- `installEmojiSet(accountRef, coordinate, expectedEventIdHex, control)` downloads, validates and stores every emoji
  of the version the user was shown after the user taps Install. Another stored version fails with `EmojiSetChanged`
  before any download. `EmojiSetInstallControlFfi` reports progress and cancels; a cancelled install fails with
  `EmojiSetInstallCancelled` and stores nothing. Skipped entries are reported, not fatal. Caps: 50 installed sets,
  500 emoji and 32 MiB per set, 128 MiB in all (`EmojiSetLimit`).

`installedCustomEmoji` lists installed emoji for a picker and flags shortcode collisions without resolving them;
`readInstalledCustomEmoji` returns stored bytes checked against the hash recorded at install. To use one in a chat,
upload those bytes as an encrypted attachment; never put the set's image URL in a message. `uninstallEmojiSet` removes
the stored snapshot.

<a id="experimental-device-group-test-builds"></a>

## Device groups

Every constructor opens with device groups on: device linking, the device roster, linked devices, backups and admin
step-down on Leave. `Marmot.newWithExperimentalDeviceGroups` is an alias for `newWithConfiguration`, kept so
existing hosts keep compiling; new code can use `newWithConfiguration`. Production settlement, retry and recovery
timing remains unchanged; never enable `test-policy-overrides` in a host artifact.

Ship this version or newer in **every** process that opens the root, a notification service extension or background
worker included. A process on an older library opens with device groups off: once the account holds or is joining a
device group, its session fails with `MarmotKitError.Runtime` `experimental_device_groups_required` before anything of
that account is read, sent or subscribed, so the extension delivers nothing for it until it is updated.

No build flag or separate artifact is needed: `xcframework.sh`, `xcframework-macos.sh` and `kotlin-bindings.sh`
build one library for every constructor. These local host checks do not package or validate iOS/Android device
artifacts.

## Linked devices

Experimental updated clients also share invitation decisions through MDK for one authenticated admission generation
and its inherited sibling Adds. Older unidentified invitations remain local-only; a separate external Add batch or
fork can prompt again. A chat a newly linked device gets from a sibling arrives as that sibling holds it where it can:
pending with the original inviter as `welcomerAccountIdHex` if unanswered there, and otherwise confirmed, unless this
device blocks that inviter or the shared decision has not arrived yet. Keep rendering the returned state. Accept never joins/rejoins or resets explicit archive intent. Decline requests each matching
local leaf's existing Leave; later acceptance cannot cancel already-requested Leave. A decline does not reach a copy
this device already deleted locally. Private KeyPackage requests follow the ordinary stock rules. A zero-publication
`CompletionUnknown` is pending work, not proof every device departed. Keep rendering the returned invitation and
membership state. Explicit user Leave, including declining an invitation, records the same current-generation Decline
before departure publication when this device trusts a device group; archive, local deletion, sign-out and removal do
not create that choice. Unknown admissions or absent trust keep departure leaf-only. A held maximum version skips the new choice, allowing ordinary
Leave without replacing the retained winner. Invitation decisions use the existing host APIs. Custom experimental peers must update together before using
V2 or V3 sibling Welcomes; there is no capability negotiation or mixed-old-receiver guarantee.

An admin account's Leave, and its Decline of an invitation that made it an admin, return `AdminCannotSelfRemove` before
anything is written or sent: when `requires_self_demote_before_leave` is true, call `self_demote_admin` first and then
Leave or Decline; a last admin first makes another member an admin. With device groups on (the default), User Leave
instead demotes a nonlast active admin account itself before SelfRemove, `can_leave` includes that Leave and
`requires_self_demote_before_leave` is false; the last active admin account is refused on all its devices before any new
choice or departure publication. The coarse chat-list Leave action opens the authoritative command and need not imply
last-admin eligibility. Sign-out records no Decline; in a chat the account administers with another account it steps the
account down first (mdk#2818). A recorded Decline remains if a later eligibility check refuses departure; a committed
demotion remains if the following Leave fails. Already admitted native work retains its ordinary retry owner. A
SelfRemove applied without readable sibling attribution establishes no new automatic-Add hold, and later repair does not
promise to recover that attribution retroactively.

A leave can become blocked after it was accepted: if the selected branch makes the account the group's last active
admin (two admins left at once and the other's step-down won, say), no Commit can finish the leave. The chat keeps
reading as leaving (`leave_request_pending`), and `leave_blocked` is set on the group record, the chat-list row and
management state. MDK does not retry, rejoin or reverse a Decline on its own. Show "Can't leave: you're the only
admin" with a Cancel action while `can_cancel_leave` holds; `cancel_leave` clears the leave on this device and the chat
reads as joined again. To leave after that, make another member an admin, demote, and Leave again.

A local chat copy that has applied its own removal stays terminal: later branch changes do not resume convergence
on that copy. Rejoining requires a fresh valid Welcome that replaces its cryptographic state; an invitation alone is
not a guarantee of recovery. The remaining members do not promise to recommit every removal forever. An admin's
account-removal intent has at most two reissues, targeting members still in the selected membership. The rebuilt
commit must pass the author's current admin-authority check when it is sent; otherwise the queued send is refused
and retired. Device-removal cleanup has its own current-roster and remembered-key conditions. An eligible chat admin
can remove a stale member account with `remove_members`, which removes every leaf of that account, including its
active devices; it is not a per-device cleanup control. Removing a linked device is a separate device-group action.
Automatic inactivity removal is not available yet. Keep showing the selected membership and removal outcome rather
than assuming every branch has permanently removed a leaf.

At the maximum decision version, an opposite invitation choice is refused and the held winner remains; ordinary User
Leave still proceeds without writing another version. Retained invitation generations have no expiry or count cap:
a malicious currently linked device can inflate stored decisions and broadcast pages.

`linked_devices(account_ref)` returns this account's own devices as `LinkedDeviceFfi` records, read from the roster of
the device group this device trusts, for a Devices screen:

- This device comes first (`is_this_device`), then the rest by `linked_at`. Every entry is this account's own device.
- `slot_id_hex` is the device's KeyPackage slot, the handle later device actions take. `label`, `client` and
  `platform` are empty until set; `linked_by_slot_id_hex` is `None` for the device that founded the group.
- Each device writes its own `client` and `platform`: its `clientName` and `devicePlatform` options (a short name
  such as `iOS`), trimmed, and empty when blank or over 64 bytes. It writes them with its next KeyPackage
  announcement in the device group, so they appear after its next maintenance pass.
- `last_active_at` is when a heartbeat last showed a sibling running, in Unix seconds. Each running device sends one
  in the device group at most once an hour; each is dated when it was created or, if earlier, when this device read
  it. It is `None` for this device and for a sibling none of whose heartbeats has counted yet.
- `inactive` is this device's own judgement, for showing the user: 30 days have passed since a sibling's last activity
  or since this device first found it in the roster, whichever is later. It is never set for this device. `status`
  `Inactive` is the roster's own mark.
- The account's devices mark and remove inactive devices themselves. A device counts time only while it is caught up
  with its device group, and restarts every count after more than 24 hours without being caught up. About 30 days
  after a sibling was last heard from, a caught-up device marks it `Inactive`: show "Remove" and "Keep" for a device
  whose `status` is `Inactive` and whose `keep_while_inactive` is off. About 90 days after, a device still marked
  `Inactive` without **Keep while inactive** is removed as by `remove_linked_device`, except that its KeyPackage slot
  is left on the relays. A marked device that is running clears its own mark once it has caught up. One whose recovery
  gave up on a missed Commit, or whose copy is unrecoverable with no automatic rejoin underway, can't catch up, see or
  clear its mark, and is removed at 90 days like one that never came back: offer the reset on `device_group_stalled`
  (below).
- The list is empty until this device trusts a device group (a single-device account has none).
- The device group's own events never reach hosts. Re-read on `MarmotEventFfi::LinkedDevicesChanged`, which carries no
  device or group identities. With device groups on, it also fires once each time the account's worker opens or reconnects, so it may fire
  with no visible change.

`device_security_status(account_ref)` returns a `DeviceSecurityStatusFfi` for a device-group security screen, so a
user can check after each link that every device ended on the same post-quantum setup:

- `device_group` is the device group this device trusts, `None` until it trusts one: its `group_id_hex`, MLS
  `ciphersuite` (`0x0020` is post-quantum, also flagged by `post_quantum`), the `required_app_components` every member
  must support, and each roster device's `account_pq_key_hash_hex`, verified against its leaf. A device has none until
  its leaf is tagged with its slot. A newly linked device's leaf keeps the key it was linked with until that device
  takes the account key and refreshes its leaf on a later maintenance pass, so the keys can differ for a while after a
  link; its own `account_pq_key_hash_hex` and KeyPackage slots change first.
- `account_pq_key_hash_hex` is the account post-quantum key this device's own proofs carry.
- `key_package_slots` lists the primary (`0x0001`) slot first, then each configured secondary ciphersuite's slot, with
  whether it is `published`, its event, `replacement_pending`, and the account key its current KeyPackage carries.
- Keys are SHA-256 hashes in lowercase hex, as `peer_pq_key_alerts` shows them; show a short prefix side by side. The
  read returns no secret. Re-read it on `LinkedDevicesChanged`; it is not otherwise evented.

Chat history from another device: each imported `TimelineMessageRecordFfi` names its source in `imported_from`, and
`chat_history_imports(account_ref)` lists each held chat's history as `Receiving` (`retrying` once an attempt to get its
bundle failed) or `Imported`. Draw "Imported from <device>" where rows change from imported to live, and say "another device" for an empty
`device_label`. Re-read the list on `MarmotEventFfi::ChatHistoryImportsChanged`, which fires whenever its answer
changes, a source device's rename or removal included; re-read rows on `LinkedDevicesChanged` for their new names.

`rename_linked_device(account_ref, slot_id_hex, label)` renames any of the account's devices, this one included, with
one roster commit in the device group:

- Only the label changes. It is at most 64 bytes of UTF-8; an empty label clears it.
- It is refused with nothing sent (`MarmotKitError.Refused`) while device groups are off, for a label that is too long,
  without a device group, for a slot the roster doesn't list, and while the device group has an earlier change of this
  device's in flight (`device_group_busy`). Retry that last one later; a commit then could build on a roster that is
  about to change.
- A rename whose commit loses a fork is made again on a later maintenance pass, unless another rename or settings edit of that device
  won; that one stands. Show the label `linked_devices` returns after `LinkedDevicesChanged`, not the one the user typed.

`update_linked_device_settings(account_ref, slot_id_hex, add_to_all_chats, bring_history, keep_while_inactive)`
changes any linked device's supplied settings, this device included. Each setting is optional: omitted values come
from the current roster on the account worker, so changing one toggle does not restore another from a stale screen.
A patch that still matches after earlier-edit recovery sends no new edit. Enabling **Add to all my chats** permits
eligible direct post-link Adds while that flow is still adding, and gap filling under its conditions; turning it off
does not leave joined chats. The approving device's direct post-link pass sends no gap-fill claim (kind 458), so
other devices leave a newly linked device to it, in the chats it is in, while it is active: for up to a week after
the link, until two hours pass without a heartbeat from the approver. The approver does not add the device to a chat
another device holds a live claim for. This prevents competing Adds in the usual case only: a claim that arrives late
at the hand-off, or a device running a version before this rule, which gap-fills at once, can still race the
approver; selected-parent presence checks and ordinary branch selection still apply.
**Bring chat history** applies to future sibling Adds and transfers still owed; enabling
it does not backfill chats already joined or recreate a transfer discarded while it was off. **Keep while inactive**
stops automatic removal of an `Inactive` device; it does not stop the mark, explicit removal or sign-out.

Automatic chat Adds can wait for compatible private KeyPackages. Held packages that satisfy stock time checks
but lack a capability a waiting chat requires do not cover that chat's need: while the issuing device's leaf in the
device group advertises what the chat requires, this device asks it for more, and the compatible packages it hands
over complete the Add. The older packages stay for chats they fit. A device whose leaf does not advertise the
requirement is not asked on that chat's behalf; its own upkeep still stops counting packages that no longer
advertise its current capabilities and hands over compatible replacements. An issuer holding as many issued
packages as it keeps answers with packages it already handed over, so the chat can wait for older stock to expire.
Repeat requests for an unchanged unmet need keep their hourly throttle; an increased need can make a request due
at the next upkeep. Progress depends on the issuer and device group being available, with no fast or guaranteed
discovery deadline for this wait.

On the editing device, new automatic Adds and history transfers wait for a differing local setting intention to
settle. Existing history debt keeps its original expiry; once ready, a history setting that is off discards that debt.
This does not recall deliveries already handed off or change what another device sends before it learns the edit.

A linked device added to a chat with a private KeyPackage that expired before it opened the Welcome can never join
that copy. Once that device has been heard from for an hour after the expiry, a sibling removes its unused leaf
and gap filling adds it again, so the chat shows a removal and an Add of the same account's device. **Bring chat
history** applies to that Add as to any other. A device that joined but never updated its leaf in the chat is
treated the same way. A device not heard from since the expiry keeps its leaf, and a restart of the sibling that
would remove it starts that hour again.

A rename and a settings change share one recovery record. Before accepting another edit of that device, the runtime
tries the existing recovery of an earlier lost edit and re-reads the roster. Retry `device_group_busy` only while it
remains unsettled. A successful no-op never leaves an opposite lost intention to apply later. A competing user edit
of that device wins as a whole, even if it changed a different toggle. Once an edit is retired because another edit
stands or the device leaves the roster, a later branch that removes that rival does not restore the retired local
choice. To apply it again, edit the device once it is listed in the selected roster. Refresh the displayed label and flags on
`LinkedDevicesChanged`. These commands remain behind the device-group development gate.

### Explicit local device-group reset before fresh pairing

`DeviceLinkSnapshotFfi.device_group_stalled` says this device can no longer catch up with its device group: automatic
recovery gave up on a change it missed, or its copy is unrecoverable and automatic rejoin is not underway. It cannot
see or clear an `Inactive` mark, and its siblings remove it about 90 days after they last heard from it. Offer the reset
below, then fresh pairing. Re-read on `DeviceLinkChanged`, which fires when it changes.

Offer `reset_device_group_for_repair(account_ref)` only after the user chooses
to discard this device's local hidden device-group copy. It keeps account credentials, the stable device slot and
ordinary chats, history, drafts and settings. It abandons old link-bound preparations; retained shared values and
security decisions can synchronize again under ordinary rules. It sends no removal and repairs no ordinary-chat
membership. It is separate from sign-out, account removal and a Move. An already unlinked
device cannot use it to bypass removal.

Reset acts on this device, not the other slot named by a sign-in row. Check both devices before choosing which local
copy to discard. If the approver still lists this slot, fresh admission can remain refused; removing that slot writes
removal evidence and is not a universal shortcut back in. If no other device retains the old group, a later first
link can create a different group: its discarded roster continuity is not restored. Independently retained local
backup/security records are kept.

The returned link snapshot has no trusted old copy to restore. Reset does not publish a new KeyPackage. Use the normal
`rotate_key_package(account_ref)` publication action, then start a fresh code-comparison flow and confirm on both
devices; the fresh Welcome can join the same group id under the existing exact sender/group/KeyPackage checks. Reset
alone does not guarantee admission: the approver may still list the slot or its old leaf, reject it, or be full.
Existing duplicate, removal, capacity and authentication rules still apply. Cancellation or failure after reset can
leave needs-link; a restart before confirmation can require a new exchange. A fresh link already confirmed retains
its existing durable Welcome-wait/restart rules. Retained chat data guarantees neither current membership nor missing
history backfill, and admitted work is not recalled.

Active pairing, an unfinished Move or unsettled native device-group work refuses with `device_group_busy`. Ordinary
settlement may unblock it, but no deadline is promised. No trusted copy returns `no_device_group`; the command never
creates a link or a new device slot. Rebuild matching native/generated bindings for the additive action and sign-in
field. Actual app display adoption is separate.

### Moving this device to another device group

Start the same compared-code linking flow on a device that already trusts a
device group to move only that device. Keep showing the existing group while `DeviceLinkSnapshotFfi.moves` is
`WaitingForWelcome` or `Joining`. Joining the destination alone does not switch trust: `Made` requires this device's
first selected authenticated change there. Its trust then switches once, with ordinary full small-state synchronization
at unchanged versions. Chats and chat membership stay in place; the move does not promise delivery between the two
device groups.

At most one confirmed move link is kept, with its Welcome expectation while that Welcome is pending. After restart
another code comparison can begin, but if the earlier move is still pending at confirmation the new exchange ends
before this device sends its Confirm (`LinkFailed` locally, `CannotLink` on the answering device). The earlier link
and any still-live expectation stay unchanged; no second link approval or Add is made.

If this device moves while another device's link it approved is still pending, its old local prompt can end as failed
and its automatic chat additions can be skipped even if the other device joined. Finish that link before moving when
its completion and chat additions matter. Moving does not undo the other device's admitted membership.

Each move has an opaque `move_id`. `old_siblings` names recognized devices left in the old group; while
`question_suppressed` is true, offer to link that device here rather than treating its sign-in as unknown.
`dismiss_device_group_move_sibling(account_ref, move_id, slot_id_hex)` ends only that local recognition hint; it does
not remove or link a device. A later confirmed link or selected departure ends the hint too. Slots in
`overridden_rejection_slots` were already devices in the destination, so that destination entry took precedence over
an old rejection. Moves carry rejected slots with their original ages, never rejected KeyPackages.

`LinkedDeviceStatusFfi::Moved` is the old group's own status for a moving device; its cleanup leaves the device's
ordinary chats alone. Already admitted old-group traffic may finish through normal delivery rules before local old-group
storage is forgotten; there is no immediate-quiet deadline or cancellation promise. Several old siblings can race
cleanup, costing extra Commits and convergence passes under normal branch selection. A known failed link before Made
forgets only the destination and keeps old trust. An unrecoverable destination keeps that trust while ordinary repair
applies; it may stay pending indefinitely and need manual local recovery. While pending, this device cannot confirm
another move or answer new pairing Requests. Corrupt or unreadable local move facts can
fail progress/status reads and need manual local recovery or reset followed by a fresh compared-code link. Do not
infer an unlinked state or expect an unlink notification for those errors, and never reconstruct old trust.
Recognition hints suppress questions only on the mover. Old siblings can ask “Was this you?” after cleanup; the user
can dismiss that prompt. An old in-flight chat Add can leave a membership leaf whose Welcome no longer reaches this
device. Automatic gap filling may not replace that leaf; manual chat membership repair can be needed. Moving adds no
duplicate-leaf cleanup or recall of admitted Adds.

### This device unlinked

When another of the account's devices removes this one with `remove_linked_device`, the account stops on this device
once it reads the removal, and nothing more is sent from it (mdk#2628):

- `MarmotEventFfi::DeviceUnlinked { account_id_hex, account_label }` fires once, after the account is signed out. From
  then on the account's `AccountSummaryFfi` has `unlinked` and `signed_out` set, and both stay set.
- Show that this device was unlinked from the account, and stop showing its local history.
- Signing in to it, logging in to it or importing its key fails with `MarmotKitError::AccountUnlinked`. Offer `sign_out_and_wipe`, which skips leaving the
  account's chats and deleting its KeyPackage slot, since the other devices did both. Signing in again is then a new
  sign-in that links this device anew.

### Signing out with linked devices

`sign_out_and_wipe` signs out through the account's other devices when this device has a linked device that is not
signing out too (mdk#2628):

- It first records in the device group that it is leaving and waits for that to settle, which can take about 30
  seconds; show progress. It then leaves only the chats no other device can take it out of, deletes its KeyPackage
  slot and wipes. The other devices remove it from the device group and from the rest.
- `WipeOutcomeFfi.groups_left_to_siblings` counts the chats it left to the other devices; `groups_left` counts those it
  left itself.
- When it can't ask them in time, it tries to leave every chat itself, reporting any it can't in
  `group_leave_failures`, and sets `siblings_not_reached`. Tell the user their other devices couldn't be asked, and
  that those devices may still list this one until the user removes it from one of them.
- The other devices list it with `LinkedDeviceStatusFfi::Leaving` until they remove it, then drop it.
- If the app is closed or killed before the wipe, the next start removes the account from this device and does not
  repeat the other steps.

Signing out is device-only and does not submit an account-wide Leave decision. An active admin cannot self-remove, so in
a chat the account administers with another account, where none of its other devices has a leaf, signing out steps the
account down first and then leaves (mdk#2818), with or without linked devices. One wait of about 30 seconds covers all
such chats; show progress. Each counts in `groups_left` only once this device sees its removal; otherwise
`group_leave_failures` says why: the step-down was not accepted in time, the account is off the admin list but its
removal was not seen in time (it stays a member), or the account became the chat's last admin. A blocked leave ends that
chat's wait. A chat this device was already leaving gets nothing new and joins the same wait. This device keeps its
leaf, and the sign-out reports the chat, where the account is the last admin, where another of the account's devices
stays in the chat, and once its device group removed it during the sign-out. An eligible sibling can still remove this
device while the account remains an admin.

Sibling assistance requires a trusted device group with another Active or Inactive device and this device's own
roster entry already carrying its tag signature key. Removal also needs a chat that supports same-account device
removal and the required tagged leaves;
`groups_left_to_siblings` is a handoff, not a completed-removal receipt. Outside admin chats, `groups_left` counts
successful local leave calls, not confirmed membership removal. The call still attempts local account deletion after remote leave
failures. Show the chats in `group_leave_failures` and check `local_cleanup.completed` independently; local cleanup
completion does not establish that this device left every chat.
A queued member Leave appears in `group_leave_failures`.

### Overdue KeyPackage refresh

While this device trusts a device group, it announces each KeyPackage in its own roster entry before publishing it, so
a device group that can't take that Commit holds the refresh back. `key_package_refresh_overdue(account_ref)` is true
once the KeyPackage this device would publish is still unannounced and its slot's newest publication is a week old.
Inviters stop treating the device as fresh at 30 days, so tell the user. A routine refresh never shows, and neither
does one that is announced but failing at the relays. Re-read on `MarmotEventFfi::KeyPackageRefreshOverdueChanged`,
which carries no device or group identities and, with device groups on, also fires once each time the account's worker opens or reconnects.

## Unrecognized sign-ins

`unrecognized_sign_ins(account_ref)` returns sign-ins of this account that this device does not recognize as
`UnrecognizedSignInFfi` records, for a "Was this you?" prompt:

- Each is a fresh, valid KeyPackage of the account in a slot that neither this device nor its device group's roster
  knows. The earliest to appear comes first.
- `before_this_device` means this device's first check found it, so it was signed in before this device: ask whether
  the user still has it, with `last_seen_at`. For any other, ask whether it was them, with `client` and
  `appeared_at`. `client` is display only.
- `state` is `Prompt`, `NotNow`, or `LinkedElsewhere`/`RejectedElsewhere` when another device answered while the
  prompt waited here. `linked_by_slot_id_hex` names the linking device for `LinkedElsewhere`.
- `previously_linked_here` adds context only when this device retains a made approval for that slot in its current
  trusted group but its settled selected roster no longer lists it. Offer “A slot previously linked here is missing
  from this device's current device list. Open both devices to check the link.” It does not authenticate the current
  publication or prove permanent loss. Known local removal/rejection or matching retained departure evidence suppresses
  the context, conservatively including older departures of the same slot/key. Incomplete records, expired evidence,
  slot reuse and discovery also bound it. False means no affirmative local context, not “never linked.” Keep existing Not now/dismiss behavior; silence/decryption failure is not a reset
  signal. The user can explicitly choose [local reset](#explicit-local-device-group-reset-before-fresh-pairing).
- `other_pq_key` means its KeyPackage carries another post-quantum key than the account's, or none, so contacts who
  pinned the account's key will see a security warning. Offer "Another device is using your account. Link it, or your
  contacts will see a security warning." and lead "that was me" into linking it from this device, which hands it the
  account's key. It is set only while this device holds that key in a post-quantum device group, where linking fixes
  it; it is always false with a classical device group.
- `answer_sign_in(account_ref, slot_id_hex, response)` takes `NotNow`, `Reject` or `Dismiss`. `Reject` drops the sign-in
  from this device's list and records its slot as rejected in the device group's roster; with no device group yet, it
  waits on this device. On another device, a new sign-in whose prompt still waits there turns `RejectedElsewhere` and
  stays until `Dismiss`; one put off with `NotNow`, or found before that device, leaves its list. `Dismiss` only ends a
  prompt another device answered. Linking one is device pairing's.
- The account checks at open, every six hours, and soon after one of its KeyPackages arrives live.
  `check_sign_ins(account_ref)` checks now and returns the list after the check.
- Re-read on `MarmotEventFfi::UnrecognizedSignInsChanged`, which carries no slots. With device groups on, it also fires once each time the
  account's worker opens or reconnects, so it may fire with no visible change.
- `start_fresh(account_ref)` is "No, start fresh" when the user no longer has the devices the first check found: every
  sign-in from before this device is answered `NotNow`, now and when one is listed later. It rejects nothing and
  raises no compromise warning, so one of those devices can still link this one. It is refused before the first check
  (`sign_ins_unchecked`) and once this device trusts a device group (`device_group_exists`). `started_fresh` says
  whether the device did so and still has no device group: say that only chats it is invited to from now on are here.
  Re-read it after `start_fresh` and on `LinkedDevicesChanged`.

## Compromise warning

`compromise_warning(account_ref)` returns the account's open compromise warning on this device as
`CompromiseWarningItemFfi` records, the earliest gathered first. An empty list means no warning is open:

- Each item means someone holding the account's signing key, or a session with its remote signer, published where the
  account's devices did not. `RejectedSignIn` is a sign-in answered This wasn't me, on this device or another;
  `ForeignOwnSlotKeyPackage` is a KeyPackage this device found in its own slot that it did not make, with its
  `key_package_ref_hex`. Only the device that found it warns of it, and it has replaced it. `slot_id_hex` and
  `occurred_at` say where and when.
- Later releases add reasons. Show one the app does not know as a generic one.
- The warning gathers this device's rejections and those in its device group's roster, so a rejection made on another
  device warns here too. Rejections already in the first roster this device trusts count as seen: the user saw them on
  the devices that were there. A rejected sign-in leaves the warning once its slot is linked as a device.
- `dismiss_compromise_warning(account_ref)` marks everything the warning gathers as seen, on this device only. It stays
  closed until a new rejection arrives, and a rejection that branch selection drops and brings back stays seen.
- The app writes the wording, and never says the account's devices stopped them.
- Re-read on `MarmotEventFfi::CompromiseWarningChanged`, which carries no slots. With device groups on, it also fires once each
  time the account's worker opens, so it may fire with no visible change.

## Peer key alerts

`peer_pq_key_alerts(account_ref)` returns the peer key alerts on this device as `PeerPqKeyAlertFfi` records, the
earliest first. This device pins each peer account to every post-quantum key it verifies for it on first contact, and
each key the user confirms since; an alert names a peer later seen with another key, or with none while pinned. That may
be someone holding the peer's signing key, a contact who lost their key, or another of the contact's devices that does
not hold its account's key yet, so ask the user to check with them:

- `KeyPackage`: the KeyPackage was not used to invite; an account left with none reports `InvalidKeyPackage`. A
  KeyPackage with no key raises no alert while another of the account's is used.
- `Welcome`: `accept_group_invite` fails with `MarmotKitError::PeerPqKeyUnconfirmed` until the key is confirmed; the
  invite stays pending.
- `Commit`: another member added or replaced the leaf; the change applied. The alert leaves with the leaf, or with the
  group when this device's copy of it ends.
- `confirm_peer_pq_key(account_ref, peer_account_id_hex, observed_pq_key_hash_hex)` adds the key seen to the account's
  pinned keys and drops the account's alerts for it; a held invite is accepted once each of its keys is pinned.
  `dismiss_peer_pq_key_alert` hides them and keeps the pins. A key the contact's devices all moved off is unpinned by
  itself.
- Re-read on `MarmotEventFfi::PeerPqKeyAlertsChanged`, which carries no peer or group. The list is the account's last
  published state: it waits for no running work, such as a catch-up, and can miss an alert that work raised but has not
  published yet. Until the opening account publishes its first state, the call waits for it.
  `accept_group_invite` checks the keys itself.

## External ratchet-tree invite consent

When an incoming Welcome carries its ratchet tree by reference and none of its locators belong to the deployment's own media servers (`MarmotDeployment::new_group_media_endpoints`), MDK does not contact those external hosts automatically. Instead, it persists the invite without consuming any KeyPackage and surfaces it for explicit user consent:

- `pending_external_tree_invites(account_ref)` returns the consent-pending invites as `PendingExternalTreeInviteFfi` records, oldest first, with no network I/O. Each record includes `delivery_id_hex`, `transport_sender_hex` (when sender-identified), unverified group metadata (`unverified_group_id_hex`, `unverified_group_name`, `unverified_group_description`), deduplicated display-safe `external_hosts` (show `unicode` beside `ascii` when they differ), `blob_size`, `received_at`, and `available_until`.
- Before calling `accept_external_tree_invite(account_ref, delivery_id_hex)`, show the user the `external_hosts` that will be contacted and explain that the group metadata cannot be MLS-authenticated until the fetch succeeds. On success, MDK fetches and verifies the ratchet tree off the account worker and returns `ExternalTreeInviteAcceptOutcomeFfi` (`Joined`, `RejoinOfferCreated`, or `AlreadyProcessed`). On transient network failure, the invite remains pending and retryable; if expired, MDK removes it and records an expired-invite notice.
- `decline_external_tree_invite(account_ref, delivery_id_hex)` removes the pending invite and marks only its delivery wrapper rejected without contacting any external host or consuming any KeyPackage.
- Re-read on `MarmotEventFfi::PendingExternalTreeInvitesChanged`, which carries no host, sender, or group.

## Linking a new device

After pairing reaches `Linked`, read `chat_progress` on each `DeviceLinkChanged`. Each entry identifies the new device by
`slot_id_hex`. On the approver, `remaining` counts eligible chats that still need an Add. On the new device,
`on_new_device` is true and `remaining` counts expected chats that have yet to join locally. Show the joining banner while
that count is positive. Zero means complete for the reported `total`. The total can change as the approver's chats change.
`closed` counts the approver's chats that take no device of this account, which `total` leaves out, so the new device can
say how many stayed behind; the approver lists them, each with its reason, through `chats_closed_to_linked_devices`.
An absent entry means progress is unavailable, including before a complete report arrives, with older peers, after opt-out,
or when the direct-add window expires. History import and chats known only to other siblings have their own lifecycles.

Linking a new device of the account shows the same seven emoji on both devices, and each user confirms.
Interactive pairing calls return a `DeviceLinkSnapshotFfi`. A runtime with device groups off refuses those calls
with `pairing_unsupported`.

- The new device calls `start_device_link(account_ref)` and shows `new_device`: `WaitingForAnswer` (ask the user to
  open the app on a device already signed in), then `Comparing` with the code. Offer "They match"
  (`confirm_device_link_match`), "They don't match" (`report_device_link_mismatch`) and cancel (`cancel_device_link`).
  It then shows `WaitingForOtherDevice`, `Joining`, and `Linked`, or `Ended` with a reason.
- A device already signed in shows each entry in `prompts`. `Comparing` shows the code; offer a label field, "Add to
  all my chats" and "Bring chat history" (both on by default), Link device (`link_device`), "They don't match"
  (`report_device_link_prompt_mismatch`) and Not now (`decline_device_link`). After Link device it shows `Linking` until
  the new device's first change in the device group arrives, then `Linked`; with none within an hour, the device is
  removed again and both sides show `LinkFailed`.
  Other states say why Link isn't offered, or `AddedElsewhere`: "<device_label> was added by <added_by_label>".
- Codes that differ can mean that someone is interfering, so each "They don't match" call makes both devices show
  `CodesDiffer`, the other one once the report reaches it. After cancel or Not now, the other device shows only
  `CancelledElsewhere`.
- Post-quantum is on by default, so a first link founds the device group only at `0x0020`, with no classical
  fallback.
  The refusal names the device whose app must update. The prompt shows `UpdateNewDevice` when the new device offers only
  a classical KeyPackage, or `UpdateThisDevice` when it asks with a post-quantum suite this device lacks. A new device
  whose post-quantum request is refused before any answer ends with `UpdateOtherDevice`. A device group from before
  post-quantum linking keeps linking classical-only devices, and refuses post-quantum ones until it is relinked.
- Each emoji carries an English `description` for screen readers. Users compare the pictures, not the descriptions.
- `device_link_snapshot(account_ref)` drives pending pairing work and returns the interactive view. Re-read on
  `MarmotEventFfi::DeviceLinkChanged`,
  which carries no device, session or group identities. With device groups on, it also fires once each time the
  account's worker opens or reconnects. Live comparison sessions are lost then; admitted moves resume from durable progress. Inspect `moves`
  rather than assuming an interrupted comparison undid an admitted move.
- For an incoming-link notice, use `device_link_activity(account_ref)` on initial load and after
  `MarmotEventFfi::DeviceLinkActivityChanged`, which fires before the worker waits on an external signer to send
  its reply. `DeviceLinkChanged` keeps its timing for the interactive snapshot. It reads the latest published activity without driving pairing or invoking an external signer.
  A missing value means the view is unavailable, including when device groups are off. The list can be empty
  before the worker first checks for attempts. Entries omit comparison codes and roster identities. `Linking` and `Linked`
  come only from links this device approved; an attempt for a device another device added is omitted unless this device has
  attempt-level evidence about it (it ended, was superseded, or was a move for a slot already listed), so a `Pending` entry
  can disappear once another device adds the new device.
- On an approving device, `pending_post_link_sender_work(account_ref)` returns `bool` reporting whether outbound
  post-link sender work is still pending or in flight: owed sibling Welcomes (`kind:461`) or outbound chat history
  deliveries (unsent, queued or unresolved in-flight sends, or Blossom uploads). Host apps that pause maintenance in
  the background should keep maintenance resumed while this returns `true`, even after `LinkChatProgressFfi.remaining`
  drops to `0`; this value can stay `true` for days while a relay or Blossom server is unreachable, so hosts must cap
  how long they stay awake for it. Always `false` while device groups are off or no device group is trusted (except while an
  already-started detached Blossom upload is still winding down). Re-read on
  `MarmotEventFfi::PendingPostLinkSenderWorkChanged`, which when device groups are enabled fires once each time the
  account's worker opens or reconnects (whatever the answer) and on active/idle transitions (clearing once all owed
  Welcomes and history deliveries settle); when device groups are disabled, no event is emitted. The answer itself is
  read from local state without a network round-trip, though a cold read before the account's worker is running
  reconciles and starts the worker, which activates its relay transport.

## Backup recovery and background conditions

Backup setup and manual restore need device groups, which every constructor turns on
(see [device groups](#device-groups)). A runtime with device groups off refuses every backup call with
`roster_unsupported`. MDK owns backup selection, due work, download limits, import validation and membership checks;
the host supplies platform facts, renders status and obtains recovery words from the user.

Use `beginRecoveryWords(accountRef)` to generate 24 new BIP-39 words for Recovery Key v2 backup setup (`MLKEM768-X25519` / `HKDF-SHA384` / `ChaCha20Poly1305`, stored as tagged `0x02 || ...` `recovery_public_key`). Display them once, then ask for the
words at the two returned **1-based** `confirmPositions`, in order, and pass those answers to `confirmRecoveryWords`.
`cancelRecoveryWords` forgets the pending setup; `backupSettings` reads selected account settings. Existing unreplaced
32-byte v1 roster keys continue writing v1 backups until replaced with new 24-word v2 words.
`turnOffBackups` disables future account backups without deleting existing archives. A refused confirmation keeps the
words for another try, except `recovery_words_not_started`: there are none to confirm, so begin again. After any other
error the words may have been accepted all the same, and nothing shows for certain which words are current. Have the
user keep these words and any earlier ones. Read settings again rather than treating a submitted choice as settled.

Report `setRuntimeBackupBackgroundConditions(wifi, charging)` once per runtime, before workers exist and on
changes. Background writer work requires **both Wi-Fi and charging**. Reports survive account-worker restarts; a new
runtime starts closed. An admitted pass settles after false, while later passes wait. The account-shaped
`setBackupBackgroundConditions` remains a compatibility wrapper that validates the active account before reporting
the same runtime-wide facts and never starts its worker. Manual restore is independent.

An OS background task can await `runDueBackupPass(accountRef)`: it joins the current pass or tries ordinary due
admission once. The admission wait includes other queued work and startup catch-up. `NotStarted` admits nothing;
`FinishedAttempt` means the pass's serialized settlement attempt and
credit release ended. It is not a publication-success receipt, forced backup, future-due wait or whole-runtime idle
barrier. Cancelling this caller detaches its wait; worker stop/replacement returns `TransportClosed`. The host
bounds its OS execution opportunity, since a queued caller's wait has no additional timeout, and supplies fresh facts
to each new runtime. Disabled device-group support returns
`NotStarted` without starting a worker; the fact-report method itself is local and available.

`beginBackupRestore(accountRef, words)` starts one manual history-only operation per account and returns its status, accepting both 24-word Recovery Key v2 and legacy 12-word v1 phrases.
Old words remain usable independently of the current backup key; restore never enables backups or changes that key.
Only chats whose current selected MLS tree contains this device's own leaf can receive history. Unknown chats retain
private availability metadata, without creating or joining a chat. After a real join, `backupHistoryAvailability`
returns words-again hints for that current chat (`recoveryPublicKeyHex` is variable-length hex: 2,446 chars for v2 `tagged_pk`, 64 chars for legacy v1). Archived preferences and invitation decisions are not applied.

Use `backupRestoreStatus` or `watchBackupRestore` for aggregate progress. A watch offers its initial snapshot once and
then `next` updates; closing it does **not** cancel work. `Complete` means eligible work settled, not that all history
was found or that a backup pointer existed. `Partial` retains committed history; `Unavailable` can require a later
manual retry. Availability revisions wake the same watch; read the current chat's hints again. Operation tokens are
opaque, ephemeral, account-scoped strings: return the exact token to `cancelBackupRestore`. A stale valid token returns
false and cannot cancel a newer operation; malformed tokens are rejected. Cancellation and shutdown release owned
secrets and leave committed history intact. Retry explicitly with the words again; there is no durable secret-backed resume.

Timeline pages and prepared conversation rows expose `historyImportProvenance`: `Device` carries a device slot,
`Backup` carries an archive identity. Render backup rows as restored from backup, never as an unnamed device. The
archive identity does not prove original writer, historical authorship or historical membership. The legacy
`importedFrom` field remains sibling-only; its absence alone does not identify live rows.

Never persist, log or include recovery words in diagnostics. Clear host-owned input and displayed copies promptly.
MDK guards its owned queued phrases and confirmation answers and zeroizes managed secret buffers on release; generated
Swift/Kotlin strings, caller copies and upstream parser/hash/compiler scratch are outside that guarantee. Dropping a
managed string does not promise erasure. Do not log whole DTOs even when a particular Rust Debug implementation redacts them.

## History may be incomplete notices

Automatic recovery stops retrying an obligation after a fixed budget of attempts that
recover and certify nothing. Each such parked occurrence is a notice the user should see
as "history may be incomplete":

- `history_notices(account_ref)` returns `HistoryNoticeFfi` records, oldest first: an
  opaque `notice_id`, a `HistoryNoticeCauseFfi` for the host's wording, `group_id_hex`
  for a group-scoped occurrence (an epoch gap) or `None` when the account as a whole is
  affected (delivery or notification loss, incremental or explicit history), and an
  optional `parked_at_ms`. It reads local durable state and never touches the network.
- `group_recovery_status` sets `history_may_be_incomplete` and lists the group's own
  `history_notice_ids`. Show a banner in that conversation; account-wide notices belong
  in an account-level surface instead.
- `MarmotEventFfi::HistoryNoticesChanged` fires when a notice appears (recovery parked),
  disappears (new evidence re-armed recovery, or it was dismissed), or is replaced. Re-read
  the list; a group whose own notices changed also receives `GroupStateUpdated`.
- `dismiss_history_notice(account_ref, notice_id)` records the user's decision durably,
  as its own outcome and never as recovered history. It returns `false` for a stale id;
  re-read and show the current notices. After a delivery-loss dismissal the transport
  cursor can advance again once no loss recovery remains pending.

Do not dismiss on the user's behalf, and do not persist `notice_id` as a group or
account identity: it changes whenever recovery re-arms. A dismissed occurrence never
comes back, but genuinely new evidence can raise a new notice: new loss, a higher missing
epoch, a later startup's incremental comparison, or a new explicit repair. Explicit
full-history repair remains available and can still complete parked history that its
comparison of the retained window certifies. Notices carry no relay, message or key identities; keep them out of
analytics. C callers: see the [C guide](../marmot-c/README.md#history-may-be-incomplete-notices).

`account_recovery_status(account_ref)` returns `AccountRecoveryStatusFfi`: the groups whose
history is still being fetched (`catching_up_group_ids_hex`), whether the inbox's is
(`inbox_catching_up`), and every notice as `history_notices` lists them. Show the first two
as "catching up" and re-read on `MarmotEventFfi::RecoveryStatusChanged`. The recovery
runner supplies those fields. Current epoch-gap exhaustion emits `EpochGap`. Other cause
labels preserve compatibility; keep exhaustive switches. `HistoryNoticeCauseFfi::UnprovenHistory`
is no longer emitted: the recovery runner retries a route whose relays could not prove its
history quietly, on a growing interval, and raises a notice only for evidence that messages
are missing.

When a Welcome installs a new copy of a group in place of this device's old one (an automatic
rejoin after the old copy could not be repaired, a reentry after a trusted removal, or a fork
discarded with the user's consent, whose old copy may still have worked), the group gets one `HistoryNoticeCauseFfi::BeforeRejoin` notice: messages from before the
rejoin that the device had not received are unavailable, and recovery stopped fetching
them. A restart raises no second one, dismissing it retires nothing further, and a later
rejoin raises a new one.

Durably and natively `Unrecoverable` copies start authenticated automatic rejoin in the existing account workers.
Hosts use the existing Repair action to rearm an eligible parked episode; restarting alone does not reset its budget.
A reachable eligible admin and eventual delivery are required. Usable forks still need explicit replacement
consent, and pruned epoch secrets are not restored. See the
[automatic rejoin contract](../../docs/marmot-architecture/invitation-recovery.md#automatic-rejoin-of-an-unrecoverable-copy).

## Sibling device-group chat healing

When a linked device's copy of a chat lags behind or forks from another trusted device of the same account, MDK can
heal the chat through the account's trusted device group:

- `request_sibling_chat_resync(account_ref, group_id_hex)` triggers a manual healing episode for `group_id_hex` (opaque
  variable-length MLS `GroupId`, not the 32-byte Nostr routing handle). It attempts to broadcast a read-only probe
  inside the account's trusted device group and returns the updated `GroupRecoveryStatusFfi`. Calling it again while an
  unexpired `Probing`, `AwaitingGrantConfirmation`, `Granted`, or `AwaitingConfirmation` episode is already in flight
  is idempotent and returns the current status without issuing a duplicate probe. Check `sibling_recovery.state` on a
  successful return: it may already be terminal (`NoHealthySibling` when the roster has no linked siblings, or `Failed`
  if publishing the probe failed) rather than `Probing`. It fails with `MarmotKitError::Refused` carrying
  `roster_unsupported` (device groups disabled), `not_trusted_device_group` (no trusted device group yet),
  `device_group_forbidden` (`group_id_hex` names the device group itself), or `sender_not_tagged` (this device's leaf
  does not carry its device tag yet; retry after device-group sync settles).
- `confirm_sibling_chat_resync(account_ref, group_id_hex)` explicitly confirms a pending pre-grant offer while
  `sibling_recovery.state` is `AwaitingGrantConfirmation` (including superseding an expired grant that retained the
  signer), signs and sends its `grant`, and returns the updated `GroupRecoveryStatusFfi`. Call it only after explicit
  user consent; it fails with `MarmotKitError::Refused` carrying `no_pending_sibling_recovery_grant`,
  `sibling_recovery_offer_expired`, `sibling_recovery_baseline_ineligible`, `roster_unsupported`,
  `not_trusted_device_group`, `device_group_forbidden`, or `sender_not_tagged`.
- `cancel_sibling_chat_resync(account_ref, group_id_hex)` cancels an active sibling recovery episode (`Probing`,
  `AwaitingGrantConfirmation`, `Granted`, or `AwaitingConfirmation`) without discarding the local chat copy and returns
  the updated `GroupRecoveryStatusFfi` (with `state` set to `Cancelled`). For a live `Granted` episode, the durable
  grant is marked cancelled while retaining its private KeyPackages and signers so any late `recovery_welcome` still
  requires fresh explicit confirmation via `confirm_group_rejoin`.
- `GroupRecoveryStatusFfi.sibling_recovery` holds `Option<SiblingChatRecoveryStatusFfi>` (`None` when no episode has
  run for the group), with `state` (`SiblingChatRecoveryStateFfi`: `Probing`, `AwaitingGrantConfirmation`, `Granted`,
  `AwaitingConfirmation`, `Healed`, `AlreadyConverged`, `RequiresAdminResync`, `NoHealthySibling`, `FallbackNip59`,
  `Cancelled`, `Failed`), `trigger` (`SiblingChatRecoveryTriggerFfi`: `Manual`, `Unrecoverable`, `Automatic`),
  Unix-second timestamps `started_at` and `updated_at`, `confirmed_missing_own_message_ids`, `delivery_unverified`, and
  `requires_admin_resync`.
- Re-read `group_recovery_status` on `MarmotEventFfi::GroupStateUpdated`. Keep the two confirmation states distinct in
  host UI: `AwaitingGrantConfirmation` is pre-grant consent before a sibling replaces this device's leaf (confirm with
  `confirm_sibling_chat_resync` or cancel with `cancel_sibling_chat_resync`), whereas `AwaitingConfirmation` is
  post-grant Welcome confirmation after a `recovery_welcome` has arrived. When `state` is `AwaitingConfirmation`,
  `SiblingChatRecoveryStatusFfi` does not carry a `welcome_id_hex` identifying a specific entry in `rejoin_invitations`;
  present the pending authenticated offers in `rejoin_invitations` (showing each offer's authenticated inviter) and
  require explicit user consent via `confirm_group_rejoin` or `decline_group_rejoin` before replacing a usable local
  copy.
- `confirmed_missing_own_message_ids` is reserved for host upgrade compatibility and is empty on new episodes
  (pre-existing local undelivered markers on disk remain preserved); `delivery_unverified` is a presentation-only flag
  indicating this usable local copy has own sent messages on the probed epoch whose delivery on the canonical branch is
  unverified, requiring user confirmation before replacing local state without marking individual messages undelivered.
  When `requires_admin_resync` is `true` (or `state` is `RequiresAdminResync`), no sibling holds authority to heal the
  chat and an admin re-sync is needed. Keep message ids out of logs and analytics. C callers: see the
  [C guide](../marmot-c/README.md#sibling-device-group-chat-healing).

While unresolved epoch-gap recovery covers a group's current local epoch, the group may
have moved past this device. Group changes (invite, remove, admin changes, profile, image,
retention, disbanding and app components) then fail with `MarmotKitError::GroupCatchingUp`:
a change committed from a stale epoch can split the group for everyone. Messages and
leaving are not affected.

The check is advisory, because the evidence behind it cannot be authenticated. First run a
bounded targeted fetch with `catch_up_group(account_ref, group_id_hex, max_wait_ms)` (default
5 s, clamped to at most 30 s): it bypasses recovery backoff and cooldowns for that group's
routes alone, drains staged events oldest-first, and settles convergence within the budget.
If it returns `CaughtUp` or `NotBehind`, re-invoke the original group-change method once
without prompting the user. Only when it returns `StillBehind`, `TimedOut`, or `Cancelled`,
ask the user, for example: "This chat may be out of date on this device. Changing the group
now could split it for everyone. Wait for it to sync, or continue anyway?" To continue, call
`acknowledge_group_catching_up(account_ref, group_id_hex)` and retry the change. The
acknowledgement admits one change attempt at the device's current epoch, is consumed even
if that attempt fails, and is not persisted. Use the
strongest wording for invites: a member invited onto a branch that later loses is left
with a Welcome that no longer works. Without an acknowledgement, the check lifts once recovery catches the group up, automatic
epoch-gap recovery gives up (parks after exhausting return visits or its history notice is
dismissed), 24 hours pass since the gap opened, or the device moves past that epoch.
Scheduled self-updates also wait up to a day for the group to catch up, then proceed.

A group change counts as published once one group relay accepts it, and MDK keeps
retrying the other group relays with the same event. Until they accept it, members who
read only those relays cannot follow the group. Once a change has been owed to a relay for
two minutes (a healthy slower relay is retried after 30 seconds), group changes fail with
`MarmotKitError::GroupCommitUndelivered` (mdk#2255). `group_commit_delivery(account_ref,
group_id_hex)` returns the oldest change still owed to a relay, with the relays owing it and
`since` (when the first relay accepted it), or `None`. It is reported immediately, so a host
can show "not delivered to every relay yet" before the user tries a change; a `Some` result
alone does not mean the next change fails. No event announces delivery completing, so poll
while showing it. This check is advisory too, because groups
often list a relay that is gone for good: once the user accepts that members on those
relays may not follow, call `acknowledge_group_commit_undelivered(account_ref,
group_id_hex)` and retry. Like the catching-up acknowledgement, it admits one change
attempt and is not persisted. A change can need both acknowledgements; each survives the
other check refusing the attempt. Scheduled self-updates wait up to an hour for delivery,
then proceed.

A group relay can also refuse a change for good: too large for it, or any other final
answer (mdk#2333). MDK never retries that relay with the change, so members who read only
it may not have the change, and nothing heals it. `group_commit_delivery` then lists the
relay in `refusedRelays`, with `cause` `TooLarge` (and `sizeClass` when known) or
`Rejected`, and names that change ahead of any owed one. A refusal makes group changes fail
with `GroupCommitUndelivered` at once rather than after two minutes, and it keeps warning
until acknowledged: no later change, and no timer, ends it. The same
`acknowledge_group_commit_undelivered` call dismisses every refusal in the group for good,
across restarts too, so hosts can also call it from a "dismiss" action. A host can offer
to proceed, or to ask an admin to change the group's relays.

## File-backed media upload

Use `uploadMediaFiles` for private regular-file inputs instead of sending a
whole-file byte array across the binding. `uploadMediaFilesWithClientToken`
preserves durable local-send admission; probe `localSendStatus` after an unknown
outcome before another upload. Keep the host source valid until return, use one
`MediaFileTransferControlFfi` per operation, and explicitly cancel it rather than
only dropping the host's wait. Every source is copied into the account's
encrypted media store before PUT, and the ciphertext streams from that copy
without being written to disk. A source the disk cannot hold beyond the
attachment policy's disk reserve fails with `StorageFull` before anything is
uploaded; ask the user to free space.

Poll the control's `progress()` for a progress bar. It returns the `phase` with
its own `phaseBytes` out of `phaseTotalBytes`, for one file of the batch at a
time, and the `attempt`:

| `phase` | What happens | Bytes | `attempt` |
| --- | --- | --- | --- |
| `Preparing` | A source is copied. All sources are copied first. For `uploadMediaFilesWithClientToken`, a new token stages normally; an existing token reads the source to match it and returns the saved receipt without copying or uploading. | of the file | 0 |
| `Encrypting` | The digest pass over one copy. | of the ciphertext | 0 |
| `Uploading` | The ciphertext is sent to a group or fallback server. At the total, MDK waits for that server's answer. | of the ciphertext | 1 for the first server, then one more for each server asked, also when one is asked again |
| `Retrying` | Every server failed, and MDK pauses for a few seconds before it asks some again. | 0 of 0 | the attempts that failed |
| `Mirroring` | The upload succeeded, and it waits for its deployment copy (see below). A copy that is made in the background is not reported. | of the ciphertext | from 1 for each file |
| `Finishing` | Every file is uploaded, and the message, if any, is being admitted. | 0 of 0 | 0 |

The bytes start again at 0 whenever a body is sent again, so a bar over them goes
back then. A chat that changes its keys during an upload also starts again at
`Encrypting`. Later versions may add phases. `processedBytes()` is the older
count over copy, digest pass and transfer. It never goes back, so it stands
still during another attempt or a mirror and can't tell them from a stall.

Uploads return `MediaAttachmentReferenceFfi.sourceEpochIdentity`, a local branch
identity that must be preserved unchanged when saving a reference or passing it
to `sendMediaAttachments`, `sendTaggedMedia`, or `reactWithMedia`. A send requires
both the upload epoch and that exact branch to remain current. A branch change
can invalidate an upload even when the epoch number stays the same. References
received from peers or saved before this field existed have no upload identity:
re-upload their retained bytes before sending them. Downloads of those references
remain supported. This identity is local metadata and is never included in
`imeta` or shared with peers.

Cancellation observed before message admission starts prevents publication.
Admission is not interruptible once started, including while durable acceptance
is pending. File-backed uploads have no fixed worker-response timeout;
per-endpoint network deadlines still apply.

`maxFileMediaCiphertextBytes` includes a 16-byte AEAD tag for each attachment in
the batch. This is a finite implementation bound, not a claimed server maximum.
Uploads without an explicit endpoint override preserve usable `blossom-v1` group
endpoints in group policy order as primary targets (falling back to usable
deployment `newGroupMediaEndpoints` only if every group endpoint fails). When
the winning primary server is not in the sender's receiver-fetchable
`newGroupMediaEndpoints` subset (entries whose `.bin` fetch URL fits within
2,048 bytes), MDK runs a bounded, best-effort mirror of the same ciphertext and
upload key to a receiver-fetchable deployment server (preferring one also in
group endpoints; skipped when the primary is already receiver-fetchable in that
deployment; non-fatal on mirror failure). A file upload with more than 8 MiB to
mirror returns without waiting for the mirror, unless two such uploads of the
account are still being mirrored. Under `TrustedServersOnly`, automatic
fetch requires a server trusted by the receiver's deployment to hold the
ciphertext (alongside the receiver's category, network, sender, and size rules);
when trusted servers terminally miss the blob and another usable locator exists,
the attachment parks at `UntrustedHost` until explicit tap (whereas transient
trusted-server failures retain normal retry behavior). For a new message, MDK
asks the trusted servers a few more times while the attachment already shows as
`UntrustedHost`, so it may start downloading without a tap. See
[Encrypted media endpoints](../marmot-app/README.md#encrypted-media-endpoints)
for full routing, batch budget, and mirror metadata/retention details. A server
rejection or invalid descriptor (including an unsafe or overlong locator URL)
moves the upload to the next endpoint, with the same ciphertext and upload key.
MDK never falls back to the account key. Cancellation stops the operation. An
explicit endpoint override intentionally selects only that endpoint without
failover or mirroring. Receiver
acquisition streams large bodies into private files, resumes protected ciphertext
where valid, and authenticates before publishing bounded readable local assets.
The stored copy becomes the sender's local attachment once the message is
confirmed, with no retention budget. Preview limits and the legacy byte-array
API bounds are not increased.

See [the upload reference](API-GUIDE.md#marmotupload_media_files) and
[local-send ownership](LOCAL-SENDS.md). C hosts use the
[file-backed C inputs and control](../marmot-c/README.md#file-backed-media-upload).

## Bounded attachment history

Use the asynchronous attachment history page/version methods for canonical media-library
discovery. See [the native handoff](ATTACHMENT-HISTORY.md) for filtering, refresh,
removal and cursor ownership. `list_media` remains a compatibility API.
Custom reaction artwork uses the bounded `reactionAttachment` lookup with the
reaction event ID, followed by the same acquisition and local-read path as chat
attachments; see [reaction artwork](ATTACHMENT-HISTORY.md#reaction-artwork).

## Local attachment access

Use `attachmentLocalAssets` to locate verified retained bytes for visible source
slots, then `readAttachmentAsset` for bounded local chunks without network work.
See [the native attachment handoff](ATTACHMENT-ACCESS.md) for unavailable/EOF semantics,
source revalidation, host buffer ownership and integration guidance. For an OS surface
that needs a real file (package installer, share sheet, "open with", Quick Look), use
`openAttachmentHandoff` and release its lease when done; see
[handoff leases](ATTACHMENT-ACCESS.md#handoff-leases). A Manage storage screen reads
usage and largest-first listings, removes attachments in bulk and sets the opt-in
"Keep media" window; see
[Manage storage](ATTACHMENT-ACCESS.md#manage-storage). Acquisition
defaults on with bounded per-account policy. Native progress snapshots/subscriptions
and durable cancellation, retry, remove and download-again controls use the same source slots.

For host-owned thumbnails and other derivatives, `attachmentRemovals` returns
bounded source-slot removal identities with a durable cursor. A reset requires
full cache reconciliation before saving the cursor captured by that response;
see the [removal journal contract](ATTACHMENT-ACCESS.md#derivative-cache-removal-journal).

## Audit v5 recording and delivery

v5 replaces v4 as the audit format. `AuditLogSettingsFfi.enabled` remains the recording opt-in.
Account sessions and the live runtime write only `marmot-forensics-audit/v5` to
`audit-<engine_id>-v5.jsonl`; no new v4 files are written, and existing v4 files remain on disk.
Hosts that record audit logs must configure v5 delivery, or new evidence never leaves the
device. Deploy a receiver that accepts every v5 event kind first.

To deliver v5, supply a dedicated OTLP `/v1/logs` destination and bearer token
with `set_audit_otlp_config_v5(AuditOtlpConfigV5Ffi)`. The configuration is held in memory, so
apply it on every launch; the returned record omits the token. Set `enabled: false` to remove delivery configuration.
An exact loopback endpoint requires `allow_loopback_dev: true`; public endpoints require HTTPS.
The host calls `post_audit_log_tracker_update_v5()` for an immediate pass; the audit tracker
also uses this configuration on its activity triggers with the usual batching, retry, and
shutdown behavior. The result's `v5` reports accepted batches, pending accounts, blocked
accounts, and idle accounts, and is `None` when no destination is configured.

`audit_delivery_status_v5()` returns one `AuditDeliveryStatusV5Ffi` per account so a host can
show "audit delivery stalled since X: reason" and offer a retry. It reads local status only and
never dials. `last_failure.kind` separates local failures (`StateOverLimit`, `TooManyOpenFiles`,
`LocalIo`, `LocalBlocked`) from receiver verdicts, and `http_status` carries the receiver's
status when it answered (every receiver kind carries it). `ReceiverBlocked` (`401`, `403`, `404`, any other unexpected status,
or an invalid success response) pauses automatic delivery for that account (`paused`); the
pause survives restarts with the same configuration. Changing the destination, endpoint or
token in `set_audit_otlp_config_v5`, or calling `post_audit_log_tracker_update_v5()`, retries
it. `ReceiverRejected` (`400`, `413`, `422`) means the receiver refused the batch: delivery
halves it and retries the halves; a record is skipped, with a gap, only if the receiver still
rejects it alone, and `rejected_batches` counts each record skipped this way. `409`, `429` and `5xx` are
`ReceiverRetryable` and resend the same range. Only an attempt that delivers lifts a pause; a
journal still held by an earlier rejection keeps reporting `ReceiverRejected` with its status. `last_success_at_ms` is the last attempt that
delivered or found nothing left; `consecutive_failures` counts failed attempts since then.
`backlog` reports undelivered bytes and segments, recorded gaps, and the oldest undelivered
record's time as measured at `observed_at_ms`; it is not refreshed while the local cursor cannot
open or delivery is paused.

Local audit files are kept for at most `max_age_days` (default 30, clamped to 1-30, the
receiver's acceptance window), delivered or not; deleting undelivered data records an
`ExpiredUndelivered` gap, counted in `backlog.gaps`, so delivery moves on to later data. Each account also has a size
budget, `max_bytes_per_account` (default 256 MiB, at least 16 MiB): above it, the oldest sealed
segments are deleted only once v5 delivery accepted them, or when the account has no v5 delivery.
Read and change both with `audit_log_retention()` and
`set_audit_log_retention(AuditLogRetentionFfi)`; the policy is persisted, and the returned record
is the clamped value stored. The explicit delete and clear calls are unaffected.

## Audit source metadata and legacy files

Call `set_audit_log_source(AuditLogSourceFfi)` at startup, before opening accounts, to supply the
`hardwareModel`, `platform` and `appVersion` that each new audit recorder writes into its
`source_context` row. The value is held in memory, so set it on every launch; recorders that are
already open keep the source they started with. Fields are trimmed and a blank field becomes
`None`. Populate `hardwareModel` from system model information (e.g. `iPhone17,3` or
`Pixel 9a`), never from a device name, hostname or serial number, and omit it if unavailable.

v5 OTLP delivery is the only remote audit path. Historical `marmot-forensics-audit/v4` files are
never delivered: they stay listable and deletable through `audit_log_files()` and
`delete_audit_log_file()` until local retention expires them.
App construction automatically removes recognized v1-v3 forensic files and rotated segments, and
the retired v4 upload's checkpoint sidecar, after acquiring the root lease, including files in
failed account-wipe remnants, even with recording disabled. V4 files and the separate key-reveal
log are preserved; failures are nonfatal and retried on the next open. No additional Swift/Kotlin
cleanup call is needed.

## Building local bindings

The Rust API in `src/` is the source of truth for generated Swift and Kotlin. Apple packaging adds
[`swift-support/CancellableSubscriptions.swift`](swift-support/CancellableSubscriptions.swift) to the generated
source in `MarmotKit.swift`; Kotlin needs no matching adapter.

- `./crates/marmot-uniffi/xcframework.sh` builds `output/MarmotKit.xcframework` plus `output/MarmotKit.swift` and
  `output/PrivacyInfo.xcprivacy` for iOS.
- `./crates/marmot-uniffi/xcframework-macos.sh` builds `output/macos/MarmotKit.xcframework` plus
  `output/macos/MarmotKit.swift` and `output/macos/PrivacyInfo.xcprivacy` for macOS on Apple Silicon
  (`aarch64-apple-darwin`). Its output directory is separate from the iOS one so building both in one workspace
  cannot clobber either artifact.
- `./crates/marmot-uniffi/kotlin-bindings.sh` builds `output/android/kotlin/dev/ipf/marmotkit/marmot_uniffi.kt` plus
  Android `jniLibs` shared libraries.

The generated Swift file is platform-independent: `output/MarmotKit.swift` and `output/macos/MarmotKit.swift` are the
same UniFFI surface, and releases publish it once. The Kotlin binding is generated from the same host library metadata,
so it exposes the same `Marmot` object, subscription objects, records, enums, and error variants.

Generate Swift with `uniffi-bindgen` from `cargo build --locked -p marmot-uniffi-bindgen`: it rewrites UniFFI's async helper so throwing calls forward task
cancellation, which UniFFI's own generator does not. Its output still lacks the Swift cancellation adapters. Use the
packaged `MarmotKit.swift`, or concatenate the generated Swift and the matching support source into one file.
Run `bash crates/marmot-uniffi/subscription-cancellation-smoke.sh` to exercise Swift cancellation against
real native subscription futures. It requires `swiftc` and the native build prerequisites above. The default
release profile keeps release coverage in CI. Set `MDK_SWIFT_SMOKE_PROFILE=debug` to compare Cargo's dev
profile with the same Swift smoke. Compare the Rust build, generation, compilation and execution times
on equivalent hosts with matching cache conditions. Use shell `time` around the script for the total.

No generated Swift or Kotlin files are committed here; the output directories are ignored because generated bindings
and packaged native libraries are derived artifacts. Regenerate them from this crate before vendoring into an app
repository. For published artifacts, exact release and snapshot URLs, checksums, provenance and generated-source
synchronization rules, see [`DISTRIBUTION.md`](DISTRIBUTION.md).

## Build phases

The no-argument build scripts still build complete local bundles. Release CI
uses separate phases to parallelize compilation across runners:

| Script | Phase | Work |
| --- | --- | --- |
| `xcframework.sh` | `generate` | Host library and generated Swift/headers in `build/ios/swift`; no device builds |
| `xcframework.sh` | `native <target>` | One `aarch64-apple-ios` or `aarch64-apple-ios-sim` native build |
| `xcframework.sh` | `assemble` | Assemble existing native slices and `build/ios/swift` into the usual iOS output |
| `xcframework-macos.sh` | `native` | One `aarch64-apple-darwin` build with the macOS deployment flags |
| `xcframework-macos.sh` | `assemble` | Assemble the native slice with shared Swift/headers placed in `build/macos/swift` |
| `kotlin-bindings.sh` | `generate` | Host library, generated Kotlin and Android support files; no NDK required |
| `kotlin-bindings.sh` | `native` | JNI libraries for `ANDROID_ABIS`; no host library or binding generation |

Run independent phases in separate checkouts/runners. Multiple Cargo processes
sharing one target directory contend on its lock; separate phases do not make
concurrent invocations in one checkout safe. All inputs must have matching source,
builder, toolchain, profile and features. CI transfers inputs only within the same
workflow run. Apple assembly checks required files before replacing an existing
bundle and never compiles Rust. Both Apple scripts honor `CARGO_TARGET_DIR`.
See the [release guide](../../release.md#parallel-builds-and-build-only-rehearsals)
for the build-only benchmark workflow.

## Kotlin / Android

Prerequisites:

```sh
rustup target add aarch64-linux-android armv7-linux-androideabi i686-linux-android x86_64-linux-android
# macOS Android Studio default:
export ANDROID_NDK_HOME="$HOME/Library/Android/sdk/ndk/<version>"
# Linux / common CI default:
# export ANDROID_NDK_HOME="$HOME/Android/Sdk/ndk/<version>"
```

CI jobs can also set `ANDROID_SDK_ROOT` or `ANDROID_HOME`; the build script will discover the newest NDK under
`$ANDROID_SDK_ROOT/ndk` or `$ANDROID_HOME/ndk` when `ANDROID_NDK_HOME` is not set.

Build all Android ABIs, or a subset:

```sh
./crates/marmot-uniffi/kotlin-bindings.sh
ANDROID_ABIS="arm64-v8a x86_64" ./crates/marmot-uniffi/kotlin-bindings.sh
```

Generated Kotlin uses package `dev.ipf.marmotkit`, loads `libmarmot_uniffi.so`, and requires the normal
UniFFI Kotlin runtime dependencies used by the generated file: JNA, Kotlin coroutines, and AndroidX annotations.

The script keeps the host library's UniFFI metadata intact while stripping debug and static symbol sections from each
packaged Android JNI library. The two 64-bit ABIs (`arm64-v8a`, `x86_64`) are linked with 16 KB ELF `PT_LOAD`
alignment for Google Play's 16 KB page-size check; the 32-bit ABIs stay on the NDK's default page size. Aligning the
app bundle ZIP does not change those segments. Each published Android archive includes an `android-elf.json` report of
the packaged libraries' hashes and observed load alignments; see [DISTRIBUTION.md](DISTRIBUTION.md#android). That
report does not by itself prove an app's Play Console result.

### Android initialization (required before the first `Marmot(...)`)

`Marmot(...)` constructs the Android-native keyring store, which talks to the Android Keystore over JNI and needs the
`ndk-context` initialized with the application `Context` first. The build copies two hand-written helpers
(`kotlin-support/`) next to the generated binding:

- `dev.ipf.marmotkit.MarmotAndroid` — the call consumers use.
- `io.crates.keyring.Keyring` — the JNI shim the `android-native-keyring-store` crate requires (statically linked into
  `libmarmot_uniffi.so`, so its symbol is exported from that library).

Android consumers MUST call `MarmotAndroid.initialize(this)` from `Application.onCreate` before constructing `Marmot`,
otherwise the first constructor crashes with `android context was not initialized`:

```kotlin
class MarmotApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        MarmotAndroid.initialize(this)
    }
}
```

iOS does not need this — `apple-native-keyring-store` uses Keychain APIs that do not require a `JavaVM`. If the host
framework already initialized `ndk-context`, do not call `initialize` again.

## Release profile

Standard MarmotKit release builds use the workspace `[profile.release]` together with
`marmotkit-release-profile.env` and `marmotkit-hot-crates.toml`: `lto=thin`,
`codegen-units=1`, `opt-level=s` (with hot SQLCipher, OpenMLS/HPKE, and cryptographic
primitive crates pinned to `opt-level=3` via both `Cargo.toml` and builder-passed
`--config marmotkit-hot-crates.toml`), `debug=0`, `panic=abort`, and `strip=none`.
Because packaged MarmotKit builds use `panic=abort`, any Rust panic terminates the host
process immediately instead of unwinding across UniFFI; unexpected exceptions thrown by
host `SecretStore` or `ExternalAccountSignerFfi` callbacks are mapped to a fixed,
privacy-safe `MarmotKitError::Runtime` rather than panicking (older source checkouts
without that conversion stay on `panic=unwind`). Android targets emit unwind tables by
default (`.eh_frame` on 64-bit and x86 targets; `.ARM.exidx` on 32-bit ARM, verified by
`kotlin-bindings.sh`), and Apple native target builds pass `-C force-unwind-tables=yes`
so platform crash reporters can unwind and symbolicate aborts against dSYMs or unstripped
symbols.

Packaging scripts request only the single native crate type each platform ships
(`--crate-type cdylib` for host bindgen and Android, `--crate-type staticlib` for Apple)
without `lib`, so Cargo applies cross-crate thin LTO instead of suppressing it. Android
target invocations override `CARGO_PROFILE_RELEASE_STRIP=symbols` and pass
`-Wl,--icf=safe` (plus 16 KB ELF load alignment on 64-bit ABIs). Apple native slices
consume workspace and dependency bitcode during thin LTO (without `-C embed-bitcode=no`),
and `release-profile-archive.py --sanitize` strips residual `__LLVM` / `__bitcode` sections
from prebuilt toolchain `compiler_builtins` objects before packaging so shipped archives
stay native; that is not a symbol strip. Sanitization requires the active Rust toolchain's
`llvm-tools-preview` component (included by `rust-toolchain.toml`) and Xcode's `libtool`.
It rebuilds symbol indexes and validates a temporary output before replacing the original
archive. Those builder-owned settings are not a user-facing escape hatch.

The `MarmotKit Release Profile` workflow (`bindings-profile.yml`) is an on-demand (`workflow_dispatch`)
exact-head packaging check, not a comparison benchmark. It builds Kotlin/Swift generation and every
Android or Apple native target once in parallel, transfers those inputs only
within the current workflow run, verifies their source, builder, toolchain,
profile, feature and run provenance, then assembles and validates the Android,
iOS and macOS candidate packages. It does not trigger automatically on pull requests or `master` pushes;
run `gh workflow run bindings-profile.yml --ref <branch>` to validate a branch's full candidate bundles.
Candidate builds use no Cargo cache, so
every run compiles from a clean target directory.
The workflow has no schedule of its own. The
[daily release candidate](../../release.md#daily-release-candidates) workflow builds and validates the
same Android and Apple packages from verified `origin/canary` when `origin/canary` advances past the previous published
RC, and skips if releases or snapshots occupy the macOS runners for three hours. It does not run
`test-native-archive.py`; `bindings-profile.yml` runs do.

Local release-profile checks:

```sh
# Inexpensive regressions, including provenance JSON and archive bitcode checks:
python3 crates/marmot-uniffi/test-release-profile.py

# On macOS: real archive reconstruction, embedded-bitcode removal and linking:
python3 crates/marmot-uniffi/test-native-archive.py
```

## Apple privacy resources

Apple exporters use raw static-library slices and publish a matching privacy manifest for the consuming Swift target.
See the [privacy audit and adoption guide](apple-privacy/README.md) for declarations, archive validation, host
integration changes, and unresolved release questions.

## Account attachment history

`account_attachment_history_page` reads bounded indexed attachment candidates across one local account. Original album slots retain source identity and shared-parser metadata; group/sender selections and inclusive dates bind the cursor. Empty filtered pages may still continue, and destructive source changes require replacing loaded rows; additions offer a separate head refresh. Reads perform no acquisition or decryption. See [Account attachment history](ACCOUNT-ATTACHMENT-HISTORY.md) for integration and bounds.

## ReInit lineage and continuity

When a non-device group upgrades across an authenticated MLS `ReInit` (`G_old -> G_new`), continuity surfaces keep one conversation identity while retiring the superseded copy:

- `AppGroupRecordFfi::reinitialized` and `GroupLifecycleStateFfi::Reinitialized` expose the terminal state of a reinitialized predecessor when no live successor is joined yet; hide the message composer and disable ordinary and admin group actions whenever either is set (matching `AppGroupRecordFfi::disbanded`).
- Push registration queues, per-group push gossip state, and cached tokens for a reinitialized predecessor are retired atomically on transition and excluded from subsequent push registration sharing; joining a verified `ReInit` successor schedules a fresh `SignedRecord` share for the new group's rotated `nostr_group_id`.
- When an already accepted non-device group is followed by a cryptographically verified `ReInit` Welcome (`0x8010` matching the stored `cgka_group_reinit_lineage` transition) that has not been declined or locally deleted, the successor clears `pending_confirmation` automatically while preserving explicit `archived` standing; pending, declined, or locally deleted predecessors and ordinary non-`ReInit` invites remain `pending_confirmation = true`.
- Once an authenticated successor joins and stitches, predecessor groups drop out of group/chat lists while timelines, reactions, moderation deletes, drafts (and staged files), pin/mute/archive/read markers, and media epoch secrets resolve seamlessly under the current head.
- Until its successor joins on this device, a reinitialized group's record carries `successor_group_id_hex`, the id the chat moves to, and `successor_status`. MDK keeps its own per-chat state with the chat; a host that keys state of its own by group id (shortcuts, per-chat alert settings, folders) moves it to the successor's id once the old id leaves group lists. After that, `group` given the old id returns the successor's record, so a record whose `group_id_hex` differs from the id asked for tells the host the chat moved.
- `successor_status` is `Awaiting` while the successor may still arrive, and `NotReceived` once a day has passed since the group was reinitialized or the successor can no longer arrive. Show the "successor group not received" notice then, and offer `dismiss_reinit_successor_notice`, after which it reads `Dismissed` and the chat stays read-only history (`delete_group_local` removes it). MDK computes the status when the record is read and does not announce the day passing, so read the record again when the chat opens.
- Callers passing a retired predecessor `group_id_hex` to read, write, draft, window, subscription, or send commands continue targeting the current head transparently across multi-hop upgrades. A draft revision read before a stitch names the hop it was read from, so a save or attachment stage made with it after the stitch fails as stale; read the draft again and retry.
- Attachments follow the same chat identity. Attachment history pages every hop of the chain, newest hop first, and its version and cursors restart once the chat is stitched again; the account-wide history selects every hop of a selected chat and names entries by the current head. Local asset lookups, handoffs, transfer snapshots and subscriptions, download requests and `download_media` accept the head or any predecessor and reach the hop each attachment was sent in, including its media epoch secret. Storage usage reports a stitched chat once under its head, and removing a chat's attachments covers every hop.

## Push v2 server KEM configuration

To publish `marmot-push-v2` token records (`0x647a` `MLKEM768-X25519` encrypted tokens signed under `LeafNode.signature_key`), hosts supply an application-authenticated `1,216`-byte `server_kem_pk` bound to `server_pubkey_hex` via `set_push_server_kem_public_key` or inline via `upsert_push_registration_v2`, or list it in the deployment's [`pushServerKems`](#deployment), which a key set either way overrides. MDK derives and persists `server_key_id_hex`, fails closed on unauthenticated/malformed key lengths, re-queues group shares automatically on key rotation, and falls back to `marmot-push-v1` only in coexistence groups that do not require `0x8011` or post-quantum ciphersuites. Never supply peer- or relay-supplied KEM keys that have not been authenticated to `server_pubkey_hex`.
