# Durable local sends and caller correlation (0.10.4)

Use `send_text_with_client_token`, `reply_to_message_with_client_token`, and
`send_message_draft_with_client_token` for a host optimistic composer. They return
`LocalSendAcceptanceFfi { client_token, message_id_hex }` after a local SQLCipher
transaction records ownership and the pending timeline row. The draft variant
consumes only the selected revision in that transaction. Do not clear the composer
again when delivery completes.

Use `submit_tagged_text` and `submit_tagged_reply` for kind-9 messages with
application tags. `submit_tagged_reply` builds the `e` and `q` tags. Neither
accepts a caller-supplied `imeta` tag.

Use `submit_tagged_media` for a kind-9 message that carries both uploaded
attachments and app tags, such as an inline reply with custom emoji. Pass
the references in display order with their upload epoch identities. Supply
any reply references as application tags, as with `send_tagged_media`. MDK
generates the `imeta` tags from the references. Replay a token through the same
command with the original payload. This call leaves the composer draft alone.

Use `submit_thread_message` for a NIP-22 comment. Pass the parent message ID,
text, already-uploaded attachment references in display order, and application
tags. MDK resolves the root from the parent's timeline row and builds the
placement and `imeta` tags. The attachment references must carry their upload
epoch identity.

Use `submit_tagged_sticker` with the pack coordinate, shortcode, and plaintext
SHA-256 in a `StickerRefFfi`, plus any context tags. MDK checks the reference
against the account's sticker catalog and builds the `sticker` tag.

Use `submit_tagged_poll` for a poll, with the inputs of `create_tagged_poll`
plus a client token. The [poll limits](POLLS.md) apply at admission, so an invalid
question, option, deadline, or context tag leaves the token unused. The question,
options, poll type, deadline, and tags are all part of the request.

`send_custom_event_with_client_token` admits an app-defined event the same way. Use it
for an answer or a control sent to an agent (kind 1202), so that retrying a token after
a restart does not send an interrupt twice. A 1202 has no timeline row, so it gets
no optimistic bubble and steps 3 and 4 below do not apply to it. Allocate its token
as in step 1. `local_send_status` reports its admission and send attempt, not a later
delivery confirmation.

`send_custom_event_to_members_with_client_token` adds an audience check for an
app-defined event that must not reach unlisted accounts, such as a secret answer
(kind 1202) to an agent question. Pass the allowed member accounts as 64-character hex
account public keys, including the sending account's. The list limits accounts, not
individual devices, and history delivery to a device linked later is governed separately.
Case, order, and duplicates are ignored.
Admission checks that the list is non-empty and valid hex; the engine checks the member
accounts present in the selected encryption epoch right before encrypting. If an unlisted
account is present in that epoch, the event is not sent and `local_send_status` settles to
`RefusedNewMembers` (C state `4`) rather than failing admission synchronously (an account
that joined and left before encryption does not cause refusal). The normalized member list
is part of the request bound to
`client_token`: retrying with the same accounts (regardless of case or order) returns the
original acceptance, a different list with the same token is rejected, and retrying after
`RefusedNewMembers` requires re-checking the group roster and using a fresh token.

## Host integration

1. Allocate an opaque token for each logical submission and insert its optimistic
   bubble immediately, before draft persistence or the send call.
2. Call the token-aware method. Acceptance means MDK owns the retained message;
   it does **not** mean relay delivery or successful MLS validation.
3. Replace the optimistic bubble when a timeline row has the exact same
   `client_token`. Both raw timeline records and prepared conversation-window
   records expose the token. Do not match by content or timestamp.
4. Follow ordinary timeline updates for delivery and invalidation/failure. A
   send is delivered when `source_message_id_hex` is set or when
   `recipient_confirmed` is true: a failed send a peer reacted to is delivered
   with a null source id (mdk#1291). Its change arrives as
   `DeliveryOrSendStateChanged`, which can also carry the reaction, so
   recompute that row's reactions too. `local_send_status` can recover the admission/attempt
   status after an interrupted call or restart. `Completed` includes a send
   summary: its disposition may still be pending or completion-unknown.

Existing send/reply/draft/upload methods remain supported with their existing
completion semantics. New token-aware methods return acceptance rather than the
old delivery summary. Pair regenerated Swift/Kotlin bindings with matching native
binaries. C hosts also need the matching regenerated header: the timeline record
layout now includes a nullable `client_token`.

## Failed sends

A row whose `invalidation_status` is `local_publish_failed` reached no one. To
remove it, call `discard_failed_send(account_ref, group_id_hex, message_id_hex)`,
not `delete_message`: discard publishes nothing and securely drops the row, its
edits and its media references. Act on the returned outcome:

- `Discarded`: the row leaves through an ordinary timeline update with reason
  `Cleared`. Purge `media_ciphertext_sha256` from any decrypted-media cache.
- `StillSending`: the group has a send the engine may still publish, and this
  message could be among them. Keep the row and offer the action again later.
- `NotFailedSend`: the row is not a failed own send any more (delivered,
  pending, confirmed by a peer's reaction, or gone).

A failed send deleted with `delete_message` also leaves the timeline, with the
same `Cleared` reason, and the group receives the delete.

## Identity and retry contract

- Tokens contain 1–128 UTF-8 bytes and are scoped to one account-device and group.
  They are opaque, local-only values, never wire tags or diagnostics.
- Repeating a request with its original token returns the same identity while
  queued, engine-owned, or completed. A rejected attempt returns
  `InvalidAppMessagePayload` and requires a new token. A different request using
  that token is rejected. Parent IDs, application tags, attachment order, and
  sticker references are part of request identity. For draft sends, keep the
  original opaque revision even after MDK consumes the draft.
- Event IDs and transmitted tags keep their existing protocol behavior. Identical
  sender, second-level timestamp, kind, content and tags produce the same ID.
  If a new token would reuse an existing local submission or source-row identity,
  admission fails with `InvalidAppMessagePayload` ("message identity collision")
  before accepting work, replacing a token association or consuming a draft.
  Hosts should mark/remove that optimistic bubble on error, rather than wait for
  a matching row. A later deliberate submission can succeed with a new timestamp;
  no automatic delivery retry or timestamp adjustment is performed.
  Same-token/same-request retries return the original acceptance unless rejected.
  No nonce tag is added; future identity changes are a separate discussion in
  [protocol issue #424](https://github.com/marmot-protocol/marmot/issues/424).
- The token association survives engine handoff, restart, echo and timeline
  reprojection. Remote and legacy messages have no caller token. Deleting the
  retained source/group also removes its association: token reuse after retention
  expiry is not a permanent deduplication guarantee.
- Repeating an accepted call is a lookup, not a delivery retry. Use the existing
  `retry_group_convergence` for engine-owned pending work. A rejected attempt is
  terminal; correcting and resubmitting it requires a new token.

## Ownership and scheduling

Admission uses local storage outside the account worker's publication queue. A
ready account can admit a second message while a previous publication is awaiting
relays. Account startup can still require worker acquisition. Admission is bounded
to 256 queued submissions and 16 MiB of queued payload/request data per account.

Once admission starts, cancellation of the caller's wait does not cancel the
owned local task. The account worker drains retained submissions and continues
publication independently. Engine queue/fanout persistence atomically transfers
ownership, preventing a restart from admitting the same payload twice. Shutdown
leaves undrained work durable for a subsequent account worker.

## Edits of a pending local send (0.11.0)

Call `edit_local_message_with_client_token(account_ref, group_id_hex,
original_client_token, content, edit_client_token)` when a user submits a
revision before the original token-aware text or reply has settled. Give each
submitted revision its own edit token. The call returns a
`LocalSendAcceptanceFfi` after MDK durably records the edit. It does not claim
that the edit reached the relay or was accepted by recipients.

MDK resolves the original token inside the same account and group, creates a
kind-1009 edit targeting its stable message ID, and queues the edit after the
original. The worker publishes the edit only after the original is owned by
the engine's durable queue. If the original was rejected before engine
acceptance, the edit becomes `Rejected` in `local_send_status` and its pending
projection is invalidated. A process restart retains both the edit and its
dependency. Repeating the same edit token and content is an identity lookup;
changed content requires a new token. Multiple queued revisions retain order,
and MDK assigns strictly increasing edit times when rapid submissions share a
second, so the latest accepted edit wins. If that would move an edit more than
30 seconds ahead of the current clock, admission fails with
`InvalidAppMessagePayload` and the stable detail
`pending edit rate limit: retry shortly`. Keep the revision and retry it later
with a new edit token; it was not admitted. This rate limit is distinct from
`message identity collision`, which also rejects a new token but does not
schedule an automatic retry.

The host should continue to show the submitted revision as pending until its
edit token completes, and keep the text available for retry or copy if it is
rejected. Unsubmitted composer text remains host UI state. Existing
`edit_message` remains the direct API for an established message with a known
authoritative target ID.

## Media

`upload_media_with_client_token` first uploads encrypted media and, when `send` is
true, admits the resulting message with the token. It returns uploaded references
plus optional acceptance. Application tags in `message_tags` are part of the
token-bound request. Upload completion must precede message acceptance;
`send=false` creates no timeline row or token association. Cancellation of the wait
does not abandon the owned upload task, but process restart before admission does
not resume an upload.

An attachment's key comes from the group's epoch at upload time. When the group
has moved to another epoch or branch by the time the upload finishes, MDK
encrypts the staged bodies again at the current epoch and uploads them again,
up to twice, before it replies or sends, under the same server rules as the first
upload. The returned references, and a `send` message, then use the epoch current
when the upload finished. When a ReInit replaced the group meanwhile and this
device has joined the successor, that is the successor's current epoch, and the
references and the message belong to the successor. Each re-upload uses a fresh
Blossom upload key for each new ciphertext, and `processed_bytes` keeps its
maximum meanwhile. A commit still held in convergence when the upload finishes
is not seen then; admission can apply it and reject the references in the same call.

Each uploaded attachment holds a staging row until a message admits it or the
row expires after seven days, and an account with 256 such rows refuses further
uploads. A host that uploads with `send=false` and then decides not to admit the
references, after a Cancel or a refusal it will not retry, releases them with
`abandon_uploaded_media`. References a pending or engine-owned message already
owns keep their staging, so the call is safe for references a send may have
admitted. Keep the references of a refusal you will retry.

While the submission and its upload receipt are retained, retrying with the
same caption, reply, application tags, upload endpoint, and ordered attachment
metadata and bytes returns the original references and acceptance without
another PUT, including after restart. Retention expiry or deletion of the
source or group removes the submission and receipt. A later retry with the
same token is a new request and uploads again if the group is still available.
A changed request conflicts with a retained token. File-backed retries still
require the original bytes. Use
`local_send_status` to check admission without reopening the attachment sources
or to reconcile tokens admitted by versions that did not store an upload receipt.
Media references remain epoch-bound. When the group keeps changing through both
re-uploads, the upload itself fails with `MediaReferenceStaleEpoch`, with or
without `send`, before any submission is recorded, so its token stays unused.
When the group changes after the upload finished and before engine acceptance,
including a commit still held in convergence at that moment, admission rejects
the references with `MediaReferenceStaleEpoch` (upload the file again; a
rejected submission needs freshly prepared references and a new token).
Admission compares each reference with the group's stored epoch number; the
epoch-pinned engine send runs after it, so a refusal there, for an unsettled
epoch or a branch change at the same number, is reported by
`local_send_status` as `Rejected`, which does not say why, rather than returned
by the call.

## Captured ordinary-media drafts

Use `send_prepared_media_with_client_token` for an uploaded ordinary-media
snapshot. Pass its captured caption, ordered references, stable client token and
optional original draft revision. For replied media, use
`send_prepared_media_reply_with_client_token` with the captured reply target: it
adds the `e` and `q` tags of `reply_to_message_with_client_token` and, like that
method, refuses only a blank target.

If that revision is still current, admission validates the caption, reply,
ordered name/type descriptors and each attachment's plaintext SHA-256, then
consumes the draft in the same transaction as the retained send and projection.
A newer, cleared or absent draft is preserved and never replaces the payload.
Caption whitespace is normalized for the consumption check.

Keep the original token and revision for live retries. Replaying an owned token
returns its identity before inspecting the current draft and preserves later
drafts. After interruption or restart, query `local_send_status` before uploading
or admitting again. A null revision means no draft consumption; a failed draft
read does not establish that no draft exists. Use matching generated bindings,
header and native library. Acceptance is local ownership, not peer receipt.

`upload_media_files_with_client_token` has the same admission contract for
file-backed attachments (`source_path` instead of a plaintext byte array). Every
attachment is stored in the account's media store and uploaded before
admission; a source the disk cannot hold fails with `StorageFull` and admits
nothing. Its
`MediaFileTransferControlFfi` is the only cancellation input. Cancellation
observed before admission starts returns an error and admits nothing; an upload
that already completed is left unreferenced on the server. Dropping the host's
wait is not cancellation. Once admission starts it is not interruptible, even
before durable acceptance returns; use `local_send_status` and timeline delivery
as for any token-bound send. File-backed uploads have no fixed worker-response
timeout; per-endpoint network deadlines still apply. Byte uploads allow up to
48 minutes for the outer worker-response wait so epoch-change re-uploads fit
within the deadline.

## Conversation windows and draft cost

Return-to-latest can consume a coherent pre-publication checkpoint, including an
exact-query tail checkpoint captured while the window was showing history.
Revision checks still reject stale navigation; hosts should retry against their
latest received revision.

Revisioned draft saves no longer hydrate an unused return copy of attachment
plaintext. Selected-draft descriptors use a blob-free covering index. Attachment
comparison still reads existing bytes; these changes do not promise constant-time
attachment saves.
