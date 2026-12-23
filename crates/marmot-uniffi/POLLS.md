# Polls

MDK carries [NIP-88](https://github.com/nostr-protocol/nips/blob/master/88.md) poll events inside encrypted MLS
application messages. Poll and vote data never become public relay-query metadata: outer Marmot transport remains kind
445 and MDK omits NIP-88 `relay` tags.

Use `createPoll` with a question, two through ten option labels, `singleChoice` or `multipleChoice`, and an optional Unix
seconds deadline. MDK assigns stable option ids in display order (`"0"` through `"9"`). Questions are limited to 1024
UTF-8 bytes, labels to 256 bytes, and deadlines to at most 30 days after creation. Empty, whitespace-padded, control, and
bidirectional-override text is rejected. Polls can be created and voted in direct and group conversations, using the
same membership, application-message admission, payload validation and retention rules as other messages.
Changing a conversation's name or membership classification does not disable an existing open poll.

Use `createTaggedPoll` (`create_tagged_poll` in Rust) with a final `messageTags` list to add reply `e`, NIP-22
`E`/`K`/`P`, or effect tags to the same poll event. Poll replies expose the same reply target and preview as chat
messages. Context must not contain `imeta`, `option`, `polltype`, `endsAt`, or `response` tags. The generated
`option` and `polltype` tags, optional `endsAt`, and supplied context must total at most 32 tags. `createPoll`
keeps its existing signature and supplies no context.

Both return after the send attempt. To close the poll editor as soon as MDK stores the poll, use `submitTaggedPoll`
with the same inputs plus a client token. It returns the token and poll event id before relay publication, and the token
recovers that id after a lost response or restart. See [local sends](LOCAL-SENDS.md).

Use `castPollVote` with the poll event id and the complete selected option-id list. It is a replacement, not a delta:
send one id for single choice and one through ten unique ids for multiple choice. To clear the last selection in either
poll type, call `withdrawPollVote` with the poll event id. The account can vote again while the poll is open.

Both commands require a valid local poll row in the same group. MDK checks openness at admission and again against the
response event's `created_at` timestamp. If the deadline passes while the command is queued, MDK rejects the response
without projecting or publishing it. MDK also rejects a withdrawal if this device knows of a current vote whose
timestamp is ahead of the withdrawal's timestamp.

`TimelineMessageRecordFfi.poll` is present on valid kind-1068 rows. It contains the ordered options and counts, total
participating authenticated identities, the account's effective sent selection, creator, deadline, and current open
state. Kind-1018 responses do not form timeline rows. For each authenticated author MDK selects the response with the
greatest `(created_at, revision, canonical event id)`. A withdrawal is a response with no selections. If it wins, the
author is absent from the tally and vote list even if an earlier response arrives later. Author deletion, an accepted
moderator deletion, or retention expiry of the winning response falls back to the newest retained valid response.
Projection work considers at most the newest 64 retained responses per author.
That bound is applied before full response validation: if one author publishes 64 newer malformed or out-of-window
replacements, an older valid response is no longer counted. This is an intentional per-author work bound and cannot
change another participant's vote. Deletion and retention can therefore also change a projected tally after `endsAt`.

MDK gives withdrawals and same-second replacements a second tag, `["marmot-poll-revision", "<revision>"]`, with a
positive signed-64-bit decimal integer without leading zeros. Responses without this tag have revision zero and must
include a selection. Devices allocate revisions from the responses they have seen. If two devices for the same account
use the same timestamp and revision, the event id breaks the tie. This does not guarantee that the last tap wins.
Older MDK clients ignore withdrawals and break same-second ties by event id alone, so mixed versions can display
different results.

If `kind == 1068` while `poll == nil`, the event used unsupported or invalid poll semantics. Render a localized
unsupported-poll state rather than presenting the raw question as a usable poll. Chat-list previews carry `kind` but
not the full poll projection; for kind 1068, hosts should render a localized poll label instead of the bare plaintext
question. Receive-side parsing ignores bounded unknown extension tags (including NIP-88 relay hints), while keeping
known tag shapes and the profile's question, option, and deadline limits strict.

`open` is recomputed whenever the timeline row is read or reprojected. A host that keeps a row on screen across its
deadline should also close its controls from the `endsAt` timestamp instead of waiting for another message. Local block
lists suppress alerts and presentation for blocked senders but do not rewrite the shared poll tally; every authenticated
member's valid response remains part of the group result.

Use `pollVotes` with the poll event id for a "View votes" sheet. It returns a `PollVotePageFfi` of `PollVoteFfi`
entries, one per voter: the voter's account id, their effective option ids, and the authenticated time of that
response. MDK resolves it with the same rules as `poll`, so all pages together hold `participants` entries whose
selections sum to each option's `votes`. Blocked voters stay listed because the shared tally counts them; hosts mark them
with the account's block list. A missing, deleted, hidden, or non-poll row returns an empty page. Votes are ordered by
`(voted_at, voter_account_id_hex)`; page with a limit of 1 through 100 by passing the last vote's `voted_at` and
`voter_account_id_hex` while `hasMoreAfter` is true. Pages are required because votes retained from former members are
not bounded by the current group size. The call is a synchronous local read, so run it off the UI thread and re-read
from the first page when the poll row is reprojected.

Every client must handle polls: peers on 0.11.0 can create them, and a client that ignores
`poll` shows only the bare question with no way to answer.

Polls are coordination tools, not anonymous or election-grade voting. Every group member receives authenticated voter
identity with each response, and distributed clients/relays do not provide a global sequencer at the closing boundary.
Hosts must not describe the feature as anonymous or use the result for high-stakes elections.

The C surface mirrors this contract with `marmot_create_poll`, `marmot_create_tagged_poll`, `marmot_submit_tagged_poll`,
`marmot_cast_poll_vote`, `marmot_withdraw_poll_vote`, `marmot_poll_votes`, and the nullable
`MarmotTimelineMessageRecord.poll`.
