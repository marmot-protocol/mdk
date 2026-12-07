### Breaking changes

- Add `agent_session` (`MarmotAgentSessionTitle *`) as the last field of `MarmotChatListRow` and of
  `MarmotConversationPresentation`, changing their size and the layout of every struct and list that embeds them,
  presented chat rows and conversation headers included. Recompile C consumers with the matching header and library.

### Added

- Chat-list rows and conversation presentations carry the title of the latest agent session, so a host can show it
  beside or under the chat name. `agent_session` (MarmotKit `AgentSessionTitleFfi` on `ChatListRowFfi` and
  `ConversationPresentationFfi`, C `MarmotAgentSessionTitle`) holds the `title`, the session item's `started_at` and
  the `agent_pubkey_hex` that sent it. MDK picks the session item, from any agent, whose shown version is newest, so
  editing an older session brings its title back; deleted and invalidated items are skipped, and ties break by message
  ID. The field is empty when that item has no title or its agent is blocked. A title is the agent's plaintext,
  trimmed, one line and at most 200 characters. New items, edits, deletions, invalidations and history pruning refresh
  only that chat's row, and an open chat list or conversation shows the change, pruning included. The title never
  changes the row's activity order, unread counts or last-message preview. After upgrading, existing rows stay readable
  at once. Older history is indexed in bounded background steps; until a chat's history is indexed its row has no
  title, even after new activity, and the title arrives as a row update when that chat's indexing finishes. A title
  picked from part of a chat's history is never shown.
