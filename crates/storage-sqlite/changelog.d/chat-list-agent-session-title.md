### Added

- `ChatListRow` and `ConversationPresentation` carry `agent_session`, the title of the chat's agent session whose shown
  version is newest, or `None` when it has no title or its agent is blocked (migration 0247). The new
  `chat_list_agent_session_ranks` table holds the time of each session item's shown version, written with its timeline
  row and deleted with it through a foreign key, and its index finds a chat's newest session with one probe. A timeline
  cache rebuild writes every rank again and marks them complete. Incoming session items, edits, deletions, invalidations and secure
  pruning refresh only that part of the row, and `SecurePruneAppEventsResult::agent_session_changed` reports a prune
  that moved the title. `backfill_chat_list_agent_sessions` indexes history from before the update in bounded,
  resumable steps and returns an `AgentSessionBackfillStep`; its cursor and completion flag live in the new
  `chat_list_agent_session_backfill` table. Existing rows stay readable without a rebuild; a chat's
  title stays `None` until all of its history is indexed, so a title chosen from part of it is never stored.
