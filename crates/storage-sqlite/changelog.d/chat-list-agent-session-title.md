### Added

- `ChatListRow` and `ConversationPresentation` carry `agent_session`, the title of the chat's agent session whose shown
  version is newest, or `None` when it has no title or its agent is blocked (migration 0240). Each session item's
  timeline row stores the time of its shown version in `agent_session_version_at`, and a partial index on that column
  finds a chat's newest session with one probe. Incoming session items, edits, deletions, invalidations and secure
  pruning refresh only that part of the row, and `SecurePruneAppEventsResult::agent_session_changed` reports a prune
  that moved the title. `backfill_chat_list_agent_sessions` fills rows built before the update in bounded, resumable
  steps and returns an `AgentSessionBackfillStep`.
