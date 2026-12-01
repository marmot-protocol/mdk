### Added

- `ChatListRow` and `ConversationPresentation` carry `agent_session`, the title of the chat's agent session whose shown
  version is newest, or `None` when it has no title or its agent is blocked (migration 0241, with a partial index on
  session items). Incoming session items, edits, deletions, invalidations and secure pruning refresh only that part of
  the row. `ensure_chat_list_agent_sessions` fills rows built before the update without a full rebuild.
