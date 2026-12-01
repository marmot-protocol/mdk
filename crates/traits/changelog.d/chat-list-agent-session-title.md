### Added

- `AgentItem::session_title` reads the title from a session item's `body.title`: trimmed, on one line and at most
  `AGENT_SESSION_TITLE_MAX_CHARS` characters, or `None` when it is missing, blank or not a string.
