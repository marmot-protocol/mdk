### Added

- Chats show the session title a member (typically an agent) last set. A new per-member state travels as internal
  app-message kind 491 and stays out of the timeline, unread counts, notifications, previews and retention sweeps. Each
  member writes only its own title, identified by the authenticated MLS sender and never by message content, and needs
  no admin role. The newest write wins and a clear (`null`) is kept, so an older write cannot undo it. A write the
  engine later invalidates (a lost branch) is withdrawn and the member's best surviving write, among the last 8 kept
  per member, returns; the next open withdraws any write whose invalidation a stop interrupted. A member's own title
  changes once its send is published, which can be on a later drain, and not at all if the send is refused. A group
  holds at most 256 unpublished writes; past that a new one is refused as `queued_outbound_at_capacity` rather than
  dropping one that may still publish. A title goes out only while every device in the chat advertises applying it (app component `0x8015`, `marmot.group.member-state.v1`, now advertised in KeyPackages and leaves); otherwise `set_session_title` fails with `AppError::MemberStateUnsupported` and nothing is sent, and a queued write that would be encrypted into an epoch with such a device is dropped unsent. A member's title is hidden as soon as it leaves or is removed and kept, so it
  returns if that removal loses convergence. A write that arrives for a chat that already ended is judged by the
  roster its ReInit kept, or dropped when the chat ended any other way, so it never stalls the account's receives. Only the `session_title` key is stored; other keys are ignored. Titles are 1 to 1024 bytes without a NUL,
  and the JSON-escaped content must fit in 2 KiB. `ChatListRow` and `ConversationPresentation` carry `session_title`:
  the most recently applied non-null title among current members and the member that set it, or nothing, in which case
  hosts show the chat's existing title. After an MLS ReInit the successor shows its own title, or else the nearest
  predecessor's. It never changes the row's activity order, unread counts or last-message
  preview. `Marmot::set_session_title` sets or clears the account's own title and `Marmot::session_title` reads one
  member's (C `marmot_set_session_title`, `marmot_session_title`).
- `MarmotAppRuntime::set_session_title` and `MarmotAppRuntime::session_title` are the Rust API; the read runs on the WAL
  read connection, off the account worker. `ChatSessionTitle` and the kind and limit constants
  (`MARMOT_APP_EVENT_KIND_MEMBER_STATE`, `MEMBER_STATE_SESSION_TITLE_KEY`,
  `MEMBER_STATE_VALUE_MAX_BYTES`) are exported, and the custom-event path refuses kind 491.
