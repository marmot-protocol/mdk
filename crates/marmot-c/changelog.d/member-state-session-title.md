### Breaking changes

- Add `session_title` (`MarmotSessionTitle *`) as the last field of `MarmotChatListRow` and of
  `MarmotConversationPresentation`, changing their size and the layout of every struct and list that embeds them,
  presented chat rows and conversation headers included. Recompile C consumers with the matching header and library.

### Added

- Chats show the session title a member (typically an agent) last set. A new per-member state travels as internal
  app-message kind 491 and stays out of the timeline, unread counts, notifications, previews and retention sweeps. Each
  member writes only its own title, identified by the authenticated MLS sender and never by message content, and needs
  no admin role. The newest write wins and a clear (`null`) is kept, so an older write cannot undo it. A write the
  engine later invalidates (a lost branch) is withdrawn and the member's best surviving write, among the last 8 kept
  per member, returns. A member's own title changes once its send is published, which can be on a later drain, and not
  at all if the send is refused; past 256 unpublished writes in a chat a new one is refused as
  `queued_outbound_at_capacity`. A title goes out only while every device in the chat advertises applying it (app component `0x8015`, `marmot.group.member-state.v1`, now advertised in KeyPackages and leaves); otherwise `set_session_title` fails with `MemberStateUnsupported` (C `MARMOT_STATUS_MEMBER_STATE_UNSUPPORTED`, 139) and nothing is sent, and a queued write that would be encrypted into an epoch with such a device is dropped unsent. A member's title is hidden as soon as it leaves or is removed, and returns if that
  removal loses convergence. Only the `session_title` key is stored; other keys are ignored. Titles are 1 to 1024 bytes without a NUL,
  and the JSON-escaped content must fit in 2 KiB. `ChatListRow` and `ConversationPresentation` carry `session_title`:
  the most recently applied non-null title among current members and the member that set it, or nothing, in which case
  hosts show the chat's existing title. It never changes the row's activity order, unread counts or last-message
  preview. `Marmot::set_session_title` sets or clears the account's own title and `Marmot::session_title` reads one
  member's (C `marmot_set_session_title`, `marmot_session_title`).
- `marmot_set_session_title` and `marmot_session_title` are the C entry points; `marmot_session_title` writes NULL when the
  slot is unset or cleared. New `MarmotSessionTitle` mirrors `SessionTitleFfi`.
