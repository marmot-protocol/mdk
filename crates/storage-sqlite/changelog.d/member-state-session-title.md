### Added

- Migration 0257 adds `group_member_state`, one row per `(group_id_hex, member_id_hex, key)` holding `value` (NULL is a
  clear), the writer's `updated_at` and a local `changed_at` ordinal. It has no foreign key to `account_groups`, because
  a write can arrive in the same batch as the Welcome that adds the device, before the group row exists; a trigger
  deletes a group's rows when its `account_groups` row is deleted. An index on `(group_id_hex, key, changed_at
  DESC, member_id_hex)` serves both the next ordinal and a chat's most recently applied non-null value. `apply_member_state` keeps
  the write with the newest `updated_at` and breaks equal times by value bytes with a value beating a clear; each
  applied write takes the next `changed_at` for its group and key, so ranking members' titles never reads a clock.
  `member_state`, `member_session_title`, `next_member_state_updated_at`, `delete_member_state_for_unstored_groups`
  and `session_title` read and prune slots; reads use the WAL read connection. `member_session_title` reads a member's
  nearest slot along the ReInit lineage, so an old chat id reads the current chat. `ChatListRow` and
  `ConversationPresentation` carry `session_title: Option<ChatSessionTitle>`, derived at read time from the most
  recently applied non-null `session_title` of an unblocked member in the chat's committed roster (every member while
  the roster is unknown), falling back along the `app_group_reinit_continuity` edges to the nearest predecessor with
  one when a ReInit successor has none. A departed member's slots are kept, so a removal that loses convergence
  restores the title. `queue_member_state` holds an own write until its publication settles and refuses one past 256
  held writes per group rather than evicting a payload whose send can still publish; `retire_member_state_pending`
  drops a group's held writes once none of their sends can publish. `member_state_invalidated_sources` lists applied
  writes whose delivered message the engine durably invalidated.
