### Added

- `SqliteAppStorage::{set_chat_pinned_at_head, delete_message_draft_at_head}`, which also return the `ReInit` head the transaction wrote to (#4181).

### Fixed

- `SqliteAppStorage` draft reads and writes (`message_draft`, `selected_message_draft`, `save_message_draft`, `delete_message_draft`, `message_draft_attachment_files`), `set_chat_muted`, `clear_chat_muted` and `read_presented_chat_list` resolve any id of a chat's `ReInit` chain to its head inside their own transaction; `abandon_bound_attachment_uploads` and `list_invite_plans_for_group` cover every hop of the chain (#4181).
