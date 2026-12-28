### Added

- `marmot_thread_reply_context` writes the root and parent of a possible thread reply as `MarmotThreadReplyContext`, or
  NULL with `MARMOT_STATUS_OK` when the parent or root is unavailable. Free it with `marmot_thread_reply_context_free`.
