### Added

- `thread_reply_context` checks from local storage whether a thread reply to a message can be placed, before any upload.
  It returns the root's id and the kinds and authors of the root and parent as `ThreadReplyContextFfi`, or nothing when
  the parent or root is unavailable.
