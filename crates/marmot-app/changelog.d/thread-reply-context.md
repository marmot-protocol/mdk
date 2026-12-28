### Added

- `MarmotAppRuntime::thread_reply_context` returns the root and parent that a thread reply to a message would name, from
  local storage only. It returns `None` when the parent or root is unavailable.
