### Changed

- `open_conversation_window` now returns `ConversationWindowClosed` when the window or runtime closes while the first snapshot is still being converted, for example on account removal. It previously returned a subscription whose window had already closed (`#4625`).

### Fixed

- Offload `ConversationWindowSubscription` snapshot conversion (`ConversationConversionCache::convert`) and cache close off `marmotkit-rt` async worker threads onto Tokio's blocking pool during `open_conversation_window` and window commands (`#4625`).
