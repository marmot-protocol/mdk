### Fixed

- Offload `ConversationWindowSubscription` snapshot conversion (`ConversationConversionCache::convert`) and cache close off `marmotkit-rt` async worker threads onto Tokio's blocking pool during `open_conversation_window` and window commands (`#4625`).
