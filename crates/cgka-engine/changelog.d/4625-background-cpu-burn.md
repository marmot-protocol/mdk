### Fixed

- Deduplicate inbound `transport.wire` audit envelopes once `transport_received` records them, eliminating redundant copies on `transport_received`'s `record_context`, `ingest_entry`, and paired `ingest_outcome`/`ingest_error` rows while preserving `record_context.transport.wire` on ignored replay rows (`duplicate` / `own_echo`) that skip `transport_received` (`#4625`).
