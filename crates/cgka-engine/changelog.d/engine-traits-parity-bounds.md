### Fixed

- Group disband settlement, disband requests, and local group termination now clear group runtime shadow state without leaking entries across groups or touching unrelated sibling groups.
- Transient errors in `reingest_deferred_peel_row` now schedule confirmation and convergence replay so `Retryable` raw transport rows are not orphaned.
- Strict-cutover replay of legacy `Proposal::Add` now matches direct-ingest rejection (`MessageState::Failed`, `AuditEventKind::Rejection`, and `IngestOutcome::Rejected`) without poisoning valid sibling commits at the same epoch.
- `prepare_queued_outbound_intent` now generates collision-free queued intent IDs using cryptographic entropy plus live-queue disambiguation.
