### Fixed

- Cache per-group deferred-peel capacity refusals in a bounded in-memory set of fixed 32-byte delivery digests in `cgka-engine`, skipping redundant live and recovery-context peel attempts when the same refused delivery is redelivered while the group's peel state, retained anchors, and deferred-peel capacity are unchanged, while still re-evaluating smaller or modified same-ID redeliveries (`#3591`). `EngineMetricsSnapshot::deferred_peel_*_capacity_refusals` now counts evaluated capacity refusals and omits cached fast-path redeliveries.
