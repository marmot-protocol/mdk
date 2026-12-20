### Fixed

- Gate background `RecoveryRunner` sweeps, periodic NIP-77 re-checks, epoch-gap return visits, timed probes, and background storage-maintenance jobs (`ContentBackfill`, `LegacyPromotion`, `Housekeeping`) under `pause_maintenance()` while keeping live-frame fence unblocking and explicit foreground repair active, and offload heavy synchronous MLS/SQLite ingest, convergence, recovery, and storage-maintenance turns off multi-threaded Tokio async workers with cooperative batch pacing (`#4625`).
