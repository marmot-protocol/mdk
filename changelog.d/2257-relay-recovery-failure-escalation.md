### Breaking changes

- `transport-nostr`, `transport-nostr-adapter`, and `marmot-app`: `RelayTelemetrySnapshot` adds
  `recovery: Vec<RelayRecoveryStats>` (omitted when empty in JSON; older snapshots still deserialize),
  `RelayRollupEntry` adds `recovery_failures`, `recovery_cooldown_escalations`, and `recovery_unit_breaks`, and
  `rollup_from_snapshots` now takes `recovery: Vec<RelayRecoveryStats>` between `sync` and `metrics`. Update Rust
  struct literals (or use `..Default::default()`) and direct `rollup_from_snapshots` callers (mdk#2257).

### Added

- Escalate persistent per-relay history recovery failures separately from group stall notices (mdk#2257):
  - `marmot_app::recovery_runner` emits transition-only, privacy-safe `tracing::warn!` logs (closed fields only, no
    relay URLs, group IDs, or account IDs) when a required relay enters or steps up persistent recovery cooldown, when
    a `(route, relay)` unit transitions into `Broken(NoProgress | Refused)`, or when a broken unit exhausts timed
    probes.
  - Per-relay history recovery failure, cooldown-escalation, and unit-break counters are recorded under opaque
    `RelayIndex` in `RelayTelemetrySnapshot.recovery` (and rendered in `wn relay-stats`), aggregated into
    `RelayTelemetryRollup`, and exported under the sole `relay` label behind opt-in `RelayExportConsent` as
    `relay_recovery_failures`, `relay_recovery_cooldown_escalations`, and `relay_recovery_unit_breaks`.
