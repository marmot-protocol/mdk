### Breaking changes

- `transport-nostr` and `marmot-app`: removed the four `account_delivery_recovery_*` counters from `RelayPlaneHealth`.
  Nothing has raised them since #4534, so they always read zero (mdk#4936).
- `transport-nostr`, `marmot-observability` and `marmot-app`: removed `EngineReorgMetrics`,
  `RelayTelemetryRollup::engine`, `RelayTelemetryRollup::observed_reorg_rate` and the four `relay_*` export metrics they
  fed. No host ever passed engine metrics in, so the export never contained them. `telemetry_rollup`,
  `rollup_from_snapshots` and the `RelayTelemetryExporter` methods lose their `engine` parameter: drop the `None`.
  `Engine::engine_metrics()` still reports the same numbers locally (mdk#4936).
