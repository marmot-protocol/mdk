//! The code that ships Marmot diagnostics off the device: the relay-telemetry OTLP exporter,
//! product analytics with its usage-diagnostics consent state, the app-performance recorder, the
//! audit OTLP sender, the collector dial-safety helper they share, and the exporters' resolved
//! configuration (mdk#2627).
//!
//! `marmot-app` records through [`Observer`], runs the collectors through [`wiring`], and
//! re-exports the types hosts name at their `marmot_app::` paths.
//!
//! The root re-exports are the surface. Three modules stay public because their path is part of
//! it: `marmot-app` re-exports [`product_analytics`] and [`audit_otlp_sender`] as modules hosts
//! name, and [`wiring`]'s functions read only qualified.

mod app_telemetry;
pub mod audit_otlp_sender;
mod collector_host_safety;
mod export_config;
mod observer;
pub mod product_analytics;
mod relay_telemetry_export;
pub mod wiring;

pub use app_telemetry::runtime::{Observation, Outcome};
pub use app_telemetry::{
    AppPerformanceOperation, AppPerformanceOperationSnapshot, AppPerformanceSnapshot,
    AppPerformanceTelemetry, HostPerformanceOperation, HostPerformanceOutcome,
    RuntimePerformanceOperation, RuntimePerformanceSnapshot, SyncErrorClass,
    SyncFailureClassification, SyncFailureCount, SyncFailureStage, bounded_advisory_step,
    hand_in_sqlcipher_probe_counters,
};
pub use audit_otlp_sender::{AuditOtlpSendResult, AuditOtlpSender, AuditOtlpSenderConfigError};
pub use collector_host_safety::{
    CollectorRequestError, HttpClientBuilder, PinnedCollector, hand_in_http_builder, pin_with,
    system_resolve,
};
pub use export_config::{
    DEFAULT_EXPORT_INTERVAL, RelayTelemetryExportConfig, RelayTelemetryResource,
    RelayTelemetryRuntimeConfig, endpoint_transport_allowed, trim_optional,
};
pub use observer::{
    AuditExpiryOutcome, MaintenanceHealth, MaintenanceHealthState, ObservedOperation, Observer,
    OnboardingPause, PerformanceRecorder, ProductBacklogSource, ProductOperation, ProductRecorder,
    StorageFailureKind, confirmed_or_failure, permit_valid, send_outcome, success_or_failure,
};
pub use product_analytics::*;
pub use relay_telemetry_export::{
    ExportHistogram, ExportMetricPoint, ExportMetricValue, RelayExportError,
    RelayTelemetryExportBatch, RelayTelemetryExporter, build_export_batch,
    build_export_batch_with_app_performance, metric_names,
};

// What only `marmot-app`'s tests reach, including every type their signatures name.
#[cfg(any(test, feature = "test-support"))]
pub use collector_host_safety::{CONNECT_TIMEOUT, REQUEST_TIMEOUT, resolve_with_for_test};
#[cfg(all(
    any(test, feature = "test-support"),
    feature = "product-analytics-export"
))]
pub use product_analytics::fixtures::test_product_collector;
#[cfg(any(test, feature = "test-support"))]
pub use product_analytics::fixtures::{FakeClock, configured, grant};

#[cfg(test)]
fn run_isolated_test(marker: &str, name: &str) {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture"])
        .env(marker, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("test result: ok. 1 passed"),
        "the isolated test {name} must actually execute"
    );
}
