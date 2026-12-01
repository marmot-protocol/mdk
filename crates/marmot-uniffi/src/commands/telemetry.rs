//! Host-app performance telemetry commands.

use std::time::Duration;

use crate::conversions::{
    AppPerformanceSnapshotFfi, HostPerformanceOperationFfi, HostPerformanceOutcomeFfi,
    ProductRecordResultFfi,
};
use crate::{Marmot, MarmotKitError};

#[uniffi::export]
impl Marmot {
    /// Record an app-defined timing in the consent-gated product event pipeline.
    /// Register `name` with `elapsed: DurationBucket` and `outcome: Enum` choices
    /// `success`/`failure` in the product analytics config. Milliseconds are
    /// bucketed before recording; this does not add an OTLP performance metric.
    pub fn record_host_timing(
        &self,
        name: String,
        duration_ms: u64,
        outcome: HostPerformanceOutcomeFfi,
    ) -> Result<ProductRecordResultFfi, MarmotKitError> {
        Ok(self
            .runtime
            .record_host_timing(name, Duration::from_millis(duration_ms), outcome.into())?
            .into())
    }

    /// Record one approved host-app milestone.
    ///
    /// The operation is a closed enum and the exported metrics carry no
    /// caller-supplied labels.
    pub fn record_host_performance(
        &self,
        operation: HostPerformanceOperationFfi,
        duration_ms: u64,
        outcome: HostPerformanceOutcomeFfi,
    ) {
        self.runtime.record_host_performance(
            operation.into(),
            Duration::from_millis(duration_ms),
            outcome.into(),
        );
    }

    /// Read the process-wide app-performance snapshot for debug/diagnostics
    /// surfaces and on-demand support dumps.
    ///
    /// Read-only and privacy-safe by construction: cumulative counters and
    /// fixed-bucket millisecond histograms per reviewed operation, with no
    /// account, group, message, relay, URL, pubkey, payload, or key material.
    pub fn app_performance_snapshot(&self) -> AppPerformanceSnapshotFfi {
        self.runtime.app_performance_snapshot().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_performance_snapshot_crosses_the_ffi_boundary() {
        // Mirrors draft_round_trip_crosses_runtime_and_ffi_boundaries: poll
        // the app-runtime chain on a thread with enough stack for debug
        // builds.
        let test_thread = std::thread::Builder::new()
            .name("ffi-app-performance-snapshot".to_owned())
            .stack_size(4 * 1024 * 1024)
            .spawn(|| {
                let test_runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                test_runtime.block_on(async {
                    let root = tempfile::tempdir().expect("tempdir");
                    let app = marmot_app::MarmotApp::with_relays(
                        root.path(),
                        vec!["wss://relay.example".to_owned()],
                    );
                    let runtime = app.runtime();
                    let kit = Marmot { app, runtime };

                    assert_eq!(
                        kit.record_host_timing(
                            "app_inbox_layout".into(),
                            250,
                            HostPerformanceOutcomeFfi::Success,
                        )
                        .unwrap(),
                        ProductRecordResultFfi::IgnoredDisabled,
                    );

                    // A workspace test can enable the recorder through another crate's dev edge.
                    let expect_off =
                        std::env::var_os("MARMOT_EXPECT_APP_PERFORMANCE_TELEMETRY_OFF").is_some()
                            || (!cfg!(feature = "app-performance-telemetry")
                                && kit.app_performance_snapshot().runtime_operations.is_empty());
                    kit.record_host_performance(
                        HostPerformanceOperationFfi::SplashReady,
                        250,
                        HostPerformanceOutcomeFfi::Success,
                    );

                    let snapshot = kit.app_performance_snapshot();
                    let splash = &snapshot.host_splash_ready;
                    if expect_off {
                        assert!(snapshot.runtime_operations.is_empty());
                        assert_eq!(
                            (splash.attempts, splash.successes, splash.failures),
                            (0, 0, 0)
                        );
                        assert!(splash.duration_ms.buckets.is_empty());
                        assert_eq!(splash.duration_ms.overflow_count, 0);
                        assert_eq!(splash.duration_ms.sum_ms, 0);
                    } else {
                        assert_eq!(splash.attempts, 1);
                        assert_eq!(splash.successes, 1);
                        assert_eq!(splash.duration_ms.sum_ms, 250);
                    }
                    assert_eq!(snapshot.group_invite_members.attempts, 0);
                });
            })
            .unwrap();
        test_thread.join().unwrap();
    }

    #[cfg(feature = "otlp-export")]
    #[tokio::test]
    async fn runtime_exports_relay_metrics() {
        use marmot_app::{
            RelayTelemetryResource, RelayTelemetryRuntimeConfig, RelayTelemetrySettings,
        };
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/v1/metrics", listener.local_addr().unwrap());
        let collector = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = BufReader::new(stream);
            let mut content_length = None;
            loop {
                let mut line = String::new();
                assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    content_length = Some(value.trim().parse::<usize>().unwrap());
                }
            }
            let mut body = vec![0; content_length.unwrap()];
            socket.read_exact(&mut body).await.unwrap();
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            body
        });

        let root = tempfile::tempdir().unwrap();
        let app = marmot_app::MarmotApp::with_relays(root.path(), Vec::new());
        app.set_usage_diagnostics_consent(true).unwrap();
        app.set_relay_telemetry_settings(RelayTelemetrySettings {
            export_enabled: true,
            export_interval_seconds: 10,
        })
        .unwrap();
        let runtime = app.runtime();
        runtime
            .set_relay_telemetry_runtime_config(RelayTelemetryRuntimeConfig {
                otlp_endpoint: Some(endpoint),
                authorization_bearer_token: Some("fixture".into()),
                resource: Some(RelayTelemetryResource {
                    service_version: "0.0.1".into(),
                    service_instance_id: "8e1ca50b-05a2-4c31-a31c-1e69c75a9366".into(),
                    deployment_environment: "test".into(),
                    tenant: "mdk".into(),
                    os_type: "linux".into(),
                    os_version: "1".into(),
                    device_model_identifier: None,
                }),
            })
            .unwrap();
        runtime.set_usage_diagnostics_consent(true).unwrap();
        runtime.start().await.unwrap();
        assert_eq!(
            runtime.usage_diagnostics_status().telemetry,
            marmot_app::DiagnosticsExporterStatus::Ready,
        );
        let body = tokio::time::timeout(Duration::from_secs(5), collector)
            .await
            .expect("runtime sends an OTLP request")
            .unwrap();
        runtime.shutdown().await;

        let has_metric = |name: &[u8]| body.windows(name.len()).any(|window| window == name);
        assert!(has_metric(b"relay_publish_attempts"));
        let expect_app = std::env::var_os("MARMOT_EXPECT_APP_PERFORMANCE_TELEMETRY_OFF").is_none()
            && !runtime
                .app_performance_snapshot()
                .runtime_operations
                .is_empty();
        assert_eq!(has_metric(b"app_start_attempts"), expect_app);
    }
}
