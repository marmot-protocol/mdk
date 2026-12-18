use crate::MarmotStatus;
use crate::commands::marmot_set_product_analytics_runtime_config;
use crate::memory::CFree;
use crate::types::product_analytics::*;
use marmot_uniffi::conversions::{
    DiagnosticsExporterStatusFfi, ProductAnalyticsMetadataFfi, ProductAnalyticsRuntimeConfigFfi,
    ProductEventModeFfi, ProductEventSchemaFfi, ProductPropertyKindFfi, ProductPropertySchemaFfi,
    UsageDiagnosticsDecisionFfi, UsageDiagnosticsSettingsFfi, UsageDiagnosticsStatusFfi,
};

#[test]
fn product_analytics_c_accepts_64_host_schemas_and_rejects_65() {
    let _guard = crate::memory::audit::test_lock();
    keyring_core::set_default_store(keyring_core::mock::Store::new().unwrap());
    let dir = tempfile::tempdir().unwrap();
    let root = std::ffi::CString::new(dir.path().to_str().unwrap()).unwrap();
    let relays = [c"wss://relay.example".as_ptr()];
    let mut client = std::ptr::null_mut();
    assert_eq!(
        unsafe {
            crate::marmot_client_new(
                root.as_ptr(),
                relays.as_ptr(),
                relays.len(),
                crate::deployment::OwnedDeployment::white_noise().as_ptr(),
                &mut client,
            )
        },
        MarmotStatus::Ok
    );

    let mut config = MarmotProductAnalyticsRuntimeConfig::from(ProductAnalyticsRuntimeConfigFfi {
        events_endpoint: None,
        app_key: None,
        metadata: ProductAnalyticsMetadataFfi {
            app_version: "1.0".into(),
            os_family: "linux".into(),
            os_major_version: "1".into(),
            device_class: "desktop".into(),
            host_surface: "native".into(),
            environment: "development".into(),
            is_debug: true,
        },
        registry: (0..65)
            .map(|index| ProductEventSchemaFfi {
                name: format!("app_boundary_{index}"),
                mode: ProductEventModeFfi::Aggregate,
                properties: vec![],
            })
            .collect(),
        allow_loopback: false,
        operator: "fixture".into(),
    });
    config.registry_len = 64;
    let at_limit = unsafe { marmot_set_product_analytics_runtime_config(client, &config) };
    config.registry_len = 65;
    let over_limit = unsafe { marmot_set_product_analytics_runtime_config(client, &config) };
    unsafe {
        config.free_in_place();
        crate::marmot_client_free(client);
    }
    assert_eq!(at_limit, MarmotStatus::Ok);
    assert_eq!(over_limit, MarmotStatus::InvalidArgument);
}

#[test]
fn product_records_preserve_every_config_field_and_free_nested_allocations() {
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let start = crate::memory::audit::live_allocations();
    let mut record = MarmotProductAnalyticsRuntimeConfig::from(ProductAnalyticsRuntimeConfigFfi {
        events_endpoint: Some("https://analytics.example/prefix/api/v0/events".into()),
        app_key: Some("A-SH-test".into()),
        operator: "test_operator".into(),
        allow_loopback: true,
        metadata: ProductAnalyticsMetadataFfi {
            app_version: "1.2.3".into(),
            os_family: "ios".into(),
            os_major_version: "26".into(),
            device_class: "phone".into(),
            host_surface: "native".into(),
            environment: "staging".into(),
            is_debug: true,
        },
        registry: vec![ProductEventSchemaFfi {
            name: "app_action".into(),
            mode: ProductEventModeFfi::Aggregate,
            properties: vec![ProductPropertySchemaFfi {
                name: "action".into(),
                kind: ProductPropertyKindFfi::Enum,
                choices: vec!["open".into(), "close".into()],
            }],
        }],
    });
    let ffi = unsafe { record.to_ffi() }.unwrap();
    assert_eq!(
        ffi.events_endpoint.as_deref(),
        Some("https://analytics.example/prefix/api/v0/events")
    );
    assert_eq!(ffi.app_key.as_deref(), Some("A-SH-test"));
    assert_eq!(ffi.operator, "test_operator");
    assert!(ffi.allow_loopback);
    assert_eq!(ffi.metadata.app_version, "1.2.3");
    assert_eq!(ffi.metadata.os_family, "ios");
    assert_eq!(ffi.metadata.os_major_version, "26");
    assert_eq!(ffi.metadata.device_class, "phone");
    assert_eq!(ffi.metadata.host_surface, "native");
    assert_eq!(ffi.metadata.environment, "staging");
    assert!(ffi.metadata.is_debug);
    assert_eq!(ffi.registry[0].name, "app_action");
    assert_eq!(ffi.registry[0].mode, ProductEventModeFfi::Aggregate);
    assert_eq!(ffi.registry[0].properties[0].name, "action");
    assert_eq!(
        ffi.registry[0].properties[0].kind,
        ProductPropertyKindFfi::Enum
    );
    assert_eq!(ffi.registry[0].properties[0].choices, ["open", "close"]);
    assert!(!format!("{ffi:?}").contains("A-SH-test"));
    unsafe { record.free_in_place() };
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), start);
}

#[test]
fn consent_status_fields_and_null_array_rejection() {
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let start = crate::memory::audit::live_allocations();
    let settings = MarmotUsageDiagnosticsSettings::from(UsageDiagnosticsSettingsFfi {
        decision: UsageDiagnosticsDecisionFfi::Granted,
        policy_revision: "policy".into(),
        registry_revision: "registry".into(),
        updated_at_ms: 123,
        previously_enabled: true,
    });
    assert_eq!(
        settings.decision,
        MarmotUsageDiagnosticsDecision::Granted as u32
    );
    assert_eq!(
        unsafe { crate::Abi::required_str(settings.policy_revision) }.unwrap(),
        "policy"
    );
    assert_eq!(
        unsafe { crate::Abi::required_str(settings.registry_revision) }.unwrap(),
        "registry"
    );
    assert_eq!(settings.updated_at_ms, 123);
    assert_eq!(settings.previously_enabled, 1);
    unsafe { marmot_usage_diagnostics_settings_free(crate::memory::boxed(settings)) };
    let status = MarmotUsageDiagnosticsStatus::from(UsageDiagnosticsStatusFfi {
        consent: UsageDiagnosticsDecisionFfi::Granted,
        telemetry: DiagnosticsExporterStatusFfi::Ready,
        product_analytics: DiagnosticsExporterStatusFfi::Unconfigured,
        queued_events: 12,
        dropped_events: 23,
        accepted_batches: 34,
        failed_batches: 45,
    });
    assert_eq!(
        status.consent,
        MarmotUsageDiagnosticsDecision::Granted as u32
    );
    assert_eq!(
        status.telemetry,
        MarmotDiagnosticsExporterStatus::Ready as u32
    );
    assert_eq!(
        status.product_analytics,
        MarmotDiagnosticsExporterStatus::Unconfigured as u32
    );
    assert_eq!(
        (
            status.queued_events,
            status.dropped_events,
            status.accepted_batches,
            status.failed_batches
        ),
        (12, 23, 34, 45)
    );
    unsafe { marmot_usage_diagnostics_status_free(crate::memory::boxed(status)) };
    let invalid = MarmotProductEvent {
        name: c"event".as_ptr().cast_mut(),
        properties: std::ptr::null_mut(),
        properties_len: 1,
    };
    assert!(matches!(
        unsafe { invalid.to_ffi() },
        Err(MarmotStatus::InvalidArgument)
    ));
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), start);
}
