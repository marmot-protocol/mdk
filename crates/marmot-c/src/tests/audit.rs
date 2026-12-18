use crate::memory::CFree;
use crate::types::audit::*;
use marmot_uniffi::conversions::{
    AuditDeliveryBacklogV5Ffi, AuditDeliveryFailureKindV5Ffi, AuditDeliveryFailureV5Ffi,
    AuditDeliveryStatusV5Ffi, AuditLogSourceFfi,
};

#[test]
fn audit_source_survives_c_conversion_and_deep_free() {
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let start = crate::memory::audit::live_allocations();
    let mut c = MarmotAuditLogSource::from(AuditLogSourceFfi {
        hardware_model: Some("iPhone17,3".into()),
        platform: Some("ios".into()),
        app_version: None,
    });
    assert!(c.app_version.is_null());
    let returned = unsafe { c.to_ffi() }.unwrap();
    assert_eq!(returned.hardware_model.as_deref(), Some("iPhone17,3"));
    assert_eq!(returned.platform.as_deref(), Some("ios"));
    assert_eq!(returned.app_version, None);
    unsafe { c.free_in_place() };
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), start);
}

#[test]
fn delivery_status_carries_failure_kind_http_status_and_backlog_then_deep_frees() {
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let start = crate::memory::audit::live_allocations();
    let status = |kind, http_status| AuditDeliveryStatusV5Ffi {
        account_ref: "alice".into(),
        destination_configured: true,
        last_success_at_ms: None,
        last_failure: Some(AuditDeliveryFailureV5Ffi {
            kind,
            http_status,
            at_ms: 7,
        }),
        consecutive_failures: 3,
        rejected_batches: 0,
        paused: http_status.is_some(),
        backlog: Some(AuditDeliveryBacklogV5Ffi {
            undelivered_bytes: 1024,
            undelivered_segments: 2,
            gaps: 1,
            oldest_undelivered_at_ms: Some(5),
            observed_at_ms: 6,
        }),
    };
    let mut list = MarmotAuditDeliveryStatusV5List::from(vec![
        status(AuditDeliveryFailureKindV5Ffi::ReceiverBlocked, Some(401)),
        status(AuditDeliveryFailureKindV5Ffi::StateOverLimit, None),
    ]);
    let rows = unsafe { std::slice::from_raw_parts(list.items, list.len) };
    let blocked = unsafe { &*rows[0].last_failure };
    assert!(matches!(
        blocked.kind,
        MarmotAuditDeliveryFailureKindV5::ReceiverBlocked
    ));
    assert!(blocked.has_http_status);
    assert_eq!(blocked.http_status, 401);
    assert!(rows[0].paused);
    let local = unsafe { &*rows[1].last_failure };
    assert!(matches!(
        local.kind,
        MarmotAuditDeliveryFailureKindV5::StateOverLimit
    ));
    assert!(!local.has_http_status);
    assert!(!rows[1].has_last_success_at_ms);
    let backlog = unsafe { &*rows[1].backlog };
    assert_eq!(backlog.undelivered_bytes, 1024);
    assert_eq!(backlog.undelivered_segments, 2);
    assert_eq!(backlog.gaps, 1);
    assert!(backlog.has_oldest_undelivered_at_ms);
    assert_eq!(backlog.oldest_undelivered_at_ms, 5);
    unsafe { list.free_in_place() };
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), start);
}
