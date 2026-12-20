use crate::memory::boxed;
use crate::types::relay::*;
use marmot_uniffi::conversions::{
    AccountRelayHealthFfi, AccountRelayWarningFfi, RelayHealthFaultFfi, RelayHealthRowFfi,
    RelayHealthStateFfi, RelayListPresenceFfi, RelayRepairActionFfi, RelayRoleFfi, RelayStatusFfi,
    RelayWarningKindFfi, RelayWarningSeverityFfi,
};

#[test]
fn invalid_resource_precedes_invalid_endpoint() {
    let mut resource = MarmotRelayTelemetryResource {
        service_version: std::ptr::null_mut(),
        service_instance_id: std::ptr::null_mut(),
        deployment_environment: std::ptr::null_mut(),
        tenant: std::ptr::null_mut(),
        os_type: std::ptr::null_mut(),
        os_version: std::ptr::null_mut(),
        device_model_identifier: std::ptr::null_mut(),
    };
    let mut config = MarmotRelayTelemetryRuntimeConfig {
        resource: &raw mut resource,
        otlp_endpoint: c"\xff".as_ptr().cast_mut(),
        authorization_bearer_token: std::ptr::null_mut(),
    };
    assert!(matches!(
        unsafe { config.to_ffi() },
        Err(crate::MarmotStatus::NullPointer)
    ));
    config.resource = std::ptr::null_mut();
    assert!(matches!(
        unsafe { config.to_ffi() },
        Err(crate::MarmotStatus::InvalidUtf8)
    ));
}

/// A relay health answer reaches C with every field, its absent fault and
/// severity flagged, and frees deeply from its root.
#[test]
fn relay_health_mirrors_every_field_and_frees_deeply() {
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let before = crate::memory::audit::live_allocations();
    let health = MarmotAccountRelayHealth::from(AccountRelayHealthFfi {
        inbox_list: RelayListPresenceFfi::Published,
        rows: vec![
            RelayHealthRowFfi {
                url: "wss://allowed.example".into(),
                roles: vec![RelayRoleFfi::Inbox, RelayRoleFfi::Write],
                state: RelayHealthStateFfi::Unchecked,
                fault: None,
                liveness: RelayStatusFfi::Connected,
                checked_at_unix: None,
                checking: true,
            },
            RelayHealthRowFfi {
                url: "ws://plain.example".into(),
                roles: vec![RelayRoleFfi::Read],
                state: RelayHealthStateFfi::NotAllowed,
                fault: Some(RelayHealthFaultFfi::Unsafe),
                liveness: RelayStatusFfi::Unknown,
                checked_at_unix: None,
                checking: false,
            },
            RelayHealthRowFfi {
                url: "wss://failing.example".into(),
                roles: vec![RelayRoleFfi::Inbox],
                state: RelayHealthStateFfi::Failing,
                fault: Some(RelayHealthFaultFfi::AuthenticationRequired),
                liveness: RelayStatusFfi::Connected,
                checked_at_unix: Some(1_700_000_000),
                checking: false,
            },
        ],
        warnings: vec![AccountRelayWarningFfi {
            kind: RelayWarningKindFfi::SingleInboxRelay,
            severity: RelayWarningSeverityFfi::Notice,
            relays: vec!["wss://allowed.example".into()],
            actions: vec![RelayRepairActionFfi::AddInboxRelay],
        }],
        highest_severity: Some(RelayWarningSeverityFfi::Notice),
        falls_back_to_defaults: false,
    });
    unsafe {
        assert_eq!(health.inbox_list, MarmotRelayListPresence::Published);
        assert_eq!(health.rows_len, 3);
        let allowed = &*health.rows;
        assert_eq!(
            std::ffi::CStr::from_ptr(allowed.url).to_str().unwrap(),
            "wss://allowed.example"
        );
        assert_eq!(
            std::slice::from_raw_parts(allowed.roles, allowed.roles_len),
            [MarmotRelayRole::Inbox, MarmotRelayRole::Write]
        );
        assert_eq!(allowed.state, MarmotRelayHealthState::Unchecked);
        assert!(!allowed.has_fault);
        assert_eq!(allowed.liveness, MarmotRelayStatus::Connected);
        assert!(!allowed.has_checked_at_unix);
        assert!(allowed.checking);
        let refused = &*health.rows.add(1);
        assert_eq!(refused.state, MarmotRelayHealthState::NotAllowed);
        assert!(refused.has_fault);
        assert_eq!(refused.fault, MarmotRelayHealthFault::Unsafe);
        assert!(!refused.checking);
        let failing = &*health.rows.add(2);
        assert_eq!(failing.state, MarmotRelayHealthState::Failing);
        assert!(failing.has_fault);
        assert_eq!(
            failing.fault,
            MarmotRelayHealthFault::AuthenticationRequired
        );
        assert!(failing.has_checked_at_unix);
        assert_eq!(failing.checked_at_unix, 1_700_000_000);
        assert_eq!(health.warnings_len, 1);
        let warning = &*health.warnings;
        assert_eq!(warning.kind, MarmotRelayWarningKind::SingleInboxRelay);
        assert_eq!(warning.severity, MarmotRelayWarningSeverity::Notice);
        assert_eq!(warning.relays_len, 1);
        assert_eq!(
            std::ffi::CStr::from_ptr(*warning.relays).to_str().unwrap(),
            "wss://allowed.example"
        );
        assert_eq!(
            std::slice::from_raw_parts(warning.actions, warning.actions_len),
            [MarmotRelayRepairAction::AddInboxRelay]
        );
        assert!(health.has_highest_severity);
        assert_eq!(health.highest_severity, MarmotRelayWarningSeverity::Notice);
        assert!(!health.falls_back_to_defaults);
        marmot_account_relay_health_free(boxed(health));
    }
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), before);
}
