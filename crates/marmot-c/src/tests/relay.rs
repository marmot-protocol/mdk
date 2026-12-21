use crate::CEnum;
use crate::memory::boxed;
use crate::types::relay::*;
use marmot_uniffi::conversions::{
    AccountRelayHealthFfi, AccountRelayWarningFfi, RelayCapabilitiesSummaryFfi,
    RelayHealthFaultFfi, RelayHealthRowFfi, RelayHealthStateFfi, RelayListPresenceFfi,
    RelayNip11StatusFfi, RelayRepairActionFfi, RelayRepairApplyOutcomeFfi, RelayRepairEntryFfi,
    RelayRepairModeFfi, RelayRepairProposalFfi, RelayRepairReasonFfi, RelayRepairScopeFfi,
    RelayRepairTagChangeFfi, RelayRepairTagDispositionFfi, RelayRoleFfi, RelayStatusFfi,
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
                last_healthy_unix: None,
                unhealthy_since_unix: None,
                consecutive_failures: 0,
                capabilities: RelayCapabilitiesSummaryFfi::default(),
            },
            RelayHealthRowFfi {
                url: "ws://plain.example".into(),
                roles: vec![RelayRoleFfi::Read],
                state: RelayHealthStateFfi::NotAllowed,
                fault: Some(RelayHealthFaultFfi::Unsafe),
                liveness: RelayStatusFfi::Unknown,
                checked_at_unix: None,
                checking: false,
                last_healthy_unix: None,
                unhealthy_since_unix: None,
                consecutive_failures: 0,
                capabilities: RelayCapabilitiesSummaryFfi::default(),
            },
            RelayHealthRowFfi {
                url: "wss://failing.example".into(),
                roles: vec![RelayRoleFfi::Inbox],
                state: RelayHealthStateFfi::Failing,
                fault: Some(RelayHealthFaultFfi::AuthenticationRequired),
                liveness: RelayStatusFfi::Connected,
                checked_at_unix: Some(1_700_000_000),
                checking: false,
                last_healthy_unix: Some(1_699_900_000),
                unhealthy_since_unix: Some(1_699_950_000),
                consecutive_failures: 4,
                capabilities: RelayCapabilitiesSummaryFfi {
                    nip11_status: RelayNip11StatusFfi::Available,
                    effective_max_event_bytes: Some(65_536),
                    max_content_length: Some(131_072),
                    min_pow_difficulty: Some(24),
                    auth_required: true,
                    payment_required: false,
                    restricted_writes: true,
                    supports_negentropy: true,
                    name: Some("Example Relay".into()),
                    software: Some("strfry".into()),
                    version: Some("1.0.0".into()),
                },
            },
        ],
        warnings: vec![
            AccountRelayWarningFfi {
                kind: RelayWarningKindFfi::SingleInboxRelay,
                severity: RelayWarningSeverityFfi::Notice,
                relays: vec!["wss://allowed.example".into()],
                actions: vec![RelayRepairActionFfi::AddInboxRelay],
                observed_value: Some(1),
                recommended_value: Some(2),
                dismissed: false,
                affected_relays_fingerprint: "fp-single".into(),
                dismissed_until_unix: None,
            },
            AccountRelayWarningFfi {
                kind: RelayWarningKindFfi::InboxRelayUnreachable,
                severity: RelayWarningSeverityFfi::Warning,
                relays: vec!["wss://failing.example".into()],
                actions: vec![RelayRepairActionFfi::RemoveInboxRelay],
                observed_value: Some(50_000),
                recommended_value: Some(43_200),
                dismissed: true,
                affected_relays_fingerprint: "fp-unreachable".into(),
                dismissed_until_unix: Some(1_701_209_600),
            },
        ],
        highest_severity: Some(RelayWarningSeverityFfi::Warning),
        falls_back_to_defaults: false,
        active_highest_severity: Some(RelayWarningSeverityFfi::Notice),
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
        assert!(!allowed.has_last_healthy_unix);
        assert!(!allowed.has_unhealthy_since_unix);
        assert_eq!(allowed.consecutive_failures, 0);
        assert_eq!(
            allowed.capabilities.nip11_status,
            MarmotRelayNip11Status::Unknown
        );
        assert!(!allowed.capabilities.has_effective_max_event_bytes);
        assert!(!allowed.capabilities.has_max_content_length);
        assert!(!allowed.capabilities.has_min_pow_difficulty);
        assert!(!allowed.capabilities.auth_required);
        assert!(!allowed.capabilities.payment_required);
        assert!(!allowed.capabilities.restricted_writes);
        assert!(!allowed.capabilities.supports_negentropy);
        assert!(allowed.capabilities.name.is_null());
        assert!(allowed.capabilities.software.is_null());
        assert!(allowed.capabilities.version.is_null());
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
        assert!(failing.has_last_healthy_unix);
        assert_eq!(failing.last_healthy_unix, 1_699_900_000);
        assert!(failing.has_unhealthy_since_unix);
        assert_eq!(failing.unhealthy_since_unix, 1_699_950_000);
        assert_eq!(failing.consecutive_failures, 4);
        assert_eq!(
            failing.capabilities.nip11_status,
            MarmotRelayNip11Status::Available
        );
        assert!(failing.capabilities.has_effective_max_event_bytes);
        assert_eq!(failing.capabilities.effective_max_event_bytes, 65_536);
        assert!(failing.capabilities.has_max_content_length);
        assert_eq!(failing.capabilities.max_content_length, 131_072);
        assert!(failing.capabilities.has_min_pow_difficulty);
        assert_eq!(failing.capabilities.min_pow_difficulty, 24);
        assert!(failing.capabilities.auth_required);
        assert!(!failing.capabilities.payment_required);
        assert!(failing.capabilities.restricted_writes);
        assert!(failing.capabilities.supports_negentropy);
        assert_eq!(
            std::ffi::CStr::from_ptr(failing.capabilities.name)
                .to_str()
                .unwrap(),
            "Example Relay"
        );
        assert_eq!(
            std::ffi::CStr::from_ptr(failing.capabilities.software)
                .to_str()
                .unwrap(),
            "strfry"
        );
        assert_eq!(
            std::ffi::CStr::from_ptr(failing.capabilities.version)
                .to_str()
                .unwrap(),
            "1.0.0"
        );
        assert_eq!(health.warnings_len, 2);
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
        assert!(warning.has_observed_value);
        assert_eq!(warning.observed_value, 1);
        assert!(warning.has_recommended_value);
        assert_eq!(warning.recommended_value, 2);
        assert!(!warning.dismissed);
        assert_eq!(
            std::ffi::CStr::from_ptr(warning.affected_relays_fingerprint)
                .to_str()
                .unwrap(),
            "fp-single"
        );
        assert!(!warning.has_dismissed_until_unix);
        let dismissed_warning = &*health.warnings.add(1);
        assert_eq!(
            dismissed_warning.kind,
            MarmotRelayWarningKind::InboxRelayUnreachable
        );
        assert!(dismissed_warning.has_observed_value);
        assert_eq!(dismissed_warning.observed_value, 50_000);
        assert!(dismissed_warning.has_recommended_value);
        assert_eq!(dismissed_warning.recommended_value, 43_200);
        assert!(dismissed_warning.dismissed);
        assert_eq!(
            std::ffi::CStr::from_ptr(dismissed_warning.affected_relays_fingerprint)
                .to_str()
                .unwrap(),
            "fp-unreachable"
        );
        assert!(dismissed_warning.has_dismissed_until_unix);
        assert_eq!(dismissed_warning.dismissed_until_unix, 1_701_209_600);
        assert!(health.has_highest_severity);
        assert_eq!(health.highest_severity, MarmotRelayWarningSeverity::Warning);
        assert!(!health.falls_back_to_defaults);
        assert!(health.has_active_highest_severity);
        assert_eq!(
            health.active_highest_severity,
            MarmotRelayWarningSeverity::Notice
        );
        marmot_account_relay_health_free(boxed(health));

        // Verify inline `has_active_highest_severity == false` when all warnings are dismissed.
        let cleared_active = MarmotAccountRelayHealth::from(AccountRelayHealthFfi {
            inbox_list: RelayListPresenceFfi::Published,
            rows: Vec::new(),
            warnings: Vec::new(),
            highest_severity: Some(RelayWarningSeverityFfi::Warning),
            falls_back_to_defaults: false,
            active_highest_severity: None,
        });
        assert!(cleared_active.has_highest_severity);
        assert!(!cleared_active.has_active_highest_severity);
        marmot_account_relay_health_free(boxed(cleared_active));
    }
    // Verify appended warning kind and repair action discriminants remain additive and out-of-range rejects.
    assert_eq!(
        MarmotRelayWarningKind::from_c(5),
        Ok(MarmotRelayWarningKind::TooManyInboxRelays)
    );
    assert_eq!(
        MarmotRelayWarningKind::from_c(10),
        Ok(MarmotRelayWarningKind::Nip65RelaysNotAllowed)
    );
    assert_eq!(
        MarmotRelayWarningKind::from_c(11),
        Ok(MarmotRelayWarningKind::RelayEventLimitTooSmall)
    );
    assert_eq!(
        MarmotRelayWarningKind::from_c(12),
        Ok(MarmotRelayWarningKind::InboxRelayRestrictsSenders)
    );
    assert_eq!(
        MarmotRelayWarningKind::from_c(13),
        Ok(MarmotRelayWarningKind::RelayRequiresHighPow)
    );
    assert_eq!(
        MarmotRelayWarningKind::from_c(14),
        Err(crate::MarmotStatus::InvalidArgument)
    );
    assert_eq!(
        MarmotRelayNip11Status::from_c(0),
        Ok(MarmotRelayNip11Status::Unknown)
    );
    assert_eq!(
        MarmotRelayNip11Status::from_c(3),
        Ok(MarmotRelayNip11Status::Malformed)
    );
    assert_eq!(
        MarmotRelayNip11Status::from_c(4),
        Err(crate::MarmotStatus::InvalidArgument)
    );
    assert_eq!(
        MarmotRelayRepairAction::from_c(2),
        Ok(MarmotRelayRepairAction::RemoveNip65Relay)
    );
    assert_eq!(
        MarmotRelayRepairAction::from_c(3),
        Ok(MarmotRelayRepairAction::TrimInboxRelays)
    );
    assert_eq!(
        MarmotRelayRepairAction::from_c(4),
        Ok(MarmotRelayRepairAction::TrimRelays)
    );
    assert_eq!(
        MarmotRelayRepairAction::from_c(5),
        Err(crate::MarmotStatus::InvalidArgument)
    );
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), before);
}

#[test]
fn relay_repair_proposal_and_outcome_round_trip_and_validate_inputs() {
    #[cfg(feature = "alloc-audit")]
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let before = crate::memory::audit::live_allocations();

    let proposal_ffi = RelayRepairProposalFfi {
        scope: RelayRepairScopeFfi::All,
        mode: RelayRepairModeFfi::Applicable,
        proposal_id: "digest-hex-1".into(),
        base_inbox_event_id: Some("ev-inbox-1".into()),
        base_nip65_event_id: None,
        base_inbox_created_at: Some(1_700_000_010),
        base_nip65_created_at: None,
        inbox_changes: vec![
            RelayRepairTagChangeFfi {
                disposition: RelayRepairTagDispositionFfi::Removed,
                url: Some("wss://retired.example".into()),
                raw_fields: vec!["relay".into(), "wss://retired.example".into()],
                roles: vec![RelayRoleFfi::Inbox],
                reason: Some(RelayRepairReasonFfi::Retired),
            },
            RelayRepairTagChangeFfi {
                disposition: RelayRepairTagDispositionFfi::Retained,
                url: None,
                raw_fields: vec!["client".into(), "whitenoise".into()],
                roles: Vec::new(),
                reason: None,
            },
        ],
        nip65_changes: Vec::new(),
        adding: vec![RelayRepairEntryFfi {
            url: "wss://default.example".into(),
            roles: vec![RelayRoleFfi::Inbox],
            reason: Some(RelayRepairReasonFfi::RestoresMinimumRedundancy),
        }],
        removing: vec![RelayRepairEntryFfi {
            url: "wss://retired.example".into(),
            roles: vec![RelayRoleFfi::Inbox],
            reason: Some(RelayRepairReasonFfi::Retired),
        }],
        retaining: vec![RelayRepairEntryFfi {
            url: "wss://good.example".into(),
            roles: vec![RelayRoleFfi::Inbox, RelayRoleFfi::Write, RelayRoleFfi::Read],
            reason: None,
        }],
    };

    let mut c_proposal = MarmotRelayRepairProposal::from(proposal_ffi.clone());
    let round_tripped = unsafe { c_proposal.to_ffi() }.expect("valid C proposal must round-trip");
    assert_eq!(round_tripped, proposal_ffi);

    // Out-of-range enum discriminants must be rejected without UB.
    let saved_scope = c_proposal.scope;
    c_proposal.scope = 99;
    assert_eq!(
        unsafe { c_proposal.to_ffi() },
        Err(crate::MarmotStatus::InvalidArgument)
    );
    c_proposal.scope = saved_scope;

    let saved_mode = c_proposal.mode;
    c_proposal.mode = 99;
    assert_eq!(
        unsafe { c_proposal.to_ffi() },
        Err(crate::MarmotStatus::InvalidArgument)
    );
    c_proposal.mode = saved_mode;

    unsafe {
        let first_change = &mut *c_proposal.inbox_changes;
        let saved_reason = first_change.reason;
        first_change.reason = 99;
        assert_eq!(
            c_proposal.to_ffi(),
            Err(crate::MarmotStatus::InvalidArgument)
        );
        first_change.reason = saved_reason;

        let first_entry = &mut *c_proposal.adding;
        let saved_role = *first_entry.roles;
        *first_entry.roles = 99;
        assert_eq!(
            c_proposal.to_ffi(),
            Err(crate::MarmotStatus::InvalidArgument)
        );
        *first_entry.roles = saved_role;

        marmot_relay_repair_proposal_free(boxed(c_proposal));
        marmot_relay_repair_proposal_free(std::ptr::null_mut());
    }

    let outcome_ffi = RelayRepairApplyOutcomeFfi {
        inbox_published: true,
        nip65_published: false,
        inbox_event_id: Some("ev-new-inbox".into()),
        nip65_event_id: None,
        inbox_error: None,
        nip65_error: Some("publish".into()),
        health: AccountRelayHealthFfi {
            inbox_list: RelayListPresenceFfi::Published,
            rows: Vec::new(),
            warnings: Vec::new(),
            highest_severity: None,
            falls_back_to_defaults: false,
            active_highest_severity: None,
        },
    };
    let c_outcome = MarmotRelayRepairApplyOutcome::from(outcome_ffi);
    assert!(c_outcome.inbox_published);
    assert!(!c_outcome.nip65_published);
    assert!(!c_outcome.inbox_event_id.is_null());
    assert!(c_outcome.nip65_event_id.is_null());
    assert!(c_outcome.inbox_error.is_null());
    assert!(!c_outcome.nip65_error.is_null());
    unsafe {
        marmot_relay_repair_apply_outcome_free(boxed(c_outcome));
        marmot_relay_repair_apply_outcome_free(std::ptr::null_mut());
    }

    // Verify all new C enum discriminant bounds.
    assert_eq!(
        MarmotRelayRepairScope::from_c(2),
        Ok(MarmotRelayRepairScope::Nip65Only)
    );
    assert_eq!(
        MarmotRelayRepairScope::from_c(3),
        Err(crate::MarmotStatus::InvalidArgument)
    );
    assert_eq!(
        MarmotRelayRepairMode::from_c(2),
        Ok(MarmotRelayRepairMode::ManualReview)
    );
    assert_eq!(
        MarmotRelayRepairMode::from_c(3),
        Err(crate::MarmotStatus::InvalidArgument)
    );
    assert_eq!(
        MarmotRelayRepairTagDisposition::from_c(2),
        Ok(MarmotRelayRepairTagDisposition::Added)
    );
    assert_eq!(
        MarmotRelayRepairTagDisposition::from_c(3),
        Err(crate::MarmotStatus::InvalidArgument)
    );
    assert_eq!(
        MarmotRelayRepairReason::from_c(9),
        Ok(MarmotRelayRepairReason::RestoresMinimumRedundancy)
    );
    assert_eq!(
        MarmotRelayRepairReason::from_c(10),
        Err(crate::MarmotStatus::InvalidArgument)
    );

    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), before);
}
