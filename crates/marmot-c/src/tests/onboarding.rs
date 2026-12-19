use crate::CEnum;
use crate::memory::{audit, boxed, free_boxed};
use crate::types::onboarding::*;
use marmot_uniffi::conversions::UserProfileMetadataFfi;
use marmot_uniffi::conversions::{
    OnboardingActionFfi, OnboardingCheckOutcomeFfi, OnboardingCheckPurposeFfi,
    OnboardingCreatedInboxListFfi, OnboardingDeviceDiscoveryFfi, OnboardingDevicePackageFfi,
    OnboardingFindingContextFfi, OnboardingFindingFfi, OnboardingIssueFfi,
    OnboardingRelayCapabilityFfi, OnboardingRelayRemovalReasonFfi, OnboardingRelayRepairFfi,
    OnboardingRelayRepairModeFfi, OnboardingRelayTagChangeFfi, OnboardingRelayTagDispositionFfi,
    OnboardingRelayTagFfi, OnboardingRelayTagRoleFfi, OnboardingRepairProposalFfi,
    OnboardingSingleDeviceNoticeFfi, OnboardingSnapshotFfi, OnboardingStatusFfi, OnboardingStepFfi,
    OnboardingStepStateFfi,
};
#[test]
fn onboarding_snapshot_deep_free_releases_nested_proposal_and_actions() {
    let _guard = audit::test_lock();
    let before = audit::live_allocations();
    let ffi = OnboardingSnapshotFfi {
        account_id_hex: "account".into(),
        recovery_epoch: Some("recovery epoch".into()),
        revision: 4,
        ready: false,
        cancellation_pending: false,
        steps: vec![OnboardingStepStateFfi {
            step: OnboardingStepFfi::Follows,
            status: OnboardingStatusFfi::NeedsInput,
            findings: vec![OnboardingFindingFfi {
                issue: OnboardingIssueFfi::Malformed,
                endpoint: Some("wss://example.com".into()),
                context: OnboardingFindingContextFfi::PublishedDeclaration,
                purpose: OnboardingCheckPurposeFfi::DeclarationValidation,
                outcome: OnboardingCheckOutcomeFfi::Failure,
                declared_capability: OnboardingRelayCapabilityFfi::ReadAndWrite,
                actions: vec![OnboardingActionFfi::ApproveRepair],
                observed_revision: Some(3),
            }],
            actions: vec![OnboardingActionFfi::ApproveRepair],
            checked_at: Some(42),
        }],
        single_device_notice: Some(OnboardingSingleDeviceNoticeFfi {
            discovery: OnboardingDeviceDiscoveryFfi::OtherInstallationPossible,
            other_packages: vec![OnboardingDevicePackageFfi {
                slot_id: "slot".into(),
                key_package_ref_hex: Some("ref".into()),
                event_id_hex: "event".into(),
                published_at: 40,
                expires_at: Some(90),
                usable: true,
                client: Some("Example Chat".into()),
            }],
            discovery_complete: false,
            acknowledged_at: Some(42),
        }),
        created_inbox_list: Some(OnboardingCreatedInboxListFfi {
            relays: vec!["wss://inbox.example".into()],
            event_id: "inbox-event-id".into(),
            published_at: 77,
        }),
        proposal: Some(OnboardingRepairProposalFfi {
            step: OnboardingStepFfi::Follows,
            revision: 4,
            previous_event_id: Some("previous".into()),
            read_relays: vec!["wss://example.com".into()],
            write_relays: vec![],
            profile: Some(UserProfileMetadataFfi {
                name: Some("name".into()),
                display_name: None,
                about: None,
                picture: None,
                banner: None,
                nip05: None,
                lud16: None,
            }),
            follows: Some(vec!["follow".into()]),
            relay_repair: Some(OnboardingRelayRepairFfi {
                mode: OnboardingRelayRepairModeFfi::RemovalAndAdditive,
                original_event_id: Some("event-id".into()),
                original_content: "a\0b\"\\🙂".into(),
                proposed_content: "a\0b\"\\🙂".into(),
                before_tags: vec![OnboardingRelayTagFfi {
                    fields: vec![
                        "r".into(),
                        "wss://retired.example".into(),
                        "a\0b\"\\🙂".into(),
                        "".into(),
                    ],
                    endpoint: Some("wss://retired.example".into()),
                    role: OnboardingRelayTagRoleFfi::Unmarked,
                }],
                after_tags: vec![OnboardingRelayTagFfi {
                    fields: vec![
                        "r".into(),
                        "wss://safe.example".into(),
                        "a\0b\"\\🙂".into(),
                        "".into(),
                    ],
                    endpoint: Some("wss://safe.example".into()),
                    role: OnboardingRelayTagRoleFfi::Unmarked,
                }],
                changes: vec![
                    OnboardingRelayTagChangeFfi {
                        disposition: OnboardingRelayTagDispositionFfi::Added,
                        before_index: None,
                        after_index: Some(0),
                        fields: vec![
                            "r".into(),
                            "wss://safe.example".into(),
                            "a\0b\"\\🙂".into(),
                            "".into(),
                        ],
                        endpoint: Some("wss://safe.example".into()),
                        role: OnboardingRelayTagRoleFfi::Unmarked,
                        restores: OnboardingRelayCapabilityFfi::ReadAndWrite,
                        removal_reason: OnboardingRelayRemovalReasonFfi::None,
                    },
                    OnboardingRelayTagChangeFfi {
                        disposition: OnboardingRelayTagDispositionFfi::Removed,
                        before_index: Some(0),
                        after_index: None,
                        fields: vec!["r".into(), "wss://members.example".into()],
                        endpoint: Some("wss://members.example".into()),
                        role: OnboardingRelayTagRoleFfi::Unmarked,
                        restores: OnboardingRelayCapabilityFfi::None,
                        removal_reason: OnboardingRelayRemovalReasonFfi::PaymentRequired,
                    },
                ],
            }),
            inconclusive: true,
        }),
    };
    let value = boxed(MarmotOnboardingSnapshot::from(ffi));
    assert!(audit::live_allocations() > before);
    let step = unsafe { &*(*value).steps };
    let finding = unsafe { &*step.findings };
    assert_eq!(
        finding.context,
        MarmotOnboardingFindingContext::PublishedDeclaration
    );
    assert_eq!(
        finding.purpose,
        MarmotOnboardingCheckPurpose::DeclarationValidation
    );
    assert_eq!(finding.outcome, MarmotOnboardingCheckOutcome::Failure);
    assert_eq!(
        finding.declared_capability,
        MarmotOnboardingRelayCapability::ReadAndWrite
    );
    assert_eq!(finding.actions_len, 1);
    assert_eq!(
        unsafe { *finding.actions },
        MarmotOnboardingAction::ApproveRepair
    );
    assert!(finding.has_observed_revision);
    assert_eq!(finding.observed_revision, 3);
    let proposal = unsafe { &*(*value).proposal };
    let repair = unsafe { &*proposal.relay_repair };
    assert_eq!(
        repair.mode,
        MarmotOnboardingRelayRepairMode::RemovalAndAdditive
    );
    let decode = |value| {
        let encoded = unsafe { std::ffi::CStr::from_ptr(value) }.to_str().unwrap();
        serde_json::from_str::<String>(encoded).unwrap()
    };
    assert_eq!(decode(repair.original_content), "a\0b\"\\🙂");
    assert_eq!(decode(repair.proposed_content), "a\0b\"\\🙂");
    for tag in [unsafe { &*repair.before_tags }, unsafe {
        &*repair.after_tags
    }] {
        assert_eq!(decode(unsafe { *tag.fields.add(2) }), "a\0b\"\\🙂");
        assert_eq!(decode(unsafe { *tag.fields.add(3) }), "");
        assert!(decode(tag.endpoint).starts_with("wss://"));
    }
    let change = unsafe { &*repair.changes };
    assert_eq!(decode(unsafe { *change.fields.add(2) }), "a\0b\"\\🙂");
    assert_eq!(decode(unsafe { *change.fields.add(3) }), "");
    assert_eq!(decode(change.endpoint), "wss://safe.example");
    assert_eq!(repair.before_tags_len, 1);
    assert_eq!(repair.after_tags_len, 1);
    assert_eq!(repair.changes_len, 2);
    assert_eq!(
        unsafe { &*repair.changes }.restores,
        MarmotOnboardingRelayCapability::ReadAndWrite
    );
    assert_eq!(
        unsafe { &*repair.changes }.removal_reason,
        MarmotOnboardingRelayRemovalReason::None
    );
    assert_eq!(
        unsafe { &*repair.changes.add(1) }.removal_reason,
        MarmotOnboardingRelayRemovalReason::PaymentRequired
    );
    let created = unsafe { &*(*value).created_inbox_list };
    assert_eq!(created.relays_len, 1);
    assert_eq!(
        unsafe { std::ffi::CStr::from_ptr(*created.relays) }
            .to_str()
            .unwrap(),
        "wss://inbox.example"
    );
    assert_eq!(
        unsafe { std::ffi::CStr::from_ptr(created.event_id) }
            .to_str()
            .unwrap(),
        "inbox-event-id"
    );
    assert_eq!(created.published_at, 77);
    unsafe {
        free_boxed(value);
    }
    assert_eq!(audit::live_allocations(), before);
}
#[test]
fn onboarding_step_input_rejects_invalid_discriminants() {
    assert_eq!(MarmotOnboardingIssue::DiscoveryIncomplete as u32, 20);
    assert_eq!(MarmotOnboardingIssue::InspectionCompleted as u32, 21);
    assert_eq!(MarmotOnboardingIssue::RateLimited as u32, 22);
    assert!(MarmotOnboardingStep::from_c(u32::MAX).is_err());
    assert_eq!(
        OnboardingStepFfi::from(MarmotOnboardingStep::from_c(4).unwrap()),
        OnboardingStepFfi::SingleDevice
    );
    assert_eq!(
        OnboardingStepFfi::from(MarmotOnboardingStep::from_c(5).unwrap()),
        OnboardingStepFfi::KeyPackage
    );
}
