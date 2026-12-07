//! C mirrors of the durable onboarding contract.
use super::account::MarmotUserProfileMetadata;
use super::common::MarmotStringList;
use crate::macros::{c_enum, c_mirror};
use marmot_uniffi::conversions::*;

/// Bitmask flag for `marmot_begin_onboarding_with_options`: automatically
/// publish a kind-10050 inbox list from recommended defaults when complete
/// discovery confirms none exists.
pub const MARMOT_ONBOARDING_CREATE_MISSING_INBOX_LIST: u32 = 1;
/// Bitmask flag for `marmot_begin_onboarding_with_options`: pass the
/// `SingleDevice` step automatically when complete discovery finds
/// `MARMOT_ONBOARDING_DEVICE_DISCOVERY_NONE_FOUND`, while keeping
/// `single_device_notice` in the snapshot.
pub const MARMOT_ONBOARDING_PASS_DEVICE_NOTICE_WHEN_NONE_FOUND: u32 = 2;
c_enum! { MarmotOnboardingStep from OnboardingStepFfi {  Profile, Follows, Relays, InboxRelays, SingleDevice, KeyPackage  } }
impl MarmotOnboardingStep {
    pub(crate) fn to_ffi(self) -> OnboardingStepFfi {
        match self {
            Self::Profile => OnboardingStepFfi::Profile,
            Self::Follows => OnboardingStepFfi::Follows,
            Self::Relays => OnboardingStepFfi::Relays,
            Self::InboxRelays => OnboardingStepFfi::InboxRelays,
            Self::SingleDevice => OnboardingStepFfi::SingleDevice,
            Self::KeyPackage => OnboardingStepFfi::KeyPackage,
        }
    }
}
c_enum! { MarmotOnboardingStatus from OnboardingStatusFfi {  Pending, Checking, Passed, NeedsInput, RetryableFailure, WaitingForSigner, Skipped  } }
c_enum! { MarmotOnboardingIssue from OnboardingIssueFfi {  Missing, Malformed, FutureDated, InvalidRelay, RetiredRelay, UnsafeRelay, Unreachable, TimedOut, AuthenticationRequired, PaymentRequired, AccessRestricted, NoUsableRoute, PublicationFailed, SignerUnavailable, SignerRejected, RecordChanged, Interrupted, TooManyRelays, MultiDeviceUnsupported, OtherInstallationPossible, DiscoveryIncomplete, InspectionCompleted, RateLimited  } }
c_enum! { MarmotOnboardingAction from OnboardingActionFfi {  Retry, ContinueWithout, UseRecommendedRelays, EditRelays, EditProfile, EditFollows, ApproveRepair, CancelRepair, ReconnectSigner, EditDiscoveryRelays, ContinueAnyway, CancelOnboarding, RemoveUnusableRelays  } }
c_enum! { MarmotOnboardingFindingContext from OnboardingFindingContextFfi { Unknown, RecordDiscovery, PublishedDeclaration, DeclaredRoute, RepairApproval, RepairPublication } }
c_enum! { MarmotOnboardingCheckPurpose from OnboardingCheckPurposeFfi { Unknown, RecordLookup, DeclarationValidation, DirectoryQuery, SourceFreshness, EventPublication } }
c_enum! { MarmotOnboardingCheckOutcome from OnboardingCheckOutcomeFfi { Unknown, Success, Failure } }
c_mirror! { MarmotOnboardingFinding from OnboardingFindingFfi { copy issue: MarmotOnboardingIssue, opt_str endpoint, copy context: MarmotOnboardingFindingContext, copy purpose: MarmotOnboardingCheckPurpose, copy outcome: MarmotOnboardingCheckOutcome, copy declared_capability: MarmotOnboardingRelayCapability, vec actions/actions_len: MarmotOnboardingAction, opt_copy has_observed_revision/observed_revision: u64, } }
c_mirror! { MarmotOnboardingStepState from OnboardingStepStateFfi { copy step: MarmotOnboardingStep, copy status: MarmotOnboardingStatus, vec findings/findings_len: MarmotOnboardingFinding, vec actions/actions_len: MarmotOnboardingAction, opt_copy has_checked_at/checked_at: u64, } }
c_enum! { MarmotOnboardingRelayTagRole from OnboardingRelayTagRoleFfi { Other, Unmarked, Read, Write, Inbox } }
c_enum! { MarmotOnboardingRelayTagDisposition from OnboardingRelayTagDispositionFfi { Retained, Removed, Added } }
c_enum! { MarmotOnboardingRelayCapability from OnboardingRelayCapabilityFfi { None, Read, Write, ReadAndWrite, Inbox } }
c_enum! { MarmotOnboardingRelayRemovalReason from OnboardingRelayRemovalReasonFfi { None, Retired, AuthenticationRequired, PaymentRequired } }
c_enum! { MarmotOnboardingRelayRepairMode from OnboardingRelayRepairModeFfi { ManualReview, RemovalOnly, Additive, RemovalAndAdditive } }
c_mirror! { MarmotOnboardingRelayTag from OnboardingRelayTagFfi { #[doc = "Each element is a JSON string literal. Decode once preserving NUL bytes and UTF-8 lengths."] json_str_vec fields/fields_len, #[doc = "NULL or a JSON string literal; decode once preserving embedded NULs."] json_opt_str endpoint, copy role: MarmotOnboardingRelayTagRole, } }
c_mirror! { MarmotOnboardingRelayTagChange from OnboardingRelayTagChangeFfi { copy disposition: MarmotOnboardingRelayTagDisposition, opt_copy has_before_index/before_index: u64, opt_copy has_after_index/after_index: u64, #[doc = "Each element is a JSON string literal. Decode once preserving NUL bytes and UTF-8 lengths."] json_str_vec fields/fields_len, #[doc = "NULL or a JSON string literal; decode once preserving embedded NULs."] json_opt_str endpoint, copy role: MarmotOnboardingRelayTagRole, copy restores: MarmotOnboardingRelayCapability, copy removal_reason: MarmotOnboardingRelayRemovalReason, } }
c_mirror! { MarmotOnboardingRelayRepair from OnboardingRelayRepairFfi { copy mode: MarmotOnboardingRelayRepairMode, opt_str original_event_id, #[doc = "JSON string literal, not raw content. Decode once preserving NUL bytes and UTF-8 lengths."] json_str original_content, #[doc = "JSON string literal, not raw content. Decode once preserving NUL bytes and UTF-8 lengths."] json_str proposed_content, vec before_tags/before_tags_len: MarmotOnboardingRelayTag, vec after_tags/after_tags_len: MarmotOnboardingRelayTag, vec changes/changes_len: MarmotOnboardingRelayTagChange, } }
c_mirror! { MarmotOnboardingRepairProposal from OnboardingRepairProposalFfi { copy step: MarmotOnboardingStep, copy revision: u64, opt_str previous_event_id, str_vec read_relays/read_relays_len, str_vec write_relays/write_relays_len, opt_rec profile: MarmotUserProfileMetadata, opt_rec follows: MarmotStringList, opt_rec relay_repair: MarmotOnboardingRelayRepair, copy inconclusive: bool, } }
c_mirror! { MarmotOnboardingCreatedInboxList from OnboardingCreatedInboxListFfi { str_vec relays/relays_len, str event_id, copy published_at: u64, } }
c_mirror! { MarmotOnboardingSnapshot from OnboardingSnapshotFfi, free marmot_onboarding_snapshot_free { str account_id_hex, opt_str recovery_epoch, copy revision: u64, copy ready: bool, vec steps/steps_len: MarmotOnboardingStepState, opt_rec proposal: MarmotOnboardingRepairProposal, opt_rec single_device_notice: MarmotOnboardingSingleDeviceNotice, copy cancellation_pending: bool, opt_rec created_inbox_list: MarmotOnboardingCreatedInboxList, } }

c_enum! { MarmotOnboardingDeviceDiscovery from OnboardingDeviceDiscoveryFfi { NoneFound, OtherInstallationPossible, Unknown } }
c_mirror! { MarmotOnboardingDevicePackage from OnboardingDevicePackageFfi { str slot_id, opt_str key_package_ref_hex, str event_id_hex, copy published_at: u64, opt_copy has_expires_at/expires_at: u64, copy usable: bool, #[doc = "NULL or a sanitized, peer-controlled app label from the record's first `client` tag. Render as untrusted text; never use it for trust or security decisions."] opt_str client, } }
c_mirror! { MarmotOnboardingSingleDeviceNotice from OnboardingSingleDeviceNoticeFfi { copy discovery: MarmotOnboardingDeviceDiscovery, vec other_packages/other_packages_len: MarmotOnboardingDevicePackage, copy discovery_complete: bool, opt_copy has_acknowledged_at/acknowledged_at: u64, } }

#[cfg(all(test, feature = "alloc-audit"))]
mod tests {
    use super::*;
    use crate::macros::CEnum;
    use crate::memory::{audit, boxed, free_boxed};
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
            MarmotOnboardingStep::from_c(4).unwrap().to_ffi(),
            OnboardingStepFfi::SingleDevice
        );
        assert_eq!(
            MarmotOnboardingStep::from_c(5).unwrap().to_ffi(),
            OnboardingStepFfi::KeyPackage
        );
    }
}
