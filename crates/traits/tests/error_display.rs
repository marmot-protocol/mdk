use cgka_traits::app_event::MarmotAppEventError;
use cgka_traits::error::{EngineError, PeelerError};
use cgka_traits::transport_adapter::TransportAdapterError;
use cgka_traits::types::{EpochId, GroupId, MemberId};

#[test]
fn engine_error_display_does_not_expose_group_or_member_ids() {
    let group_id = GroupId::new(vec![0xAA; 32]);
    let member_id = MemberId::new(vec![0xBB; 32]);
    let group_hex = hex::encode(group_id.as_slice());
    let member_hex = hex::encode(member_id.as_slice());
    let errors = [
        EngineError::UnknownGroup(group_id.clone()).to_string(),
        EngineError::GroupNotHydrated(group_id.clone()).to_string(),
        EngineError::NotAMember {
            group_id: group_id.clone(),
        }
        .to_string(),
        EngineError::NotGroupAdmin {
            group_id: group_id.clone(),
        }
        .to_string(),
        EngineError::UnknownMember {
            group_id: group_id.clone(),
            member: member_id.clone(),
        }
        .to_string(),
        EngineError::InvalidKeyPackageCapabilities {
            member: member_id.clone(),
        }
        .to_string(),
        EngineError::AdminCannotSelfRemove {
            group_id: group_id.clone(),
        }
        .to_string(),
        EngineError::AdminDepletion {
            group_id: group_id.clone(),
        }
        .to_string(),
        EngineError::DisbandingNotEnabled {
            group_id: group_id.clone(),
        }
        .to_string(),
        EngineError::QueuedOutboundAtCapacity {
            group_id: group_id.clone(),
        }
        .to_string(),
        EngineError::GroupUnrecoverableRepairRequired {
            group_id: group_id.clone(),
        }
        .to_string(),
        EngineError::GroupRecoveryUnsettled {
            group_id: group_id.clone(),
        }
        .to_string(),
        EngineError::GroupRecoverySourceMismatch {
            group_id: group_id.clone(),
        }
        .to_string(),
        EngineError::SiblingRecoveryGrantActive {
            group_id: group_id.clone(),
        }
        .to_string(),
        EngineError::SiblingRecoverySupersessionConfirmationRequired {
            group_id: group_id.clone(),
        }
        .to_string(),
        EngineError::ForkedEpoch {
            group_id,
            last_stable: EpochId(1),
            conflicting_epoch: EpochId(2),
        }
        .to_string(),
    ];

    for error in errors {
        assert!(!error.contains(&group_hex), "{error}");
        assert!(!error.contains(&member_hex), "{error}");
    }
}

#[test]
fn typed_inbound_rejection_display_is_fixed_and_privacy_safe() {
    let group_id = cgka_traits::GroupId::new(vec![0xaa; 16]);
    assert!(
        EngineError::GroupRecoveryUnsettled {
            group_id: group_id.clone()
        }
        .is_transient()
    );
    assert!(!EngineError::GroupRecoverySourceMismatch { group_id }.is_transient());
    assert_eq!(
        EngineError::WelcomeRatchetTreeUnavailable.to_string(),
        "welcome ratchet tree unavailable"
    );
    assert_eq!(
        EngineError::WelcomeRatchetTreeUnavailable.privacy_safe_kind(),
        "welcome_ratchet_tree_unavailable"
    );
    assert!(!EngineError::WelcomeRatchetTreeUnavailable.is_transient());
    assert_eq!(
        PeelerError::InvalidSignature.to_string(),
        "invalid transport signature"
    );
    assert_eq!(
        PeelerError::WrongRecipient.to_string(),
        "transport input is addressed to another recipient"
    );
    assert_eq!(
        PeelerError::NotAddressedToThisDevice.to_string(),
        "transport input is not addressed to this device"
    );
    assert_eq!(
        PeelerError::LegacyWelcomeRejected.to_string(),
        "legacy kind 444 welcome rejected under strict PQ policy"
    );
    let peeler_busy = PeelerError::Storage(cgka_traits::StorageError::Busy("locked".into()));
    assert_eq!(
        peeler_busy.to_string(),
        "peeler storage failure: backend busy: locked"
    );
    assert!(EngineError::Peeler(peeler_busy).is_transient());
    assert!(
        !EngineError::Peeler(PeelerError::Storage(cgka_traits::StorageError::Closed(
            "closed".into()
        )))
        .is_transient()
    );
    assert_eq!(
        EngineError::WelcomeAuthorBlocked.privacy_safe_kind(),
        "welcome_author_blocked"
    );
    assert_eq!(
        TransportAdapterError::InvalidInboundEncoding.to_string(),
        "invalid inbound transport encoding"
    );
    assert_eq!(
        TransportAdapterError::InvalidInboundSignature.to_string(),
        "invalid inbound transport signature"
    );
    assert_eq!(
        EngineError::ReInitPredecessorMismatch.to_string(),
        "reinit predecessor mismatch"
    );
    assert_eq!(
        EngineError::ReInitPredecessorMismatch.privacy_safe_kind(),
        "reinit_predecessor_mismatch"
    );
    assert_eq!(
        EngineError::ReInitLeafMismatch.privacy_safe_kind(),
        "reinit_leaf_mismatch"
    );
    assert_eq!(
        EngineError::ReInitDeferred.privacy_safe_kind(),
        "reinit_deferred"
    );
    let cap_err = EngineError::ReInitDeferredCapacity {
        group_id: GroupId::new(vec![0xAA; 32]),
    };
    assert_eq!(cap_err.privacy_safe_kind(), "reinit_deferred_capacity");
    assert!(!cap_err.to_string().contains(&"aa".repeat(32)));
    assert_eq!(
        EngineError::ReInitOfferLapsed.privacy_safe_kind(),
        "reinit_offer_lapsed"
    );
    assert_eq!(
        EngineError::ReInitAuthorizationFailed("bad").privacy_safe_kind(),
        "reinit_authorization_failed"
    );
}

#[test]
fn transport_and_app_event_error_display_do_not_expose_pubkeys() {
    let pubkey = "cc".repeat(32);

    let inactive = TransportAdapterError::AccountNotActive(MemberId::new(vec![0xCC; 32]));
    assert!(!inactive.to_string().contains(&pubkey));

    let mismatch = MarmotAppEventError::PubkeyMismatch {
        expected: pubkey,
        found: "dd".repeat(32),
    };
    assert_eq!(mismatch.to_string(), "marmot app event pubkey mismatch");
}
