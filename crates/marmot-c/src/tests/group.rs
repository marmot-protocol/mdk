use crate::memory::boxed;
use crate::types::group::*;
use marmot_uniffi::conversions::{
    AppBlobEndpointFfi, AppExpiredInvitationFfi, AppGroupEncryptedMediaComponentFfi,
    AppGroupMlsStateFfi, AppGroupRecordFfi, AppInvitePlanBatchFfi, AppInvitePlanFfi,
    AppInvitePlanHoldReasonFfi, AppInvitePlanInFlightFfi, AppInvitePlanInFlightStateFfi,
    AppInvitePlanMemberFailureFfi, AppInvitePlanMemberFfi, AppInvitePlanMemberStatusFfi,
    AppInvitePlanSourceFfi, AppInvitePlanStatusFfi, AppInviteTreeModeFfi, AppProtocolProfileFfi,
    DisbandFailureReasonFfi, DisbandRequestFfi, ExternalTreeInviteAcceptOutcomeFfi,
    ExternalTreeInviteHostFfi, GroupAppComponentFfi, GroupCatchUpOutcomeFfi,
    GroupCommitDeliveryFfi, GroupCommitRefusalCauseFfi, GroupCommitRefusedRelayFfi,
    GroupEncryptionStatusFfi, GroupInviteDeclineResultFfi, GroupLifecycleStateFfi,
    GroupRecoveryStatusFfi, GroupRejoinInvitationFfi, InviteMembersResultFfi,
    InviteMembersWithPlanResultFfi, MemberResolutionOutcomeFfi, MemberResolutionStatusFfi,
    PendingExternalTreeInviteFfi, ReInitSuccessorStatusFfi, SelfMembershipFfi,
    SiblingChatRecoveryStateFfi, SiblingChatRecoveryStatusFfi, SiblingChatRecoveryTriggerFfi,
};
use marmot_uniffi::conversions::{EncryptedMediaVersionFfi, SendAcceptDispositionFfi};

unsafe fn text(ptr: *const std::ffi::c_char) -> String {
    unsafe { std::ffi::CStr::from_ptr(ptr) }
        .to_str()
        .unwrap()
        .to_owned()
}

/// Each invite delivery state maps to its own kind, with its problem or
/// reason, and an invite delivery list and its change event free deeply.
#[test]
fn invite_delivery_states_keep_their_kind_and_free_deeply() {
    use marmot_uniffi::conversions::{
        InviteCancelReasonFfi as Reason, InviteDeliveryFfi, InviteDeliveryProblemFfi as Problem,
        InviteDeliveryStateFfi as State, InviteDeviceDeliveryFfi, InviteRelayCountsFfi,
    };
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let before = crate::memory::audit::live_allocations();
    for (state, kind, problem, reason) in [
        (
            State::Waiting,
            MarmotInviteDeliveryStateKind::Waiting,
            None,
            None,
        ),
        (
            State::Sending { last_problem: None },
            MarmotInviteDeliveryStateKind::Sending,
            None,
            None,
        ),
        (
            State::Sending {
                last_problem: Some(Problem::Mixed),
            },
            MarmotInviteDeliveryStateKind::Sending,
            Some(MarmotInviteDeliveryProblem::Mixed),
            None,
        ),
        (
            State::RelayAccepted,
            MarmotInviteDeliveryStateKind::RelayAccepted,
            None,
            None,
        ),
        (
            State::Undeliverable {
                cause: Problem::RefusedByRelays,
            },
            MarmotInviteDeliveryStateKind::Undeliverable,
            Some(MarmotInviteDeliveryProblem::RefusedByRelays),
            None,
        ),
        (
            State::Sending {
                last_problem: Some(Problem::ProofOfWorkRequired),
            },
            MarmotInviteDeliveryStateKind::Sending,
            Some(MarmotInviteDeliveryProblem::ProofOfWorkRequired),
            None,
        ),
        (
            State::Undeliverable {
                cause: Problem::ProofOfWorkRequired,
            },
            MarmotInviteDeliveryStateKind::Undeliverable,
            Some(MarmotInviteDeliveryProblem::ProofOfWorkRequired),
            None,
        ),
        (
            State::Cancelled {
                reason: Reason::SupersededByGroupChange,
            },
            MarmotInviteDeliveryStateKind::Cancelled,
            None,
            Some(MarmotInviteCancelReason::SupersededByGroupChange),
        ),
    ] {
        let mirrored = MarmotInviteDeliveryState::from(state);
        assert_eq!(mirrored.kind, kind, "{state:?}");
        assert_eq!(mirrored.has_problem, problem.is_some(), "{state:?}");
        if let Some(problem) = problem {
            assert_eq!(mirrored.problem, problem, "{state:?}");
        }
        if let Some(reason) = reason {
            assert_eq!(mirrored.cancel_reason, reason, "{state:?}");
        }
    }

    let delivery = InviteDeliveryFfi {
        group_id_hex: "12".repeat(16),
        recipient_hex: "56".repeat(32),
        invite_id_hex: Some("9a".repeat(32)),
        state: State::RelayAccepted,
        device_count: 2,
        accepted_device_count: 1,
        devices: vec![InviteDeviceDeliveryFfi {
            delivery_id_hex: "34".repeat(32),
            state: State::RelayAccepted,
            created_at: 5,
            deliver_until: None,
            attempt_count: 2,
            last_attempt_at: Some(6),
            accepted_at: Some(6),
            relays: InviteRelayCountsFfi {
                total: 3,
                accepted: 1,
                refused: 1,
                unreachable: 1,
                untried: 0,
            },
        }],
    };
    let list: MarmotInviteDeliveryList = vec![delivery.clone()].into();
    unsafe {
        assert_eq!(list.len, 1);
        let item = &*list.items;
        assert_eq!(
            std::ffi::CStr::from_ptr(item.invite_id_hex)
                .to_str()
                .unwrap(),
            "9a".repeat(32)
        );
        assert_eq!((item.accepted_device_count, item.device_count), (1, 2));
        assert_eq!(item.devices_len, 1);
        let device = &*item.devices;
        assert!(!device.has_deliver_until);
        assert!(device.has_accepted_at);
        assert_eq!(device.accepted_at, 6);
        assert_eq!(device.relays.refused, 1);
        marmot_invite_delivery_list_free(boxed(list));
    }
    let event = boxed(crate::types::event::MarmotEvent::from(
        marmot_uniffi::conversions::MarmotEventFfi::InviteDeliveryChanged {
            account_id_hex: "78".repeat(32),
            account_label: "alice".into(),
            delivery,
        },
    ));
    unsafe {
        let crate::types::event::MarmotEvent::InviteDeliveryChanged { delivery, .. } = &*event
        else {
            panic!("an invite delivery change");
        };
        assert_eq!(
            delivery.state.kind,
            MarmotInviteDeliveryStateKind::RelayAccepted
        );
        crate::types::event::marmot_event_free(event);
    }
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), before);
}

#[test]
fn pending_welcome_outputs_preserve_diagnosis_and_free_deeply() {
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let before = crate::memory::audit::live_allocations();
    for size_class in [
        None,
        Some(marmot_uniffi::EventSizeClassFfi::From128To256Kib),
    ] {
        let list: MarmotPendingWelcomeDeliveryList =
            vec![marmot_uniffi::PendingWelcomeDeliveryFfi {
                group_id_hex: "12".repeat(16),
                message_id_hex: "34".repeat(32),
                recipient_hex: "56".repeat(32),
                recorded_at: 7,
                size_class,
            }]
            .into();
        unsafe {
            assert_eq!(list.len, 1);
            let item = &*list.items;
            assert_eq!(
                std::ffi::CStr::from_ptr(item.group_id_hex)
                    .to_str()
                    .unwrap(),
                "12".repeat(16)
            );
            assert_eq!(
                std::ffi::CStr::from_ptr(item.message_id_hex)
                    .to_str()
                    .unwrap(),
                "34".repeat(32)
            );
            assert_eq!(
                std::ffi::CStr::from_ptr(item.recipient_hex)
                    .to_str()
                    .unwrap(),
                "56".repeat(32)
            );
            assert_eq!(item.recorded_at, 7);
            assert_eq!(item.has_size_class, size_class.is_some());
            if size_class.is_some() {
                assert_eq!(item.size_class, MarmotEventSizeClass::From128To256Kib);
            }
            marmot_pending_welcome_delivery_list_free(boxed(list));
        }
        let event = boxed(crate::types::event::MarmotEvent::from(
            marmot_uniffi::conversions::MarmotEventFfi::WelcomeDeliveryPending {
                account_id_hex: "78".repeat(32),
                account_label: "alice".into(),
                group_id_hex: "12".repeat(16),
                message_id_hex: "34".repeat(32),
                recipient_hex: "56".repeat(32),
                size_class,
            },
        ));
        unsafe {
            let crate::types::event::MarmotEvent::WelcomeDeliveryPending {
                has_size_class,
                size_class: class,
                ..
            } = &*event
            else {
                panic!("Welcome pending event");
            };
            assert_eq!(*has_size_class, size_class.is_some());
            if size_class.is_some() {
                assert_eq!(*class, MarmotEventSizeClass::From128To256Kib);
            }
            crate::types::event::marmot_event_free(event);
        }
        #[cfg(feature = "alloc-audit")]
        assert_eq!(crate::memory::audit::live_allocations(), before);
    }
    unsafe {
        marmot_pending_welcome_delivery_list_free(std::ptr::null_mut());
    }
}

#[test]
fn commit_delivery_maps_each_refusal_cause_and_frees_deeply() {
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let before = crate::memory::audit::live_allocations();
    let delivery: MarmotGroupCommitDelivery = GroupCommitDeliveryFfi {
        group_id_hex: "12".repeat(16),
        owed_relay_urls: vec!["wss://owed.example".into()],
        relay_count: 4,
        since: 7,
        refused_relays: vec![
            GroupCommitRefusedRelayFfi {
                relay_url: "wss://small.example".into(),
                cause: GroupCommitRefusalCauseFfi::TooLarge,
                size_class: Some(marmot_uniffi::EventSizeClassFfi::From64To128Kib),
            },
            GroupCommitRefusedRelayFfi {
                relay_url: "wss://ambiguous.example".into(),
                cause: GroupCommitRefusalCauseFfi::TooLarge,
                size_class: None,
            },
            GroupCommitRefusedRelayFfi {
                relay_url: "wss://blocked.example".into(),
                cause: GroupCommitRefusalCauseFfi::Rejected,
                size_class: None,
            },
        ],
    }
    .into();
    let expected = [
        (
            "wss://small.example",
            MarmotGroupCommitRefusalCause::TooLarge,
            Some(MarmotEventSizeClass::From64To128Kib),
        ),
        (
            "wss://ambiguous.example",
            MarmotGroupCommitRefusalCause::TooLarge,
            None,
        ),
        (
            "wss://blocked.example",
            MarmotGroupCommitRefusalCause::Rejected,
            None,
        ),
    ];
    unsafe {
        assert_eq!(
            std::ffi::CStr::from_ptr(delivery.group_id_hex)
                .to_str()
                .unwrap(),
            "12".repeat(16)
        );
        assert_eq!(delivery.owed_relay_urls_len, 1);
        assert_eq!(
            std::ffi::CStr::from_ptr(*delivery.owed_relay_urls)
                .to_str()
                .unwrap(),
            "wss://owed.example"
        );
        assert_eq!((delivery.relay_count, delivery.since), (4, 7));
        assert_eq!(delivery.refused_relays_len, expected.len());
        let refused =
            std::slice::from_raw_parts(delivery.refused_relays, delivery.refused_relays_len);
        for (relay, (url, cause, size_class)) in refused.iter().zip(expected) {
            assert_eq!(
                std::ffi::CStr::from_ptr(relay.relay_url).to_str().unwrap(),
                url
            );
            assert_eq!(relay.cause, cause);
            assert_eq!(relay.has_size_class, size_class.is_some());
            if let Some(size_class) = size_class {
                assert_eq!(relay.size_class, size_class);
            }
        }
        marmot_group_commit_delivery_free(boxed(delivery));
        marmot_group_commit_delivery_free(std::ptr::null_mut());
    }
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), before);
}

#[test]
fn pending_commit_maps_its_state_and_optional_fields_and_frees_deeply() {
    use marmot_uniffi::conversions::{GroupPendingCommitFfi, GroupPendingCommitStateFfi};
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let before = crate::memory::audit::live_allocations();
    let commit = |queued: Option<&str>, first_attempt_at| GroupPendingCommitFfi {
        group_id_hex: "12".repeat(16),
        commit_id_hex: "34".repeat(32),
        queued_intent_id_hex: queued.map(str::to_owned),
        intent_kind: queued.map(|_| "update_group_data".to_owned()),
        first_attempt_at,
        state: if first_attempt_at.is_some() {
            GroupPendingCommitStateFfi::Stuck
        } else {
            GroupPendingCommitStateFfi::Sending
        },
        unconfirmed_relay_urls: vec!["wss://held.example".into()],
        owed_relay_urls: vec!["wss://owed.example".into()],
        refused_relays: vec![GroupCommitRefusedRelayFfi {
            relay_url: "wss://held.example".into(),
            cause: GroupCommitRefusalCauseFfi::Rejected,
            size_class: None,
        }],
        relay_count: 3,
    };
    let stuck: MarmotGroupPendingCommit = commit(Some("56"), Some(9)).into();
    let sending: MarmotGroupPendingCommit = commit(None, None).into();
    unsafe {
        assert_eq!(text(stuck.group_id_hex), "12".repeat(16));
        assert_eq!(text(stuck.commit_id_hex), "34".repeat(32));
        assert_eq!(text(stuck.queued_intent_id_hex), "56");
        assert_eq!(text(stuck.intent_kind), "update_group_data");
        assert!(stuck.has_first_attempt_at);
        assert_eq!(stuck.first_attempt_at, 9);
        assert_eq!(stuck.state, MarmotGroupPendingCommitState::Stuck);
        assert_eq!(stuck.unconfirmed_relay_urls_len, 1);
        assert_eq!(text(*stuck.unconfirmed_relay_urls), "wss://held.example");
        assert_eq!(stuck.owed_relay_urls_len, 1);
        assert_eq!(text(*stuck.owed_relay_urls), "wss://owed.example");
        assert_eq!(stuck.refused_relays_len, 1);
        assert_eq!(
            text((*stuck.refused_relays).relay_url),
            "wss://held.example"
        );
        assert_eq!(
            (*stuck.refused_relays).cause,
            MarmotGroupCommitRefusalCause::Rejected
        );
        assert_eq!(stuck.relay_count, 3);
        assert!(sending.queued_intent_id_hex.is_null());
        assert!(sending.intent_kind.is_null());
        assert!(!sending.has_first_attempt_at);
        assert_eq!(sending.state, MarmotGroupPendingCommitState::Sending);
        marmot_group_pending_commit_free(boxed(stuck));
        marmot_group_pending_commit_free(boxed(sending));
        marmot_group_pending_commit_free(std::ptr::null_mut());
    }
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), before);
}

#[test]
fn app_component_deep_free() {
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let start = crate::memory::audit::live_allocations();
    for data in [vec![1, 0, 255], vec![]] {
        let mirror: MarmotGroupAppComponent = GroupAppComponentFfi {
            component_id: 0xf301,
            data: data.clone(),
        }
        .into();
        assert_eq!(mirror.component_id, 0xf301);
        assert_eq!(mirror.data_len, data.len());
        if !data.is_empty() {
            assert_eq!(
                unsafe { std::slice::from_raw_parts(mirror.data, mirror.data_len) },
                data
            );
        }
        unsafe { marmot_group_app_component_free(boxed(mirror)) };
    }
    unsafe { marmot_group_app_component_free(std::ptr::null_mut()) };
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), start);
}

#[test]
fn recovery_status_deep_free_preserves_all_fields() {
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let start = crate::memory::audit::live_allocations();

    let without_sibling: MarmotGroupRecoveryStatus = GroupRecoveryStatusFfi {
        group_id_hex: "01".repeat(16),
        automatic_recovery_failed: false,
        pending_reinvites: 0,
        failed_reinvites: 0,
        rejoin_invitations: Vec::new(),
        history_may_be_incomplete: false,
        history_notice_ids: Vec::new(),
        sibling_recovery: None,
    }
    .into();
    assert!(without_sibling.sibling_recovery.is_null());
    unsafe {
        marmot_group_recovery_status_free(boxed(without_sibling));
    }

    let mirror: MarmotGroupRecoveryStatus = GroupRecoveryStatusFfi {
        group_id_hex: "01".repeat(16),
        automatic_recovery_failed: true,
        pending_reinvites: 2,
        failed_reinvites: 1,
        rejoin_invitations: vec![GroupRejoinInvitationFfi {
            welcome_id_hex: "02".repeat(32),
            welcomer_account_id_hex: "03".repeat(32),
            epoch: 4,
            local_state_token: "04".repeat(32),
        }],
        history_may_be_incomplete: true,
        history_notice_ids: vec!["05".repeat(24)],
        sibling_recovery: Some(SiblingChatRecoveryStatusFfi {
            state: SiblingChatRecoveryStateFfi::AwaitingConfirmation,
            trigger: SiblingChatRecoveryTriggerFfi::Automatic,
            started_at: 1_700_000_000,
            updated_at: 1_700_000_045,
            confirmed_missing_own_message_ids: vec!["aa".repeat(32), "bb".repeat(32)],
            delivery_unverified: true,
            requires_admin_resync: true,
        }),
    }
    .into();
    assert!(mirror.automatic_recovery_failed);
    assert_eq!((mirror.pending_reinvites, mirror.failed_reinvites), (2, 1));
    assert_eq!(mirror.rejoin_invitations_len, 1);
    assert_eq!(unsafe { (*mirror.rejoin_invitations).epoch }, 4);
    assert!(mirror.history_may_be_incomplete);
    assert_eq!(mirror.history_notice_ids_len, 1);
    assert!(!mirror.sibling_recovery.is_null());
    unsafe {
        let sibling = &*mirror.sibling_recovery;
        assert_eq!(
            sibling.state,
            MarmotSiblingChatRecoveryState::AwaitingConfirmation
        );
        assert_eq!(sibling.trigger, MarmotSiblingChatRecoveryTrigger::Automatic);
        assert_eq!(sibling.started_at, 1_700_000_000);
        assert_eq!(sibling.updated_at, 1_700_000_045);
        assert_eq!(sibling.confirmed_missing_own_message_ids_len, 2);
        let ids = std::slice::from_raw_parts(
            sibling.confirmed_missing_own_message_ids,
            sibling.confirmed_missing_own_message_ids_len,
        );
        assert_eq!(text(ids[0]), "aa".repeat(32));
        assert_eq!(text(ids[1]), "bb".repeat(32));
        assert!(sibling.delivery_unverified);
        assert!(sibling.requires_admin_resync);
    }
    // Pre-grant AwaitingGrantConfirmation with empty confirmed_missing_own_message_ids
    // (marmot#574 default) and delivery_unverified = true also converts and frees cleanly.
    let pre_grant: MarmotGroupRecoveryStatus = GroupRecoveryStatusFfi {
        group_id_hex: "06".repeat(16),
        automatic_recovery_failed: false,
        pending_reinvites: 0,
        failed_reinvites: 0,
        rejoin_invitations: Vec::new(),
        history_may_be_incomplete: false,
        history_notice_ids: Vec::new(),
        sibling_recovery: Some(SiblingChatRecoveryStatusFfi {
            state: SiblingChatRecoveryStateFfi::AwaitingGrantConfirmation,
            trigger: SiblingChatRecoveryTriggerFfi::Manual,
            started_at: 1_700_000_200,
            updated_at: 1_700_000_210,
            confirmed_missing_own_message_ids: Vec::new(),
            delivery_unverified: true,
            requires_admin_resync: false,
        }),
    }
    .into();
    assert!(!pre_grant.sibling_recovery.is_null());
    unsafe {
        let sibling = &*pre_grant.sibling_recovery;
        assert_eq!(
            sibling.state,
            MarmotSiblingChatRecoveryState::AwaitingGrantConfirmation
        );
        assert_eq!(sibling.trigger, MarmotSiblingChatRecoveryTrigger::Manual);
        assert_eq!(sibling.confirmed_missing_own_message_ids_len, 0);
        assert!(sibling.confirmed_missing_own_message_ids.is_null());
        assert!(sibling.delivery_unverified);
        assert!(!sibling.requires_admin_resync);
        marmot_group_recovery_status_free(boxed(pre_grant));
    }
    unsafe {
        marmot_group_recovery_status_free(boxed(mirror));
        marmot_group_recovery_status_free(std::ptr::null_mut());
    }
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), start);
}

#[test]
fn sibling_chat_recovery_maps_every_variant_and_preflights_request_resync() {
    use crate::CEnum;
    use crate::secret_store::{MarmotSecretStore, MarmotSecretStoreStatus};
    use std::ffi::{CString, c_char, c_void};

    // Client creation allocates through the process-wide alloc-audit counter;
    // hold the shared test lock for the entire client lifecycle so parallel
    // allocation-audited tests do not observe transient allocations.
    let _guard = crate::memory::audit::test_lock();

    for (ffi, expected) in [
        (
            SiblingChatRecoveryTriggerFfi::Manual,
            MarmotSiblingChatRecoveryTrigger::Manual,
        ),
        (
            SiblingChatRecoveryTriggerFfi::Unrecoverable,
            MarmotSiblingChatRecoveryTrigger::Unrecoverable,
        ),
        (
            SiblingChatRecoveryTriggerFfi::Automatic,
            MarmotSiblingChatRecoveryTrigger::Automatic,
        ),
    ] {
        assert_eq!(MarmotSiblingChatRecoveryTrigger::from(ffi), expected);
    }

    // Preserve exact C ABI integer discriminants for all previously published
    // variants (0..=8) and verify newly appended variants at 9 and 10.
    let state_cases = [
        (
            SiblingChatRecoveryStateFfi::Probing,
            MarmotSiblingChatRecoveryState::Probing,
            0u32,
        ),
        (
            SiblingChatRecoveryStateFfi::Granted,
            MarmotSiblingChatRecoveryState::Granted,
            1u32,
        ),
        (
            SiblingChatRecoveryStateFfi::AwaitingConfirmation,
            MarmotSiblingChatRecoveryState::AwaitingConfirmation,
            2u32,
        ),
        (
            SiblingChatRecoveryStateFfi::Healed,
            MarmotSiblingChatRecoveryState::Healed,
            3u32,
        ),
        (
            SiblingChatRecoveryStateFfi::AlreadyConverged,
            MarmotSiblingChatRecoveryState::AlreadyConverged,
            4u32,
        ),
        (
            SiblingChatRecoveryStateFfi::RequiresAdminResync,
            MarmotSiblingChatRecoveryState::RequiresAdminResync,
            5u32,
        ),
        (
            SiblingChatRecoveryStateFfi::NoHealthySibling,
            MarmotSiblingChatRecoveryState::NoHealthySibling,
            6u32,
        ),
        (
            SiblingChatRecoveryStateFfi::FallbackNip59,
            MarmotSiblingChatRecoveryState::FallbackNip59,
            7u32,
        ),
        (
            SiblingChatRecoveryStateFfi::Failed,
            MarmotSiblingChatRecoveryState::Failed,
            8u32,
        ),
        (
            SiblingChatRecoveryStateFfi::AwaitingGrantConfirmation,
            MarmotSiblingChatRecoveryState::AwaitingGrantConfirmation,
            9u32,
        ),
        (
            SiblingChatRecoveryStateFfi::Cancelled,
            MarmotSiblingChatRecoveryState::Cancelled,
            10u32,
        ),
    ];
    for (ffi, expected, discriminant) in state_cases {
        assert_eq!(MarmotSiblingChatRecoveryState::from(ffi), expected);
        assert_eq!(SiblingChatRecoveryStateFfi::from(expected), ffi);
        assert_eq!(
            expected as u32, discriminant,
            "MarmotSiblingChatRecoveryState::{expected:?} discriminant is stable ABI"
        );
        assert_eq!(
            MarmotSiblingChatRecoveryState::from_c(discriminant),
            Ok(expected)
        );
    }
    assert_eq!(
        MarmotSiblingChatRecoveryState::from_c(state_cases.len() as u32),
        Err(crate::MarmotStatus::InvalidArgument)
    );

    // NULL out-pointer fails at preflight across request, confirm, and cancel.
    for command in [
        crate::commands::marmot_request_sibling_chat_resync
            as unsafe extern "C" fn(
                *const crate::MarmotClient,
                *const c_char,
                *const c_char,
                *mut *mut MarmotGroupRecoveryStatus,
            ) -> crate::MarmotStatus,
        crate::commands::marmot_confirm_sibling_chat_resync,
        crate::commands::marmot_cancel_sibling_chat_resync,
    ] {
        let status = unsafe {
            command(
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(status, crate::MarmotStatus::NullPointer);

        // Non-NULL out-pointer is cleared to NULL on preflight/client validation failure.
        let mut out: *mut MarmotGroupRecoveryStatus = std::ptr::dangling_mut();
        let status = unsafe {
            command(
                std::ptr::null(),
                c"alice".as_ptr(),
                c"0102".as_ptr(),
                &raw mut out,
            )
        };
        assert_eq!(status, crate::MarmotStatus::NullPointer);
        assert!(out.is_null());
    }

    // Real client with an in-memory no-op secret store rejects empty and
    // non-hex group_id_hex with InvalidHex and clears *out.
    unsafe extern "C" fn has_none(_: *mut c_void, _: *const c_char, out: *mut u8) -> u32 {
        unsafe { out.write(0) };
        MarmotSecretStoreStatus::Ok as u32
    }
    unsafe extern "C" fn write_ok(
        _: *mut c_void,
        _: *const c_char,
        _: *const c_char,
        _: *const c_char,
    ) -> u32 {
        MarmotSecretStoreStatus::Ok as u32
    }
    unsafe extern "C" fn load_not_found(
        _: *mut c_void,
        _: *const c_char,
        _: *const c_char,
        _: *mut *mut c_char,
    ) -> u32 {
        MarmotSecretStoreStatus::NotFound as u32
    }
    unsafe extern "C" fn remove_ok(_: *mut c_void, _: *const c_char, _: *const c_char) -> u32 {
        MarmotSecretStoreStatus::Ok as u32
    }
    unsafe extern "C" fn free_noop(_: *mut c_void, _: *mut c_char) {}
    unsafe extern "C" fn destroy_noop(_: *mut c_void) {}

    let store = MarmotSecretStore {
        user_data: std::ptr::null_mut(),
        has_secret_for_label: Some(has_none),
        has_secret_for_account_id: Some(has_none),
        write_secret: Some(write_ok),
        load_secret: Some(load_not_found),
        remove_secret: Some(remove_ok),
        free_secret: Some(free_noop),
        destroy: Some(destroy_noop),
    };
    let root = tempfile::tempdir().expect("tempdir");
    let root_c = CString::new(root.path().to_str().expect("utf8 path")).unwrap();
    let mut client: *mut crate::MarmotClient = std::ptr::null_mut();
    let created = unsafe {
        crate::marmot_client_new_with_secret_store(
            root_c.as_ptr(),
            std::ptr::null(),
            0,
            &raw const store,
            crate::deployment::OwnedDeployment::white_noise().as_ptr(),
            &raw mut client,
        )
    };
    assert_eq!(created, crate::MarmotStatus::Ok);
    assert!(!client.is_null());

    for command in [
        crate::commands::marmot_request_sibling_chat_resync
            as unsafe extern "C" fn(
                *const crate::MarmotClient,
                *const c_char,
                *const c_char,
                *mut *mut MarmotGroupRecoveryStatus,
            ) -> crate::MarmotStatus,
        crate::commands::marmot_confirm_sibling_chat_resync,
        crate::commands::marmot_cancel_sibling_chat_resync,
    ] {
        for bad_group in [c"", c"not-hex"] {
            let mut out: *mut MarmotGroupRecoveryStatus = std::ptr::dangling_mut();
            let status =
                unsafe { command(client, c"alice".as_ptr(), bad_group.as_ptr(), &raw mut out) };
            assert_eq!(status, crate::MarmotStatus::InvalidHex);
            assert!(out.is_null());
        }
    }

    unsafe {
        crate::marmot_client_shutdown(client);
        crate::marmot_client_free(client);
    }
}

#[cfg(feature = "alloc-audit")]
#[test]
fn partial_member_result_free() {
    use marmot_uniffi::conversions::{DetailedGroupCreationResultFfi, GroupCreationResultFfi};

    let _guard = crate::memory::audit::test_lock();
    let start = crate::memory::audit::live_allocations();
    let result: MarmotGroupCreationResult = GroupCreationResultFfi {
        group_id_hex: Some("0102".into()),
        member_outcomes: vec![
            MemberResolutionOutcomeFfi {
                account_id_hex: "aa".into(),
                status: MemberResolutionStatusFfi::Selected,
                selected_device_count: 2,
            },
            MemberResolutionOutcomeFfi {
                account_id_hex: "bb".into(),
                status: MemberResolutionStatusFfi::MissingKeyPackage,
                selected_device_count: 0,
            },
        ],
    }
    .into();
    unsafe {
        marmot_group_creation_free(boxed(result));
        marmot_invite_members_free(boxed(
            InviteMembersResultFfi {
                summary: None,
                member_outcomes: vec![MemberResolutionOutcomeFfi {
                    account_id_hex: "cc".into(),
                    status: MemberResolutionStatusFfi::Incomplete,
                    selected_device_count: 0,
                }],
            }
            .into(),
        ));
        marmot_detailed_creation_free(boxed(
            DetailedGroupCreationResultFfi {
                created: None,
                member_outcomes: vec![],
            }
            .into(),
        ));
    }
    assert_eq!(crate::memory::audit::live_allocations(), start);
}

fn record() -> AppGroupRecordFfi {
    AppGroupRecordFfi {
        group_id_hex: "01".repeat(16),
        protocol_profile: AppProtocolProfileFfi::Current,
        endpoint: "marmot:group:01".into(),
        profile_present: true,
        name: "Test".into(),
        description: String::new(),
        admins: vec!["aa".repeat(32)],
        relays: vec![],
        nostr_group_id_hex: "02".repeat(32),
        avatar_url: None,
        avatar_dim: None,
        avatar_thumbhash: None,
        image_hash_hex: None,
        encrypted_media: AppGroupEncryptedMediaComponentFfi {
            component_id: 0x8008,
            component: "marmot.group.encrypted-media.v1".into(),
            required: true,
            version: Some(EncryptedMediaVersionFfi::V1),
            media_format: "encrypted-media-v1".into(),
            allowed_locator_kinds: vec!["blossom-v1".into()],
            default_blob_endpoints: vec![AppBlobEndpointFfi {
                locator_kind: "blossom-v1".into(),
                base_url: "https://blossom.example".into(),
            }],
        },
        disappearing_message_secs: 0,
        archived: false,
        pending_confirmation: false,
        unrecoverable: false,
        self_membership: SelfMembershipFfi::Member,
        leave_request_pending: true,
        leave_requested_at_ms: Some(1_700_000_000_123),
        disbanding: false,
        disband_request: Some(DisbandRequestFfi::Failed {
            requested_at_ms: 5,
            reason: DisbandFailureReasonFfi::NoLongerAdmin,
        }),
        disbanded: false,
        reinitialized: true,
        successor_group_id_hex: Some("22".repeat(16)),
        successor_status: Some(ReInitSuccessorStatusFfi::NotReceived),
        welcomer_account_id_hex: None,
        via_welcome_message_id_hex: None,
        leave_blocked: true,
    }
}

// Deep roundtrip through the most nested plain-record mirror
// (record → component → endpoints, optional tagged union, presence flag).
#[test]
fn group_record_deep_roundtrip() {
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let start = crate::memory::audit::live_allocations();

    let mirror: MarmotAppGroupRecord = record().into();
    assert!(mirror.has_leave_requested_at_ms);
    assert_eq!(mirror.leave_requested_at_ms, 1_700_000_000_123);
    assert!(mirror.leave_blocked);
    assert!(mirror.reinitialized);
    assert!(!mirror.successor_group_id_hex.is_null());
    assert!(mirror.has_successor_status);
    assert_eq!(
        mirror.successor_status,
        MarmotReInitSuccessorStatus::NotReceived
    );
    assert_eq!(
        MarmotGroupLifecycleState::from(GroupLifecycleStateFfi::Reinitialized),
        MarmotGroupLifecycleState::Reinitialized
    );
    for (ffi, expected) in [
        (
            GroupEncryptionStatusFfi::Unavailable,
            MarmotGroupEncryptionStatus::Unavailable,
        ),
        (
            GroupEncryptionStatusFfi::Classical,
            MarmotGroupEncryptionStatus::Classical,
        ),
        (
            GroupEncryptionStatusFfi::PostQuantum,
            MarmotGroupEncryptionStatus::PostQuantum,
        ),
    ] {
        let mls_start = {
            #[cfg(feature = "alloc-audit")]
            {
                crate::memory::audit::live_allocations()
            }
            #[cfg(not(feature = "alloc-audit"))]
            {
                0usize
            }
        };
        assert_eq!(MarmotGroupEncryptionStatus::from(ffi), expected);
        let mls: MarmotAppGroupMlsState = AppGroupMlsStateFfi {
            group_id_hex: "01".repeat(16),
            protocol_profile: AppProtocolProfileFfi::Current,
            lifecycle_state: GroupLifecycleStateFfi::Stable,
            epoch: 1,
            member_count: 1,
            unrecoverable: false,
            required_app_components: vec![],
            disbanding_enabled: false,
            disbanding: false,
            has_disbanding_blockers: false,
            own_account_blocks_disbanding: false,
            disbanding_blockers: vec![],
            disband_request: None,
            convergence_parked: false,
            encryption_status: ffi,
        }
        .into();
        assert_eq!(mls.encryption_status, expected);
        unsafe { marmot_app_group_mls_state_free(boxed(mls)) };
        #[cfg(feature = "alloc-audit")]
        assert_eq!(crate::memory::audit::live_allocations(), mls_start);
        #[cfg(not(feature = "alloc-audit"))]
        let _ = mls_start;
    }
    assert!(mirror.encrypted_media.has_version);
    assert_eq!(
        mirror.encrypted_media.version,
        MarmotEncryptedMediaVersion::V1
    );
    assert_eq!(mirror.encrypted_media.default_blob_endpoints_len, 1);
    assert!(!mirror.disband_request.is_null());
    assert!(matches!(
        unsafe { &*mirror.disband_request },
        MarmotDisbandRequest::Failed {
            requested_at_ms: 5,
            reason: MarmotDisbandFailureReason::NoLongerAdmin,
        }
    ));
    let root = boxed(mirror);
    unsafe { marmot_app_group_record_free(root) };

    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), start);
}

#[test]
fn mutation_result_roundtrip_covers_send_summary() {
    let _guard = crate::memory::audit::test_lock();
    let mirror: MarmotGroupInviteDeclineResult = GroupInviteDeclineResultFfi {
        group: record(),
        summary: marmot_uniffi::conversions::SendSummaryFfi {
            published: 1,
            message_ids: vec!["ab".repeat(32)],
            accept_disposition: SendAcceptDispositionFfi::Published,
            maintenance_disposition:
                marmot_uniffi::conversions::SendMaintenanceDispositionFfi::Ready,
        },
    }
    .into();
    assert_eq!(mirror.summary.published, 1);
    assert_eq!(mirror.summary.message_ids_len, 1);
    let root = boxed(mirror);
    unsafe { marmot_group_invite_decline_result_free(root) };
}

#[test]
fn durable_invite_plan_preserves_variants_and_frees_deeply() {
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let start = crate::memory::audit::live_allocations();

    let sample_plan = AppInvitePlanFfi {
        plan_id: "plan-1".into(),
        group_id_hex: "01".repeat(16),
        source: AppInvitePlanSourceFfi::Invite,
        status: AppInvitePlanStatusFfi::Active,
        held_reason: Some(AppInvitePlanHoldReasonFfi::GroupCommitUndelivered),
        created_at_ms: 100,
        updated_at_ms: 200,
        next_attempt_at_ms: 15_200,
        retry_attempts: 2,
        directory_incomplete_attempts: 1,
        next_batch_seq: 3,
        in_flight: Some(AppInvitePlanInFlightFfi {
            batch_seq: 2,
            state: AppInvitePlanInFlightStateFfi::Publishing,
            tree_mode: AppInviteTreeModeFfi::Inline,
            commit_id_hex: Some("aa".repeat(32)),
            members: vec!["bb".repeat(32)],
            initial_admins: vec!["bb".repeat(32)],
        }),
        pending_batches: vec![AppInvitePlanBatchFfi {
            members: vec!["cc".repeat(32)],
            tree_mode: AppInviteTreeModeFfi::Inline,
        }],
        terminal_failure_kind: None,
        members: vec![
            AppInvitePlanMemberFfi {
                position: 0,
                account_id_hex: "11".repeat(32),
                initial_admin: false,
                tree_mode: AppInviteTreeModeFfi::Inline,
                status: AppInvitePlanMemberStatusFfi::Confirmed {
                    commit_id_hex: "dd".repeat(32),
                },
                updated_at_ms: 150,
            },
            AppInvitePlanMemberFfi {
                position: 1,
                account_id_hex: "22".repeat(32),
                initial_admin: true,
                tree_mode: AppInviteTreeModeFfi::Inline,
                status: AppInvitePlanMemberStatusFfi::Failed {
                    failure: AppInvitePlanMemberFailureFfi::EventTooLarge {
                        artifact: marmot_uniffi::OversizedArtifactFfi::Welcome,
                        size_class: marmot_uniffi::EventSizeClassFfi::Under64Kib,
                    },
                },
                updated_at_ms: 160,
            },
            AppInvitePlanMemberFfi {
                position: 2,
                account_id_hex: "33".repeat(32),
                initial_admin: false,
                tree_mode: AppInviteTreeModeFfi::Inline,
                status: AppInvitePlanMemberStatusFfi::Failed {
                    failure: AppInvitePlanMemberFailureFfi::StageFailed,
                },
                updated_at_ms: 170,
            },
            AppInvitePlanMemberFfi {
                position: 3,
                account_id_hex: "44".repeat(32),
                initial_admin: false,
                tree_mode: AppInviteTreeModeFfi::Inline,
                status: AppInvitePlanMemberStatusFfi::AlreadyMember,
                updated_at_ms: 180,
            },
            AppInvitePlanMemberFfi {
                position: 4,
                account_id_hex: "55".repeat(32),
                initial_admin: false,
                tree_mode: AppInviteTreeModeFfi::Inline,
                status: AppInvitePlanMemberStatusFfi::InFlight,
                updated_at_ms: 190,
            },
            AppInvitePlanMemberFfi {
                position: 5,
                account_id_hex: "66".repeat(32),
                initial_admin: false,
                tree_mode: AppInviteTreeModeFfi::Inline,
                status: AppInvitePlanMemberStatusFfi::Pending,
                updated_at_ms: 195,
            },
        ],
    };

    let standalone: MarmotAppInvitePlan = sample_plan.clone().into();
    unsafe {
        assert_eq!(text(standalone.plan_id), "plan-1");
        assert_eq!(standalone.status, MarmotAppInvitePlanStatus::Active);
        assert!(standalone.has_held_reason);
        assert_eq!(
            standalone.held_reason,
            MarmotAppInvitePlanHoldReason::GroupCommitUndelivered
        );
        assert!(!standalone.in_flight.is_null());
        assert_eq!(
            (*standalone.in_flight).state,
            MarmotAppInvitePlanInFlightState::Publishing
        );
        assert_eq!(standalone.members_len, 6);
        let members = std::slice::from_raw_parts(standalone.members, standalone.members_len);
        use MarmotAppInvitePlanMemberStatusKind as Status;
        let expected = [
            Status::Confirmed,
            Status::Failed,
            Status::Failed,
            Status::AlreadyMember,
            Status::InFlight,
            Status::Pending,
        ];
        for (member, kind) in members.iter().zip(expected) {
            assert_eq!(member.status.kind, kind);
            assert_eq!(member.status.has_failure, kind == Status::Failed);
            assert_eq!(
                !member.status.commit_id_hex.is_null(),
                kind == Status::Confirmed
            );
        }
        assert_eq!(text(members[0].status.commit_id_hex), "dd".repeat(32));
        assert_eq!(
            members[1].status.failure.kind,
            MarmotAppInvitePlanMemberFailureKind::EventTooLarge
        );
        assert!(members[1].status.failure.has_event_too_large);
        assert_eq!(
            members[1].status.failure.artifact,
            MarmotOversizedArtifact::Welcome
        );
        assert_eq!(
            members[1].status.failure.size_class,
            MarmotEventSizeClass::Under64Kib
        );
        assert_eq!(
            members[2].status.failure.kind,
            MarmotAppInvitePlanMemberFailureKind::StageFailed
        );
        assert!(!members[2].status.failure.has_event_too_large);
        marmot_app_invite_plan_free(boxed(standalone));
        marmot_app_invite_plan_free(std::ptr::null_mut());
    }

    let mut terminal_plan = sample_plan.clone();
    terminal_plan.status = AppInvitePlanStatusFfi::CompletedWithFailures;
    terminal_plan.held_reason = None;
    terminal_plan.in_flight = None;
    terminal_plan.pending_batches.clear();
    terminal_plan.terminal_failure_kind = Some("publish".into());
    let list: MarmotAppInvitePlanList = vec![sample_plan, terminal_plan.clone()].into();
    unsafe {
        assert_eq!(list.len, 2);
        let items = std::slice::from_raw_parts(list.items, list.len);
        assert!(!items[1].has_held_reason);
        assert!(items[1].in_flight.is_null());
        assert_eq!(text(items[1].terminal_failure_kind), "publish");
        marmot_app_invite_plan_list_free(boxed(list));
        marmot_app_invite_plan_list_free(std::ptr::null_mut());
    }

    let outcome: MarmotInviteMembersWithPlanResult = InviteMembersWithPlanResultFfi {
        invite: InviteMembersResultFfi {
            summary: None,
            member_outcomes: vec![MemberResolutionOutcomeFfi {
                account_id_hex: "11".repeat(32),
                status: MemberResolutionStatusFfi::Selected,
                selected_device_count: 1,
            }],
        },
        plan: Some(terminal_plan),
    }
    .into();
    unsafe {
        assert!(!outcome.plan.is_null());
        assert_eq!(outcome.invite.member_outcomes_len, 1);
        marmot_invite_members_with_plan_free(boxed(outcome));
        marmot_invite_members_with_plan_free(std::ptr::null_mut());
    }

    let expired_ffi = AppExpiredInvitationFfi {
        custody_id: "custody-1".into(),
        group_id_hex: "aa".repeat(16),
        invitee_account_id_hex: "bb".repeat(32),
        key_package_event_id_hex: "cc".repeat(32),
        commit_id_hex: Some("dd".repeat(32)),
        target_epoch: 7,
        leaf_index: 3,
        is_own_device: false,
        released_at: 1_700_000_000,
        available_until: 1_702_592_000,
        observed_at: 1_702_592_100,
    };
    let expired: MarmotAppExpiredInvitation = expired_ffi.clone().into();
    unsafe {
        assert_eq!(text(expired.custody_id), "custody-1");
        assert_eq!(text(expired.commit_id_hex), "dd".repeat(32));
        assert_eq!(expired.target_epoch, 7);
        assert_eq!(expired.leaf_index, 3);
        assert!(!expired.is_own_device);
        marmot_app_expired_invitation_free(boxed(expired));
        marmot_app_expired_invitation_free(std::ptr::null_mut());
    }
    let mut expired_none = expired_ffi.clone();
    expired_none.commit_id_hex = None;
    let expired_list: MarmotAppExpiredInvitationList = vec![expired_ffi, expired_none].into();
    unsafe {
        assert_eq!(expired_list.len, 2);
        let items = std::slice::from_raw_parts(expired_list.items, expired_list.len);
        assert!(items[1].commit_id_hex.is_null());
        marmot_app_expired_invitation_list_free(boxed(expired_list));
        marmot_app_expired_invitation_list_free(std::ptr::null_mut());
    }

    assert_eq!(
        MarmotAppInvitePlanSource::from(AppInvitePlanSourceFfi::FoundingCreate),
        MarmotAppInvitePlanSource::FoundingCreate
    );
    assert_eq!(
        MarmotAppInviteTreeMode::from(AppInviteTreeModeFfi::Reference),
        MarmotAppInviteTreeMode::Reference
    );
    assert_eq!(
        MarmotAppInvitePlanMemberFailure::from(
            AppInvitePlanMemberFailureFfi::MissingRequiredCapabilities
        )
        .kind,
        MarmotAppInvitePlanMemberFailureKind::MissingRequiredCapabilities
    );
    assert_eq!(
        MarmotAppInvitePlanMemberFailure::from(AppInvitePlanMemberFailureFfi::BlobUploadFailed)
            .kind,
        MarmotAppInvitePlanMemberFailureKind::BlobUploadFailed
    );

    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), start);
}

#[test]
fn pending_external_tree_invite_and_accept_outcome_roundtrip_and_free_deeply() {
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let start = crate::memory::audit::live_allocations();

    let list: MarmotPendingExternalTreeInviteList = vec![PendingExternalTreeInviteFfi {
        delivery_id_hex: "11".repeat(32),
        transport_sender_hex: Some("22".repeat(32)),
        unverified_group_id_hex: Some("33".repeat(16)),
        unverified_group_name: Some("External Group".into()),
        unverified_group_description: Some("Hosted elsewhere".into()),
        external_hosts: vec![ExternalTreeInviteHostFfi {
            ascii: "xn--pple-43d.example".into(),
            unicode: "аpple.example".into(),
        }],
        blob_size: 4096,
        received_at: 1_700_000_000,
        available_until: 1_700_086_400,
    }]
    .into();
    assert_eq!(list.len, 1);
    unsafe {
        let item = &*list.items;
        assert_eq!(text(item.delivery_id_hex), "11".repeat(32));
        assert_eq!(text(item.transport_sender_hex), "22".repeat(32));
        assert_eq!(text(item.unverified_group_id_hex), "33".repeat(16));
        assert_eq!(text(item.unverified_group_name), "External Group");
        assert_eq!(text(item.unverified_group_description), "Hosted elsewhere");
        assert_eq!(item.external_hosts_len, 1);
        let host = &*item.external_hosts;
        assert_eq!(text(host.ascii), "xn--pple-43d.example");
        assert_eq!(text(host.unicode), "аpple.example");
        assert_eq!(item.blob_size, 4096);
        assert_eq!(item.received_at, 1_700_000_000);
        assert_eq!(item.available_until, 1_700_086_400);
    }
    let list_root = boxed(list);
    unsafe { marmot_pending_external_tree_invite_list_free(list_root) };

    let joined: MarmotExternalTreeInviteAcceptOutcome =
        ExternalTreeInviteAcceptOutcomeFfi::Joined {
            group_id_hex: "aa".repeat(16),
        }
        .into();
    match &joined {
        MarmotExternalTreeInviteAcceptOutcome::Joined { group_id_hex } => {
            assert_eq!(unsafe { text(*group_id_hex) }, "aa".repeat(16));
        }
        _ => panic!("expected Joined variant"),
    }
    unsafe { marmot_external_tree_invite_accept_outcome_free(boxed(joined)) };

    let rejoin: MarmotExternalTreeInviteAcceptOutcome =
        ExternalTreeInviteAcceptOutcomeFfi::RejoinOfferCreated {
            group_id_hex: "bb".repeat(16),
        }
        .into();
    match &rejoin {
        MarmotExternalTreeInviteAcceptOutcome::RejoinOfferCreated { group_id_hex } => {
            assert_eq!(unsafe { text(*group_id_hex) }, "bb".repeat(16));
        }
        _ => panic!("expected RejoinOfferCreated variant"),
    }
    unsafe { marmot_external_tree_invite_accept_outcome_free(boxed(rejoin)) };

    let already: MarmotExternalTreeInviteAcceptOutcome =
        ExternalTreeInviteAcceptOutcomeFfi::AlreadyProcessed.into();
    assert!(matches!(
        already,
        MarmotExternalTreeInviteAcceptOutcome::AlreadyProcessed
    ));
    unsafe { marmot_external_tree_invite_accept_outcome_free(boxed(already)) };

    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), start);
}

#[test]
fn group_catch_up_outcome_maps_every_variant_and_preflights_null_pointers() {
    for (ffi, expected) in [
        (
            GroupCatchUpOutcomeFfi::NotBehind,
            MarmotGroupCatchUpOutcome::NotBehind,
        ),
        (
            GroupCatchUpOutcomeFfi::CaughtUp,
            MarmotGroupCatchUpOutcome::CaughtUp,
        ),
        (
            GroupCatchUpOutcomeFfi::StillBehind,
            MarmotGroupCatchUpOutcome::StillBehind,
        ),
        (
            GroupCatchUpOutcomeFfi::TimedOut,
            MarmotGroupCatchUpOutcome::TimedOut,
        ),
        (
            GroupCatchUpOutcomeFfi::Cancelled,
            MarmotGroupCatchUpOutcome::Cancelled,
        ),
    ] {
        assert_eq!(MarmotGroupCatchUpOutcome::from(ffi), expected);
    }

    let mut out = MarmotGroupCatchUpOutcome::CaughtUp;
    let status = unsafe {
        crate::commands::marmot_catch_up_group(
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            0,
            &mut out,
        )
    };
    assert_eq!(status, crate::MarmotStatus::NullPointer);
    let status = unsafe {
        crate::commands::marmot_catch_up_group(
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            0,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(status, crate::MarmotStatus::NullPointer);
}
