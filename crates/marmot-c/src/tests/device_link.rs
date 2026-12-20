use crate::memory::{audit, boxed};
use crate::types::device_link::*;
use marmot_uniffi::conversions::DeviceLinkEndReasonFfi as Reason;
use marmot_uniffi::conversions::{
    DeviceGroupMoveSiblingFfi, DeviceGroupMoveStateFfi, DeviceGroupMoveViewFfi,
    DeviceLinkAttemptFfi, DeviceLinkAttemptStateFfi, DeviceLinkEmojiFfi, DeviceLinkPromptFfi,
    DeviceLinkPromptStateFfi, DeviceLinkSnapshotFfi, LinkChatProgressFfi, NewDeviceLinkStateFfi,
};

fn code() -> Vec<DeviceLinkEmojiFfi> {
    (0..7)
        .map(|index| DeviceLinkEmojiFfi {
            emoji: "🐶".to_owned(),
            description: format!("Dog {index}"),
        })
        .collect()
}

fn prompt(state: DeviceLinkPromptStateFfi) -> DeviceLinkPromptFfi {
    DeviceLinkPromptFfi {
        prompt_id: "prompt".to_owned(),
        slot_id_hex: Some("ab".repeat(32)),
        requested_at: 7,
        state,
    }
}

#[test]
fn device_link_snapshot_deep_free_covers_every_state() {
    let _lock = audit::test_lock();
    let before = audit::live_allocations();
    let new_device_states = [
        NewDeviceLinkStateFfi::WaitingForAnswer,
        NewDeviceLinkStateFfi::Comparing { code: code() },
        NewDeviceLinkStateFfi::WaitingForOtherDevice,
        NewDeviceLinkStateFfi::Joining,
        NewDeviceLinkStateFfi::Linked,
        NewDeviceLinkStateFfi::Ended {
            reason: Reason::LinkFailed,
        },
        NewDeviceLinkStateFfi::Ended {
            reason: Reason::UpdateOtherDevice,
        },
    ];
    for (expected, new_device) in new_device_states.into_iter().enumerate() {
        let snapshot = boxed(MarmotDeviceLinkSnapshot::from(DeviceLinkSnapshotFfi {
            new_device: Some(new_device),
            prompts: Vec::new(),
            moves: Vec::new(),
            device_group_stalled: false,
            chat_progress: Vec::new(),
        }));
        unsafe {
            assert!(!(*snapshot).new_device.is_null());
            assert_eq!((*snapshot).prompts_len, 0);
            match (expected, &*(*snapshot).new_device) {
                (0, MarmotNewDeviceLinkState::WaitingForAnswer)
                | (2, MarmotNewDeviceLinkState::WaitingForOtherDevice)
                | (3, MarmotNewDeviceLinkState::Joining)
                | (4, MarmotNewDeviceLinkState::Linked) => {}
                (1, MarmotNewDeviceLinkState::Comparing { code, code_len }) => {
                    assert_eq!(*code_len, 7);
                    for (index, emoji) in std::slice::from_raw_parts(*code, *code_len)
                        .iter()
                        .enumerate()
                    {
                        assert_eq!(
                            std::ffi::CStr::from_ptr(emoji.emoji).to_str().unwrap(),
                            "🐶"
                        );
                        assert_eq!(
                            std::ffi::CStr::from_ptr(emoji.description)
                                .to_str()
                                .unwrap(),
                            format!("Dog {index}")
                        );
                    }
                }
                (5, MarmotNewDeviceLinkState::Ended { reason }) => {
                    assert_eq!(*reason, MarmotDeviceLinkEndReason::LinkFailed)
                }
                (6, MarmotNewDeviceLinkState::Ended { reason }) => {
                    assert_eq!(*reason, MarmotDeviceLinkEndReason::UpdateOtherDevice)
                }
                _ => panic!("new-device tag does not match source row {expected}"),
            }
            marmot_device_link_snapshot_free(snapshot);
        }
    }
    let snapshot = boxed(MarmotDeviceLinkSnapshot::from(DeviceLinkSnapshotFfi {
        new_device: None,
        prompts: vec![
            prompt(DeviceLinkPromptStateFfi::Preparing),
            prompt(DeviceLinkPromptStateFfi::Comparing { code: code() }),
            prompt(DeviceLinkPromptStateFfi::CompetingRequests),
            prompt(DeviceLinkPromptStateFfi::RateLimited { retry_at: 9 }),
            prompt(DeviceLinkPromptStateFfi::CannotLink {
                missing: vec!["0x800d".to_owned(), "0xf2ee".to_owned()],
            }),
            prompt(DeviceLinkPromptStateFfi::TooManyDevices),
            prompt(DeviceLinkPromptStateFfi::Linking),
            prompt(DeviceLinkPromptStateFfi::Linked),
            prompt(DeviceLinkPromptStateFfi::AddedElsewhere {
                device_label: "Tablet".to_owned(),
                added_by_label: String::new(),
            }),
            prompt(DeviceLinkPromptStateFfi::Ended {
                reason: Reason::CodesDiffer,
            }),
            prompt(DeviceLinkPromptStateFfi::UpdateNewDevice),
            prompt(DeviceLinkPromptStateFfi::UpdateThisDevice),
        ],
        moves: vec![DeviceGroupMoveViewFfi {
            move_id: "move".into(),
            state: DeviceGroupMoveStateFfi::Made,
            old_siblings: vec![DeviceGroupMoveSiblingFfi {
                slot_id_hex: "ab".repeat(32),
                label: "Old tablet".into(),
                question_suppressed: true,
            }],
            overridden_rejection_slots: vec!["cd".repeat(32)],
        }],
        device_group_stalled: true,
        chat_progress: vec![LinkChatProgressFfi {
            slot_id_hex: "aa".repeat(32),
            on_new_device: true,
            total: 42,
            remaining: 1,
            closed: 3,
        }],
    }));
    unsafe {
        assert!((*snapshot).new_device.is_null());
        assert_eq!((*snapshot).prompts_len, 12);
        assert_eq!((*snapshot).moves_len, 1);
        assert!((*snapshot).device_group_stalled);
        assert_eq!((*(*snapshot).chat_progress).closed, 3);
        for (expected, prompt) in
            std::slice::from_raw_parts((*snapshot).prompts, (*snapshot).prompts_len)
                .iter()
                .enumerate()
        {
            match (expected, &prompt.state) {
                (0, MarmotDeviceLinkPromptState::Preparing)
                | (1, MarmotDeviceLinkPromptState::Comparing { .. })
                | (2, MarmotDeviceLinkPromptState::CompetingRequests)
                | (4, MarmotDeviceLinkPromptState::CannotLink { .. })
                | (5, MarmotDeviceLinkPromptState::TooManyDevices)
                | (6, MarmotDeviceLinkPromptState::Linking)
                | (7, MarmotDeviceLinkPromptState::Linked)
                | (8, MarmotDeviceLinkPromptState::AddedElsewhere { .. })
                | (10, MarmotDeviceLinkPromptState::UpdateNewDevice)
                | (11, MarmotDeviceLinkPromptState::UpdateThisDevice) => {}
                (3, MarmotDeviceLinkPromptState::RateLimited { retry_at }) => {
                    assert_eq!(*retry_at, 9)
                }
                (9, MarmotDeviceLinkPromptState::Ended { reason }) => {
                    assert_eq!(*reason, MarmotDeviceLinkEndReason::CodesDiffer)
                }
                _ => panic!("prompt tag does not match source row {expected}"),
            }
        }
        let movement = &*(*snapshot).moves;
        assert_eq!(movement.state, MarmotDeviceGroupMoveState::Made);
        assert_eq!(
            std::ffi::CStr::from_ptr(movement.move_id).to_bytes(),
            b"move"
        );
        assert_eq!(movement.old_siblings_len, 1);
        assert_eq!(movement.overridden_rejection_slots_len, 1);
        assert!((*movement.old_siblings).question_suppressed);
        assert_eq!(
            std::ffi::CStr::from_ptr((*movement.old_siblings).label)
                .to_str()
                .unwrap(),
            "Old tablet"
        );
        let comparing = &*(*snapshot).prompts.add(1);
        let MarmotDeviceLinkPromptState::Comparing { code, code_len } = &comparing.state else {
            panic!("unexpected prompt state");
        };
        assert_eq!(*code_len, 7);
        assert_eq!(
            std::ffi::CStr::from_ptr((*code.add(6)).description)
                .to_str()
                .unwrap(),
            "Dog 6"
        );
        let cannot_link = &*(*snapshot).prompts.add(4);
        let MarmotDeviceLinkPromptState::CannotLink {
            missing,
            missing_len,
        } = &cannot_link.state
        else {
            panic!("unexpected prompt state");
        };
        assert_eq!(*missing_len, 2);
        assert_eq!(
            std::ffi::CStr::from_ptr(*missing.add(1)).to_str().unwrap(),
            "0xf2ee"
        );
        let added = &*(*snapshot).prompts.add(8);
        let MarmotDeviceLinkPromptState::AddedElsewhere {
            device_label,
            added_by_label,
        } = &added.state
        else {
            panic!("unexpected prompt state");
        };
        assert_eq!(
            std::ffi::CStr::from_ptr(*device_label).to_str().unwrap(),
            "Tablet"
        );
        assert_eq!(
            std::ffi::CStr::from_ptr(*added_by_label).to_str().unwrap(),
            ""
        );
        marmot_device_link_snapshot_free(snapshot);
        marmot_device_link_snapshot_free(std::ptr::null_mut());
    }
    assert_eq!(audit::live_allocations(), before);
}

#[test]
fn device_link_attempt_list_preserves_state_and_deep_frees() {
    let _lock = audit::test_lock();
    let before = audit::live_allocations();
    let list = boxed(MarmotDeviceLinkAttemptList::from(vec![
        DeviceLinkAttemptFfi {
            attempt_id: "link-attempt".to_owned(),
            received_at: 42,
            state: DeviceLinkAttemptStateFfi::Ended {
                reason: Reason::TimedOut,
            },
        },
    ]));
    let empty = boxed(MarmotDeviceLinkAttemptList::from(Vec::new()));
    unsafe {
        assert_eq!((*list).len, 1);
        let first = &*(*list).items;
        assert_eq!(
            std::ffi::CStr::from_ptr(first.attempt_id).to_bytes(),
            b"link-attempt"
        );
        assert_eq!(first.received_at, 42);
        assert!(matches!(
            first.state,
            MarmotDeviceLinkAttemptState::Ended {
                reason: MarmotDeviceLinkEndReason::TimedOut
            }
        ));
        assert_eq!((*empty).len, 0);
        assert!((*empty).items.is_null());
        marmot_device_link_attempt_list_free(list);
        marmot_device_link_attempt_list_free(empty);
        marmot_device_link_attempt_list_free(std::ptr::null_mut());
    }
    assert_eq!(audit::live_allocations(), before);
}
