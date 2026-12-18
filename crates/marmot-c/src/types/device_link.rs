//! C mirrors of linking a new device of this account, as each device's
//! screen shows it.

use std::ffi::c_char;

use marmot_uniffi::conversions::{
    ChatClosedToLinkedDevicesFfi, ChatClosedToLinkedDevicesReasonFfi, DeviceGroupMoveSiblingFfi,
    DeviceGroupMoveStateFfi, DeviceGroupMoveViewFfi, DeviceLinkAttemptFfi,
    DeviceLinkAttemptStateFfi, DeviceLinkEmojiFfi, DeviceLinkEndReasonFfi, DeviceLinkPromptFfi,
    DeviceLinkPromptStateFfi, DeviceLinkSnapshotFfi, LinkChatProgressFfi, NewDeviceLinkStateFfi,
};

use crate::macros::{c_enum, c_mirror};
use crate::memory::{CFree, free_c_string, free_vec, owned_c_string, owned_vec};
use crate::types::group::MarmotAccountDevicesActivation;

c_enum! {
    /// Why a device link attempt ended.
    MarmotDeviceLinkEndReason from DeviceLinkEndReasonFfi {
        /// This device's user cancelled.
        Cancelled,
        /// The other device cancelled, or its user chose Not now.
        CancelledElsewhere,
        /// A user said the codes differ.
        CodesDiffer,
        /// The exchange failed a check, so the code can't be trusted.
        VerificationFailed,
        /// Time ran out.
        TimedOut,
        /// Another device of this account is linking the sign-in.
        AnsweredElsewhere,
        /// The sign-in's client can't join the device group.
        CannotLink,
        /// The sign-in was rejected on one of this account's devices.
        Rejected,
        /// Both users confirmed, but adding or joining failed, or the new device's
        /// first Commit was not observed on the selected branch in time. Cleanup may
        /// still be pending; this reason alone does not establish current membership.
        LinkFailed,
        /// The device that answered can't add this device with the post-quantum
        /// suite linking requires: ask the user to update the app there. Only a
        /// device that asked with a post-quantum KeyPackage ends this way.
        UpdateOtherDevice,
    }
}

c_mirror! {
    /// One emoji of the code. `description` is its English description, for
    /// screen readers; users compare the pictures.
    MarmotDeviceLinkEmoji from DeviceLinkEmojiFfi {
        str emoji,
        str description,
    }
}

fn owned_code(code: Vec<DeviceLinkEmojiFfi>) -> (*mut MarmotDeviceLinkEmoji, usize) {
    owned_vec(code.into_iter().map(Into::into).collect())
}

/// The new device's side of a link, as its screen shows it. `code` holds
/// the seven emoji both screens show.
#[repr(C)]
pub enum MarmotNewDeviceLinkState {
    /// Waiting for a device already signed in to answer.
    WaitingForAnswer,
    /// Offer "They match" and cancel.
    Comparing {
        code: *mut MarmotDeviceLinkEmoji,
        code_len: usize,
    },
    /// This user confirmed; the other device's user has not yet.
    WaitingForOtherDevice,
    /// Both users confirmed. Waiting for the other device to add this one.
    Joining,
    /// This device joined the account's device group. The device that added
    /// it shows the link made once this device's first change there reaches
    /// it.
    Linked,
    Ended {
        reason: MarmotDeviceLinkEndReason,
    },
}

impl From<NewDeviceLinkStateFfi> for MarmotNewDeviceLinkState {
    fn from(value: NewDeviceLinkStateFfi) -> Self {
        match value {
            NewDeviceLinkStateFfi::WaitingForAnswer => Self::WaitingForAnswer,
            NewDeviceLinkStateFfi::Comparing { code } => {
                let (code, code_len) = owned_code(code);
                Self::Comparing { code, code_len }
            }
            NewDeviceLinkStateFfi::WaitingForOtherDevice => Self::WaitingForOtherDevice,
            NewDeviceLinkStateFfi::Joining => Self::Joining,
            NewDeviceLinkStateFfi::Linked => Self::Linked,
            NewDeviceLinkStateFfi::Ended { reason } => Self::Ended {
                reason: reason.into(),
            },
        }
    }
}

impl CFree for MarmotNewDeviceLinkState {
    unsafe fn free_in_place(&mut self) {
        if let Self::Comparing { code, code_len } = self {
            unsafe { free_vec(*code, *code_len) };
        }
    }
}

/// Where a prompt on a device already signed in stands.
#[repr(C)]
pub enum MarmotDeviceLinkPromptState {
    /// Checking the sign-in's KeyPackage, or waiting for the code.
    Preparing,
    /// Both screens show `code`. Offer Link device and Not now.
    Comparing {
        code: *mut MarmotDeviceLinkEmoji,
        code_len: usize,
    },
    /// More than one sign-in asked to link at once, so Link is offered for
    /// none of them.
    CompetingRequests,
    /// This device answered too many link requests lately. It tries again at
    /// `retry_at`, in Unix seconds.
    RateLimited {
        retry_at: u64,
    },
    /// The sign-in's client can't join the device group. `missing` names
    /// what it lacks.
    CannotLink {
        missing: *mut *mut c_char,
        missing_len: usize,
    },
    /// The account has 20 linked devices. Remove one first.
    TooManyDevices,
    /// This user chose Link device. Waiting for the new device's
    /// confirmation, then, for up to an hour, for it to join and make its
    /// first change in the device group.
    Linking,
    /// This device added it, and the new device's first change in the device
    /// group arrived.
    Linked,
    /// Another device added it: "<device_label> was added by
    /// <added_by_label>". A label the roster lacks is empty.
    AddedElsewhere {
        device_label: *mut c_char,
        added_by_label: *mut c_char,
    },
    Ended {
        reason: MarmotDeviceLinkEndReason,
    },
    /// Linking needs the post-quantum suite and the sign-in's app doesn't
    /// offer it: ask the user to update the app on the new device.
    UpdateNewDevice,
    /// The sign-in asked to link with a post-quantum suite this device
    /// doesn't support: ask the user to update the app here.
    UpdateThisDevice,
}

impl From<DeviceLinkPromptStateFfi> for MarmotDeviceLinkPromptState {
    fn from(value: DeviceLinkPromptStateFfi) -> Self {
        match value {
            DeviceLinkPromptStateFfi::Preparing => Self::Preparing,
            DeviceLinkPromptStateFfi::Comparing { code } => {
                let (code, code_len) = owned_code(code);
                Self::Comparing { code, code_len }
            }
            DeviceLinkPromptStateFfi::CompetingRequests => Self::CompetingRequests,
            DeviceLinkPromptStateFfi::RateLimited { retry_at } => Self::RateLimited { retry_at },
            DeviceLinkPromptStateFfi::CannotLink { missing } => {
                let (missing, missing_len) =
                    owned_vec(missing.into_iter().map(owned_c_string).collect());
                Self::CannotLink {
                    missing,
                    missing_len,
                }
            }
            DeviceLinkPromptStateFfi::UpdateNewDevice => Self::UpdateNewDevice,
            DeviceLinkPromptStateFfi::UpdateThisDevice => Self::UpdateThisDevice,
            DeviceLinkPromptStateFfi::TooManyDevices => Self::TooManyDevices,
            DeviceLinkPromptStateFfi::Linking => Self::Linking,
            DeviceLinkPromptStateFfi::Linked => Self::Linked,
            DeviceLinkPromptStateFfi::AddedElsewhere {
                device_label,
                added_by_label,
            } => Self::AddedElsewhere {
                device_label: owned_c_string(device_label),
                added_by_label: owned_c_string(added_by_label),
            },
            DeviceLinkPromptStateFfi::Ended { reason } => Self::Ended {
                reason: reason.into(),
            },
        }
    }
}

impl CFree for MarmotDeviceLinkPromptState {
    unsafe fn free_in_place(&mut self) {
        match self {
            Self::Comparing { code, code_len } => unsafe { free_vec(*code, *code_len) },
            Self::CannotLink {
                missing,
                missing_len,
            } => unsafe { free_vec(*missing, *missing_len) },
            Self::AddedElsewhere {
                device_label,
                added_by_label,
            } => unsafe {
                free_c_string(*device_label);
                free_c_string(*added_by_label);
            },
            _ => {}
        }
    }
}

c_mirror! {
    /// A new sign-in this device can link. `prompt_id` is the opaque local
    /// id `marmot_link_device` and `marmot_decline_device_link` take.
    /// `slot_id_hex` (64 lowercase hex characters) is NULL until the
    /// sign-in's KeyPackage was found. `requested_at` is in Unix seconds.
    MarmotDeviceLinkPrompt from DeviceLinkPromptFfi {
        str prompt_id,
        opt_str slot_id_hex,
        copy requested_at: u64,
        rec state: MarmotDeviceLinkPromptState,
    }
}

c_enum! {
    /// Local move progress; admission alone is Joining, not Made.
    MarmotDeviceGroupMoveState from DeviceGroupMoveStateFfi {
        WaitingForWelcome,
        Joining,
        Made,
        Failed,
    }
}

c_mirror! {
    /// Private old-sibling guidance, never authority to Add or trust it.
    MarmotDeviceGroupMoveSibling from DeviceGroupMoveSiblingFfi {
        str slot_id_hex,
        str label,
        copy question_suppressed: bool,
    }
}

c_mirror! {
    /// Local move progress. Freed with the containing link snapshot.
    MarmotDeviceGroupMoveView from DeviceGroupMoveViewFfi {
        str move_id,
        copy state: MarmotDeviceGroupMoveState,
        vec old_siblings/old_siblings_len: MarmotDeviceGroupMoveSibling,
        str_vec overridden_rejection_slots/overridden_rejection_slots_len,
    }
}

c_mirror! {
    /// Progress for one approved link. On the new device, remaining counts
    /// expected chats still to join. On its approver it counts missing Adds.
    /// `closed` counts the approver's chats that take no device of this
    /// account, which `total` leaves out: its
    /// `marmot_chats_closed_to_linked_devices` list, less any that already
    /// hold the new device.
    MarmotLinkChatProgress from LinkChatProgressFfi {
        str slot_id_hex,
        copy on_new_device: bool,
        copy total: u32,
        copy remaining: u32,
        copy closed: u32,
    }
}

c_enum! {
    /// Why a chat takes no device of this account.
    MarmotChatClosedToLinkedDevicesReason from ChatClosedToLinkedDevicesReasonFfi {
        /// The chat does not require account-devices. An admin can turn it
        /// on once `activation` no longer names a reason.
        AccountDevicesOff,
        /// The chat names no relays a sibling Welcome can carry.
        ChatRelays,
        /// The chat already holds this account's limit of devices; removing
        /// a device frees one.
        DeviceLimitReached,
    }
}

c_mirror! {
    /// One of this device's chats that takes no device of this account.
    /// `activation` is the `activation` of the chat's
    /// `marmot_account_devices_activation` answer: what an
    /// `ACCOUNT_DEVICES_OFF` chat waits on, `ALREADY_ENABLED` for the others.
    MarmotChatClosedToLinkedDevices from ChatClosedToLinkedDevicesFfi,
    list(MarmotChatClosedToLinkedDevicesList, marmot_chat_closed_to_linked_devices_list_free) {
        str group_id_hex,
        copy reason: MarmotChatClosedToLinkedDevicesReason,
        copy activation: MarmotAccountDevicesActivation,
    }
}

/// Display state for an incoming device link attempt.
#[repr(C)]
pub enum MarmotDeviceLinkAttemptState {
    Pending,
    Linking,
    Linked,
    CannotLink,
    Ended { reason: MarmotDeviceLinkEndReason },
}

impl From<DeviceLinkAttemptStateFfi> for MarmotDeviceLinkAttemptState {
    fn from(value: DeviceLinkAttemptStateFfi) -> Self {
        match value {
            DeviceLinkAttemptStateFfi::Pending => Self::Pending,
            DeviceLinkAttemptStateFfi::Linking => Self::Linking,
            DeviceLinkAttemptStateFfi::Linked => Self::Linked,
            DeviceLinkAttemptStateFfi::CannotLink => Self::CannotLink,
            DeviceLinkAttemptStateFfi::Ended { reason } => Self::Ended {
                reason: reason.into(),
            },
        }
    }
}

impl CFree for MarmotDeviceLinkAttemptState {
    unsafe fn free_in_place(&mut self) {}
}

c_mirror! {
    /// An incoming link request from the published activity view.
    /// `received_at` is when this device read the request, in Unix seconds
    /// by its own clock.
    MarmotDeviceLinkAttempt from DeviceLinkAttemptFfi,
    list(MarmotDeviceLinkAttemptList, marmot_device_link_attempt_list_free) {
        str attempt_id,
        copy received_at: u64,
        rec state: MarmotDeviceLinkAttemptState,
    }
}

c_mirror! {
    /// Linking as this device shows it. `new_device` is NULL unless this
    /// device asked to be linked; `prompts` lists the sign-ins it can link.
    /// `device_group_stalled` says this device can no longer catch up with
    /// its device group: offer `marmot_reset_device_group_for_repair`
    /// followed by fresh pairing.
    MarmotDeviceLinkSnapshot from DeviceLinkSnapshotFfi,
    free marmot_device_link_snapshot_free {
        opt_rec new_device: MarmotNewDeviceLinkState,
        vec prompts/prompts_len: MarmotDeviceLinkPrompt,
        vec moves/moves_len: MarmotDeviceGroupMoveView,
        copy device_group_stalled: bool,
        vec chat_progress/chat_progress_len: MarmotLinkChatProgress,
    }
}

#[cfg(all(test, feature = "alloc-audit"))]
mod tests {
    use super::*;
    use crate::memory::{audit, boxed};
    use marmot_uniffi::conversions::DeviceLinkEndReasonFfi as Reason;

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
}
