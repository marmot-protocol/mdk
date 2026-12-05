//! Linking a new device of this account, as each device's screen shows it.

use marmot_app::{
    ChatClosedToLinkedDevices, ChatClosedToLinkedDevicesReason, DeviceGroupMoveSibling,
    DeviceGroupMoveState, DeviceGroupMoveView, DeviceLinkAttempt, DeviceLinkAttemptState,
    DeviceLinkEmoji, DeviceLinkEndReason, DeviceLinkPrompt, DeviceLinkPromptState,
    DeviceLinkSnapshot, LinkChatProgress, NewDeviceLinkState,
};

use crate::conversions::AccountDevicesActivationFfi;

/// One emoji of the code.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct DeviceLinkEmojiFfi {
    pub emoji: String,
    /// The emoji's English description, for screen readers. Users compare
    /// the pictures, not the descriptions.
    pub description: String,
}

impl From<DeviceLinkEmoji> for DeviceLinkEmojiFfi {
    fn from(value: DeviceLinkEmoji) -> Self {
        Self {
            emoji: value.emoji,
            description: value.description,
        }
    }
}

/// Why a device link attempt ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum DeviceLinkEndReasonFfi {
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
    /// The device that answered can't add this device with the post-quantum
    /// suite linking requires: ask the user to update the app there. Only a
    /// device that asked with a post-quantum KeyPackage ends this way. A
    /// device that is already up to date says on its own screen what stops
    /// it, such as a device group from before post-quantum linking.
    UpdateOtherDevice,
    /// The sign-in was rejected on one of this account's devices.
    Rejected,
    /// Both users confirmed, but adding or joining failed, or the new device's
    /// first Commit was not observed on the selected branch in time. Cleanup may
    /// still be pending; this reason alone does not establish current membership.
    LinkFailed,
}

impl From<DeviceLinkEndReason> for DeviceLinkEndReasonFfi {
    fn from(value: DeviceLinkEndReason) -> Self {
        match value {
            DeviceLinkEndReason::Cancelled => Self::Cancelled,
            DeviceLinkEndReason::CancelledElsewhere => Self::CancelledElsewhere,
            DeviceLinkEndReason::CodesDiffer => Self::CodesDiffer,
            DeviceLinkEndReason::VerificationFailed => Self::VerificationFailed,
            DeviceLinkEndReason::TimedOut => Self::TimedOut,
            DeviceLinkEndReason::AnsweredElsewhere => Self::AnsweredElsewhere,
            DeviceLinkEndReason::CannotLink => Self::CannotLink,
            DeviceLinkEndReason::UpdateOtherDevice => Self::UpdateOtherDevice,
            DeviceLinkEndReason::Rejected => Self::Rejected,
            DeviceLinkEndReason::LinkFailed => Self::LinkFailed,
        }
    }
}

/// The new device's side of a link, as its screen shows it.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum NewDeviceLinkStateFfi {
    /// Waiting for a device already signed in to answer. Ask the user to
    /// open the app there.
    WaitingForAnswer,
    /// Both screens show `code`. Offer "They match" and cancel.
    Comparing {
        code: Vec<DeviceLinkEmojiFfi>,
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
        reason: DeviceLinkEndReasonFfi,
    },
}

impl From<NewDeviceLinkState> for NewDeviceLinkStateFfi {
    fn from(value: NewDeviceLinkState) -> Self {
        match value {
            NewDeviceLinkState::WaitingForAnswer => Self::WaitingForAnswer,
            NewDeviceLinkState::Comparing { code } => Self::Comparing {
                code: code.into_iter().map(Into::into).collect(),
            },
            NewDeviceLinkState::WaitingForOtherDevice => Self::WaitingForOtherDevice,
            NewDeviceLinkState::Joining => Self::Joining,
            NewDeviceLinkState::Linked => Self::Linked,
            NewDeviceLinkState::Ended { reason } => Self::Ended {
                reason: reason.into(),
            },
        }
    }
}

/// Where a prompt on a device already signed in stands.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum DeviceLinkPromptStateFfi {
    /// Checking the sign-in's KeyPackage, or waiting for the code.
    Preparing,
    /// Both screens show `code`. Offer Link device and Not now.
    Comparing {
        code: Vec<DeviceLinkEmojiFfi>,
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
        missing: Vec<String>,
    },
    /// Linking needs the post-quantum suite and the sign-in's app doesn't
    /// offer it: ask the user to update the app on the new device.
    UpdateNewDevice,
    /// The sign-in asked to link with a post-quantum suite this device
    /// doesn't support: ask the user to update the app here.
    UpdateThisDevice,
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
        device_label: String,
        added_by_label: String,
    },
    Ended {
        reason: DeviceLinkEndReasonFfi,
    },
}

impl From<DeviceLinkPromptState> for DeviceLinkPromptStateFfi {
    fn from(value: DeviceLinkPromptState) -> Self {
        match value {
            DeviceLinkPromptState::Preparing => Self::Preparing,
            DeviceLinkPromptState::Comparing { code } => Self::Comparing {
                code: code.into_iter().map(Into::into).collect(),
            },
            DeviceLinkPromptState::CompetingRequests => Self::CompetingRequests,
            DeviceLinkPromptState::RateLimited { retry_at } => Self::RateLimited { retry_at },
            DeviceLinkPromptState::CannotLink { missing } => Self::CannotLink { missing },
            DeviceLinkPromptState::UpdateNewDevice => Self::UpdateNewDevice,
            DeviceLinkPromptState::UpdateThisDevice => Self::UpdateThisDevice,
            DeviceLinkPromptState::TooManyDevices => Self::TooManyDevices,
            DeviceLinkPromptState::Linking => Self::Linking,
            DeviceLinkPromptState::Linked => Self::Linked,
            DeviceLinkPromptState::AddedElsewhere {
                device_label,
                added_by_label,
            } => Self::AddedElsewhere {
                device_label,
                added_by_label,
            },
            DeviceLinkPromptState::Ended { reason } => Self::Ended {
                reason: reason.into(),
            },
        }
    }
}

/// A new sign-in this device can link, as its prompt shows it.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct DeviceLinkPromptFfi {
    /// Opaque local id that `link_device` and `decline_device_link` take.
    pub prompt_id: String,
    /// The sign-in's KeyPackage slot, 64 lowercase hex characters, once its
    /// KeyPackage was found.
    pub slot_id_hex: Option<String>,
    /// When the request arrived, in Unix seconds.
    pub requested_at: u64,
    pub state: DeviceLinkPromptStateFfi,
}

impl From<DeviceLinkPrompt> for DeviceLinkPromptFfi {
    fn from(value: DeviceLinkPrompt) -> Self {
        Self {
            prompt_id: value.prompt_id,
            slot_id_hex: value.slot_id_hex,
            requested_at: value.requested_at,
            state: value.state.into(),
        }
    }
}

/// Activity of one incoming request. It contains no pairing code.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct DeviceLinkAttemptFfi {
    /// Opaque id scoped to the account worker's lifetime.
    pub attempt_id: String,
    /// When this device read the request, in Unix seconds by its own clock.
    pub received_at: u64,
    pub state: DeviceLinkAttemptStateFfi,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum DeviceLinkAttemptStateFfi {
    /// Waiting for the code comparison or the user's choice.
    Pending,
    /// This device chose to link it, but the new device has not yet joined
    /// and made its first change in the device group. The link can still fail.
    Linking,
    /// This device linked it, and the new device joined the device group and
    /// made its first change there.
    Linked,
    /// The new device can't join, one device's app must update first, or the
    /// account has no free device slot.
    CannotLink,
    Ended {
        reason: DeviceLinkEndReasonFfi,
    },
}

impl From<DeviceLinkAttempt> for DeviceLinkAttemptFfi {
    fn from(value: DeviceLinkAttempt) -> Self {
        let state = match value.state {
            DeviceLinkAttemptState::Pending => DeviceLinkAttemptStateFfi::Pending,
            DeviceLinkAttemptState::Linking => DeviceLinkAttemptStateFfi::Linking,
            DeviceLinkAttemptState::Linked => DeviceLinkAttemptStateFfi::Linked,
            DeviceLinkAttemptState::CannotLink => DeviceLinkAttemptStateFfi::CannotLink,
            DeviceLinkAttemptState::Ended { reason } => DeviceLinkAttemptStateFfi::Ended {
                reason: reason.into(),
            },
        };
        Self {
            attempt_id: value.attempt_id,
            received_at: value.received_at,
            state,
        }
    }
}

/// Local move progress. Welcome admission alone is Joining, not Made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum DeviceGroupMoveStateFfi {
    WaitingForWelcome,
    Joining,
    Made,
    Failed,
}

impl From<DeviceGroupMoveState> for DeviceGroupMoveStateFfi {
    fn from(value: DeviceGroupMoveState) -> Self {
        match value {
            DeviceGroupMoveState::WaitingForWelcome => Self::WaitingForWelcome,
            DeviceGroupMoveState::Joining => Self::Joining,
            DeviceGroupMoveState::Made => Self::Made,
            DeviceGroupMoveState::Failed => Self::Failed,
        }
    }
}

/// Previously linked sibling guidance, never authority to Add or trust it.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct DeviceGroupMoveSiblingFfi {
    pub slot_id_hex: String,
    pub label: String,
    pub question_suppressed: bool,
}

impl From<DeviceGroupMoveSibling> for DeviceGroupMoveSiblingFfi {
    fn from(value: DeviceGroupMoveSibling) -> Self {
        Self {
            slot_id_hex: value.slot_id_hex,
            label: value.label,
            question_suppressed: value.question_suppressed,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct DeviceGroupMoveViewFfi {
    pub move_id: String,
    pub state: DeviceGroupMoveStateFfi,
    pub old_siblings: Vec<DeviceGroupMoveSiblingFfi>,
    pub overridden_rejection_slots: Vec<String>,
}

impl From<DeviceGroupMoveView> for DeviceGroupMoveViewFfi {
    fn from(value: DeviceGroupMoveView) -> Self {
        Self {
            move_id: value.move_id,
            state: value.state.into(),
            old_siblings: value.old_siblings.into_iter().map(Into::into).collect(),
            overridden_rejection_slots: value.overridden_rejection_slots,
        }
    }
}

/// Eligible chats on the approving device. On the new device, remaining counts
/// chats still to join. On the approver it counts Adds still owed. `closed`
/// counts the approver's chats that take no device of this account, which
/// `total` leaves out: its `chats_closed_to_linked_devices` list, less any
/// that already hold the new device.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct LinkChatProgressFfi {
    pub slot_id_hex: String,
    pub on_new_device: bool,
    pub total: u32,
    pub remaining: u32,
    #[uniffi(default = 0)]
    pub closed: u32,
}

impl From<LinkChatProgress> for LinkChatProgressFfi {
    fn from(value: LinkChatProgress) -> Self {
        Self {
            slot_id_hex: value.slot_id_hex,
            on_new_device: value.on_new_device,
            total: value.total,
            remaining: value.remaining,
            closed: value.closed,
        }
    }
}

/// Why a chat takes no device of this account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum ChatClosedToLinkedDevicesReasonFfi {
    /// The chat does not require account-devices. An admin can turn it on
    /// once `activation` no longer names a reason.
    AccountDevicesOff,
    /// The chat names no relays a sibling Welcome can carry.
    ChatRelays,
    /// The chat already holds this account's limit of devices; removing a
    /// device frees one.
    DeviceLimitReached,
}

impl From<ChatClosedToLinkedDevicesReason> for ChatClosedToLinkedDevicesReasonFfi {
    fn from(value: ChatClosedToLinkedDevicesReason) -> Self {
        match value {
            ChatClosedToLinkedDevicesReason::AccountDevicesOff => Self::AccountDevicesOff,
            ChatClosedToLinkedDevicesReason::ChatRelays => Self::ChatRelays,
            ChatClosedToLinkedDevicesReason::DeviceLimitReached => Self::DeviceLimitReached,
        }
    }
}

/// One of this device's chats that takes no device of this account.
/// `activation` is the `activation` of the chat's `account_devices_activation`
/// answer: what an `AccountDevicesOff` chat waits on, `AlreadyEnabled` for the
/// others.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct ChatClosedToLinkedDevicesFfi {
    pub group_id_hex: String,
    pub reason: ChatClosedToLinkedDevicesReasonFfi,
    pub activation: AccountDevicesActivationFfi,
}

impl From<ChatClosedToLinkedDevices> for ChatClosedToLinkedDevicesFfi {
    fn from(value: ChatClosedToLinkedDevices) -> Self {
        Self {
            group_id_hex: value.group_id_hex,
            reason: value.reason.into(),
            activation: value.activation.into(),
        }
    }
}

/// Linking as this device shows it: its own new-device link, if any, and
/// the prompts for sign-ins it can link.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct DeviceLinkSnapshotFfi {
    pub new_device: Option<NewDeviceLinkStateFfi>,
    pub prompts: Vec<DeviceLinkPromptFfi>,
    pub moves: Vec<DeviceGroupMoveViewFfi>,
    /// This device can no longer catch up with its device group; offer
    /// `reset_device_group_for_repair` followed by fresh pairing.
    #[uniffi(default = false)]
    pub device_group_stalled: bool,
    #[uniffi(default = [])]
    pub chat_progress: Vec<LinkChatProgressFfi>,
}

impl From<DeviceLinkSnapshot> for DeviceLinkSnapshotFfi {
    fn from(value: DeviceLinkSnapshot) -> Self {
        Self {
            new_device: value.new_device.map(Into::into),
            prompts: value.prompts.into_iter().map(Into::into).collect(),
            moves: value.moves.into_iter().map(Into::into).collect(),
            device_group_stalled: value.device_group_stalled,
            chat_progress: value.chat_progress.into_iter().map(Into::into).collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_terminal_reasons_preserve_both_host_views() {
        for (native, expected) in [
            (
                DeviceLinkEndReason::Cancelled,
                DeviceLinkEndReasonFfi::Cancelled,
            ),
            (
                DeviceLinkEndReason::CancelledElsewhere,
                DeviceLinkEndReasonFfi::CancelledElsewhere,
            ),
            (
                DeviceLinkEndReason::CodesDiffer,
                DeviceLinkEndReasonFfi::CodesDiffer,
            ),
            (
                DeviceLinkEndReason::VerificationFailed,
                DeviceLinkEndReasonFfi::VerificationFailed,
            ),
            (
                DeviceLinkEndReason::TimedOut,
                DeviceLinkEndReasonFfi::TimedOut,
            ),
            (
                DeviceLinkEndReason::AnsweredElsewhere,
                DeviceLinkEndReasonFfi::AnsweredElsewhere,
            ),
            (
                DeviceLinkEndReason::CannotLink,
                DeviceLinkEndReasonFfi::CannotLink,
            ),
            (
                DeviceLinkEndReason::UpdateOtherDevice,
                DeviceLinkEndReasonFfi::UpdateOtherDevice,
            ),
            (
                DeviceLinkEndReason::Rejected,
                DeviceLinkEndReasonFfi::Rejected,
            ),
            (
                DeviceLinkEndReason::LinkFailed,
                DeviceLinkEndReasonFfi::LinkFailed,
            ),
        ] {
            assert_eq!(
                NewDeviceLinkStateFfi::from(NewDeviceLinkState::Ended { reason: native }),
                NewDeviceLinkStateFfi::Ended { reason: expected }
            );
            assert_eq!(
                DeviceLinkPromptStateFfi::from(DeviceLinkPromptState::Ended { reason: native }),
                DeviceLinkPromptStateFfi::Ended { reason: expected }
            );
        }
    }

    #[test]
    fn pairing_progress_states_remain_distinct() {
        for (native, expected) in [
            (
                NewDeviceLinkState::WaitingForAnswer,
                NewDeviceLinkStateFfi::WaitingForAnswer,
            ),
            (
                NewDeviceLinkState::WaitingForOtherDevice,
                NewDeviceLinkStateFfi::WaitingForOtherDevice,
            ),
            (NewDeviceLinkState::Joining, NewDeviceLinkStateFfi::Joining),
            (NewDeviceLinkState::Linked, NewDeviceLinkStateFfi::Linked),
        ] {
            assert_eq!(NewDeviceLinkStateFfi::from(native), expected);
        }
        for (native, expected) in [
            (
                DeviceLinkPromptState::Preparing,
                DeviceLinkPromptStateFfi::Preparing,
            ),
            (
                DeviceLinkPromptState::CompetingRequests,
                DeviceLinkPromptStateFfi::CompetingRequests,
            ),
            (
                DeviceLinkPromptState::UpdateNewDevice,
                DeviceLinkPromptStateFfi::UpdateNewDevice,
            ),
            (
                DeviceLinkPromptState::UpdateThisDevice,
                DeviceLinkPromptStateFfi::UpdateThisDevice,
            ),
            (
                DeviceLinkPromptState::TooManyDevices,
                DeviceLinkPromptStateFfi::TooManyDevices,
            ),
            (
                DeviceLinkPromptState::Linking,
                DeviceLinkPromptStateFfi::Linking,
            ),
            (
                DeviceLinkPromptState::Linked,
                DeviceLinkPromptStateFfi::Linked,
            ),
        ] {
            assert_eq!(DeviceLinkPromptStateFfi::from(native), expected);
        }
    }

    fn code() -> Vec<DeviceLinkEmoji> {
        // Seven standard SAS symbols exercise order and screen-reader labels.
        [
            ("🐶", "Dog"),
            ("🐱", "Cat"),
            ("🦁", "Lion"),
            ("🐎", "Horse"),
            ("🦄", "Unicorn"),
            ("🐷", "Pig"),
            ("🐘", "Elephant"),
        ]
        .into_iter()
        .map(|(emoji, description)| DeviceLinkEmoji {
            emoji: emoji.into(),
            description: description.into(),
        })
        .collect()
    }

    #[test]
    fn pairing_prompt_payloads_preserve_codes_order_and_context() {
        let NewDeviceLinkStateFfi::Comparing { code: new_code } =
            NewDeviceLinkStateFfi::from(NewDeviceLinkState::Comparing { code: code() })
        else {
            panic!("expected comparison on the new device")
        };
        let DeviceLinkPromptStateFfi::Comparing { code: prompt_code } =
            DeviceLinkPromptStateFfi::from(DeviceLinkPromptState::Comparing { code: code() })
        else {
            panic!("expected comparison on the answering device")
        };
        for projected in [new_code, prompt_code] {
            assert_eq!(
                projected
                    .iter()
                    .map(|item| (item.emoji.as_str(), item.description.as_str()))
                    .collect::<Vec<_>>(),
                [
                    ("🐶", "Dog"),
                    ("🐱", "Cat"),
                    ("🦁", "Lion"),
                    ("🐎", "Horse"),
                    ("🦄", "Unicorn"),
                    ("🐷", "Pig"),
                    ("🐘", "Elephant")
                ]
            );
        }
        assert_eq!(
            DeviceLinkPromptStateFfi::from(DeviceLinkPromptState::RateLimited { retry_at: 135 }),
            DeviceLinkPromptStateFfi::RateLimited { retry_at: 135 }
        );
        assert_eq!(
            DeviceLinkPromptStateFfi::from(DeviceLinkPromptState::CannotLink {
                missing: vec!["app_component:0x8004".into(), "app_component:0x800e".into()]
            }),
            DeviceLinkPromptStateFfi::CannotLink {
                missing: vec!["app_component:0x8004".into(), "app_component:0x800e".into()]
            }
        );
        assert_eq!(
            DeviceLinkPromptStateFfi::from(DeviceLinkPromptState::AddedElsewhere {
                device_label: "Tablet".into(),
                added_by_label: "Laptop".into()
            }),
            DeviceLinkPromptStateFfi::AddedElsewhere {
                device_label: "Tablet".into(),
                added_by_label: "Laptop".into()
            }
        );
    }

    #[test]
    fn device_group_move_stages_keep_admission_and_completion_distinct() {
        for (native, expected) in [
            (
                DeviceGroupMoveState::WaitingForWelcome,
                DeviceGroupMoveStateFfi::WaitingForWelcome,
            ),
            (
                DeviceGroupMoveState::Joining,
                DeviceGroupMoveStateFfi::Joining,
            ),
            (DeviceGroupMoveState::Made, DeviceGroupMoveStateFfi::Made),
            (
                DeviceGroupMoveState::Failed,
                DeviceGroupMoveStateFfi::Failed,
            ),
        ] {
            assert_eq!(DeviceGroupMoveStateFfi::from(native), expected);
        }
    }
}
