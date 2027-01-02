//! Linking a new device of this account (mdk#2628 item 3.3b): the code
//! exchange through the account runtime, and joining the device group once
//! both users confirmed.
//!
//! - The new device names its published KeyPackage, shows the seven emoji
//!   once a device already signed in answers, and confirms only after that
//!   device's confirmation verified (D26). It then joins only through a
//!   Welcome into the device group that confirmation named, from the leaf it
//!   named, for a bounded time (D28).
//! - A device already signed in answers a request only after it found and
//!   validated the named KeyPackage, checked that it supports everything the
//!   device group requires, and checked the 20-device cap. Its user's Link
//!   device carries the new device's label and two settings. Once the new
//!   device's confirmation verifies, it creates the device group on a first
//!   link, or adds the device in one commit to the one it trusts (D21). That
//!   commit is the approval, and its Welcome goes out once it is confirmed.
//! - Holding the account key never authenticates a device: only the code
//!   compared on both screens does.
//!
//! Nothing runs while device groups are off
//! ([`crate::MarmotAppConfig::device_groups`]).

use super::AppClient;

mod live;
pub(crate) use live::{DevicePairing, PairingInbox};

/// One emoji of the code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceLinkEmoji {
    pub emoji: String,
    /// Matrix's English description, for screen readers. Users compare the
    /// pictures, not the descriptions, which differ between languages.
    pub description: String,
}

/// The new device's side of a link, as its screen shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NewDeviceLinkState {
    /// Waiting for a device already signed in to answer. Ask the user to
    /// open the app there.
    WaitingForAnswer,
    /// Both screens show `code`. Offer "They match", "They don't match" and
    /// cancel.
    Comparing {
        code: Vec<DeviceLinkEmoji>,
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
        reason: DeviceLinkEndReason,
    },
}

/// Why a device link attempt ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceLinkEndReason {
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
    /// suite linking requires (mdk#4237): ask the user to update the app
    /// there. Only a device that asked with a post-quantum KeyPackage ends
    /// this way. A device that is already up to date says on its own screen
    /// what stops it, such as a device group from before post-quantum linking.
    UpdateOtherDevice,
    /// The sign-in was rejected on one of this account's devices.
    Rejected,
    /// Both users confirmed, but adding or joining failed, or the new device's
    /// first Commit was not observed on the selected branch in time. Cleanup may
    /// still be pending; this reason alone does not establish current membership.
    LinkFailed,
}

/// A new sign-in this device can link, as its prompt shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceLinkPrompt {
    /// Opaque local id for [`DeviceLinkOp::Link`],
    /// [`DeviceLinkOp::ReportPromptMismatch`] and [`DeviceLinkOp::Decline`].
    /// Never a pairing session id.
    pub prompt_id: String,
    /// The sign-in's KeyPackage slot (the Nostr `d`, hex), once its
    /// KeyPackage was found. New sign-ins are keyed by it.
    pub slot_id_hex: Option<String>,
    /// When the request arrived, in Unix seconds.
    pub requested_at: u64,
    pub state: DeviceLinkPromptState,
}

/// Where a prompt stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeviceLinkPromptState {
    /// Checking the sign-in's KeyPackage, or waiting for the code.
    Preparing,
    /// Both screens show `code`. Offer Link device, "They don't match" and Not
    /// now.
    Comparing {
        code: Vec<DeviceLinkEmoji>,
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
    /// what it lacks, and with a `device_group:` prefix what an older
    /// post-quantum device group's rules lack of the link profile (mdk#4292).
    CannotLink {
        missing: Vec<String>,
    },
    /// Linking needs the post-quantum suite and the sign-in's app doesn't
    /// offer it (mdk#4237): ask the user to update the app on the new device.
    UpdateNewDevice,
    /// The sign-in asked to link with a post-quantum suite this device
    /// doesn't support (mdk#4237): ask the user to update the app here.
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
        reason: DeviceLinkEndReason,
    },
}

/// One observed incoming link request, without a comparison code or roster identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceLinkAttempt {
    /// Opaque, local to the account worker's lifetime. Use to deduplicate notices.
    pub attempt_id: String,
    /// When this device read the request, in Unix seconds by its own clock.
    /// The sender's timestamp is not used, so a delayed request still shows
    /// when it arrived here.
    pub received_at: u64,
    pub state: DeviceLinkAttemptState,
}

/// Activity a host can display without participating in the pairing exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceLinkAttemptState {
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
        reason: DeviceLinkEndReason,
    },
}

impl DeviceLinkAttemptState {
    /// The passive state of a prompt showing `state`. Returns `None` for
    /// `AddedElsewhere`: an observer only has slot-level roster evidence and
    /// cannot attribute another device's Add to a specific pairing attempt.
    pub(crate) fn of_prompt(state: &DeviceLinkPromptState) -> Option<Self> {
        match state {
            DeviceLinkPromptState::Preparing
            | DeviceLinkPromptState::Comparing { .. }
            | DeviceLinkPromptState::CompetingRequests
            | DeviceLinkPromptState::RateLimited { .. } => Some(Self::Pending),
            DeviceLinkPromptState::Linking => Some(Self::Linking),
            DeviceLinkPromptState::Linked => Some(Self::Linked),
            DeviceLinkPromptState::AddedElsewhere { .. } => None,
            DeviceLinkPromptState::CannotLink { .. }
            | DeviceLinkPromptState::UpdateNewDevice
            | DeviceLinkPromptState::UpdateThisDevice
            | DeviceLinkPromptState::TooManyDevices => Some(Self::CannotLink),
            DeviceLinkPromptState::Ended { reason } => Some(Self::Ended { reason: *reason }),
        }
    }
}

/// What Link device sets for the new device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceLinkChoices {
    /// The name the user gave the device, at most 64 bytes.
    pub label: String,
    /// Add the device to the chats this account's devices are in.
    pub add_to_all_chats: bool,
    /// Bring those chats' history to it.
    pub bring_history: bool,
}

impl DeviceLinkChoices {
    /// `label`, with both settings on, their default.
    pub fn new(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            add_to_all_chats: true,
            bring_history: true,
        }
    }
}

/// Local progress of an explicitly compared link that moves this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceGroupMoveState {
    WaitingForWelcome,
    Joining,
    Made,
    Failed,
}

/// A previously linked sibling to recognize privately, never an Add target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceGroupMoveSibling {
    pub slot_id_hex: String,
    pub label: String,
    /// Suppress the unrecognized-sign-in question until this sibling joins
    /// the current destination or the user dismisses this guidance.
    pub question_suppressed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceGroupMoveView {
    /// Opaque local handle; no MLS or routing id.
    pub move_id: String,
    pub state: DeviceGroupMoveState,
    pub old_siblings: Vec<DeviceGroupMoveSibling>,
    /// Destination device entries override a captured old rejection.
    pub overridden_rejection_slots: Vec<String>,
}

/// Progress of one approved link. On the new device, remaining counts
/// expected chats it has yet to join. On its approver it counts missing Adds.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct LinkChatProgress {
    /// The newly linked device's slot, including on that device itself.
    pub slot_id_hex: String,
    pub on_new_device: bool,
    pub total: u32,
    pub remaining: u32,
    /// How many of the approver's chats take no device of this account, so
    /// the link leaves them out of `total`: the approver's
    /// [`ChatClosedToLinkedDevices`] list, less any that already hold this
    /// device, counted when it sent the inventory (mdk#3858).
    pub closed: u32,
}

/// One of this device's chats that takes no device of this account, linked
/// or not (mdk#3858).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct ChatClosedToLinkedDevices {
    pub group_id_hex: String,
    pub reason: ChatClosedToLinkedDevicesReason,
    /// The chat's reason for whether account-devices can be turned on now,
    /// the `activation` of [`crate::AppClient::account_devices_activation`]:
    /// what an `AccountDevicesOff` chat waits on, `AlreadyEnabled` for the
    /// others.
    pub activation: crate::AppAccountDevicesActivation,
}

/// Why a chat takes no device of this account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChatClosedToLinkedDevicesReason {
    /// The chat does not require `marmot.group.account-devices.v1`. An admin
    /// can turn it on once `activation` no longer names a reason.
    AccountDevicesOff,
    /// The chat names no relays a sibling Welcome can carry.
    ChatRelays,
    /// The chat already holds this account's limit of leaves; removing a
    /// device frees one.
    DeviceLimitReached,
}

/// Linking as this device shows it: its own new-device session, if any, and
/// the prompts for sign-ins it can link.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceLinkSnapshot {
    pub new_device: Option<NewDeviceLinkState>,
    pub prompts: Vec<DeviceLinkPrompt>,
    pub moves: Vec<DeviceGroupMoveView>,
    /// This device can no longer catch up with its device group: automatic
    /// recovery gave up on a Commit it missed, or its copy is unrecoverable
    /// and no automatic rejoin is underway. It cannot see or clear an
    /// `inactive` mark, and its siblings remove it 90 days after they last
    /// heard from it. Offer [`DeviceLinkOp::ResetForRepair`] followed by
    /// fresh pairing.
    pub device_group_stalled: bool,
    /// Current, approver-scoped inventories. An absent entry means unavailable.
    pub chat_progress: Vec<LinkChatProgress>,
}

impl DeviceLinkSnapshot {
    /// The prompt for the sign-in in `slot_id_hex`, if one is listed.
    pub fn prompt_for_slot(&self, slot_id_hex: &str) -> Option<&DeviceLinkPrompt> {
        self.prompts
            .iter()
            .rev()
            .find(|prompt| prompt.slot_id_hex.as_deref() == Some(slot_id_hex))
    }
}

/// What the user asked of linking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeviceLinkOp {
    /// Ask another device to link this one. With an existing trusted device
    /// group this begins a move; trust changes only after the new own Commit.
    Start,
    /// Explicitly discard this device's quiet trusted device-group copy
    /// before fresh code pairing. Ordinary chat data and identity survive.
    ResetForRepair,
    /// On the new device: "They match".
    ConfirmMatch,
    /// On the new device: "They don't match". Both devices then show
    /// [`DeviceLinkEndReason::CodesDiffer`].
    ReportMismatch,
    /// On the new device: cancel.
    Cancel,
    /// On a device already signed in: Link device.
    Link {
        prompt_id: String,
        choices: DeviceLinkChoices,
    },
    /// On a device already signed in: "They don't match". Its prompt stays
    /// and shows the same reason as the new device.
    ReportPromptMismatch { prompt_id: String },
    /// On a device already signed in: Not now. The sign-in stays listed
    /// with the unrecognized ones.
    Decline { prompt_id: String },
    /// Dismiss one old-sibling recognition hint after a made move.
    DismissMoveSibling {
        move_id: String,
        slot_id_hex: String,
    },
    /// Change nothing.
    Read,
}

impl AppClient {
    /// Apply `op` and return linking as this device now shows it.
    #[cfg(all(test, feature = "test-policy-overrides"))]
    pub(crate) async fn device_link(
        &mut self,
        op: DeviceLinkOp,
    ) -> Result<DeviceLinkSnapshot, crate::AppError> {
        self.device_link_live(op, None).await
    }

    #[cfg(all(test, feature = "test-policy-overrides"))]
    pub(crate) async fn drive_device_pairing(&mut self) {
        self.drive_device_pairing_with_notifications(None).await;
    }

    /// Move linking on: read the pairing messages the Welcome peeler split
    /// off, send what is owed, run the timers, retry KeyPackage checks,
    /// decide the links this device made, and nudge this device's first
    /// commit in a device group it joined. The worker calls it after each
    /// delivery and on its scheduled `DevicePairing` job.
    pub(crate) async fn drive_device_pairing_with_notifications(
        &mut self,
        publish_before_outbox: Option<&mut (dyn FnMut(&mut Self) + Send)>,
    ) {
        // A device signing out sends only what its sign-out has left
        // (mdk#2628 D67).
        if !self.signing_out() {
            self.drive_device_pairing_live(self.wall_now_seconds(), publish_before_outbox)
                .await;
        }
    }

    /// Raise `DeviceLinkChanged` when a maintenance pass changed linking as
    /// hosts read it. Never while device groups are off or this device signs
    /// out.
    pub(crate) fn note_device_link_progress(&mut self) {
        if self.app.device_groups_enabled() && !self.signing_out() && !self.device_unlinked {
            self.note_device_link_view();
        }
    }

    /// Note at once that a batch the engine applied removed this device
    /// from its device group, whichever ingest applied it, so that an
    /// unlinked device stops before the ingest's caller sends anything more
    /// (D67). Its copy is forgotten at the next follow. Never while device
    /// groups are off.
    pub(crate) fn note_device_group_removal(
        &mut self,
        effects: &marmot_session::AccountDeviceEffects,
    ) {
        if self.app.device_groups_enabled()
            && !self.device_unlinked
            && effects.events.iter().any(|event| {
                matches!(
                    event,
                    cgka_traits::engine::GroupEvent::LocalGroupCopyTerminated { .. }
                )
            })
            && let Err(error) = self.note_device_group_removal_live()
        {
            tracing::warn!(
                target: "marmot_app::client::device_pairing",
                method = "note_device_group_removal",
                error_kind = error.privacy_safe_kind(),
                "could not note this device's removal from its device group; retrying"
            );
        }
    }

    /// Note, as a client opens, a removal from the device group that an
    /// earlier run applied but ended before noting, so the client is stopped
    /// before it sends anything (D67). Never while device groups are off.
    pub(crate) fn note_stored_device_group_removal(&mut self) {
        if self.app.device_groups_enabled()
            && let Err(error) = self.note_device_group_removal_live()
        {
            tracing::warn!(
                target: "marmot_app::client::device_pairing",
                method = "note_stored_device_group_removal",
                error_kind = error.privacy_safe_kind(),
                "could not note this device's removal from its device group; retrying"
            );
        }
    }

    /// Notice that this device's device group removed it, without moving
    /// linking on: forget the copy and, when its link was made, mark the
    /// account unlinked (D67). The worker calls it before and after its
    /// startup catch-up, so a removal found then stops the account before
    /// anything goes out, and as it stops an unlinked account. Never while
    /// device groups are off.
    pub(crate) async fn follow_device_group_removal(&mut self) {
        if self.app.device_groups_enabled()
            && let Err(error) = self.follow_device_group_removal_live().await
        {
            tracing::warn!(
                target: "marmot_app::client::device_pairing",
                method = "follow_device_group_removal",
                error_kind = error.privacy_safe_kind(),
                "could not follow this device's removal from its device group; retrying"
            );
        }
    }

    /// Whether to announce `DeviceLinkChanged`, clearing the flag. Never
    /// while device groups are off.
    pub(crate) fn take_device_link_changed(&mut self) -> bool {
        std::mem::take(&mut self.device_link_changed) && self.app.device_groups_enabled()
    }

    /// Whether to announce `DeviceLinkActivityChanged`, clearing the flag.
    /// Never while device groups are off.
    pub(crate) fn take_device_link_activity_changed(&mut self) -> bool {
        std::mem::take(&mut self.device_link_activity_changed) && self.app.device_groups_enabled()
    }
}
