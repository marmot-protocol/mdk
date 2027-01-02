//! An account's own devices, its sign-ins and its peers' account keys, as the
//! host reads and changes them. The account worker does the work.

use super::commands::StateRead;
use super::{DeviceSyncCommand, MaintenanceCommand, MarmotAppRuntime, ReadClass};
use crate::AppError;
use crate::client::read_state::ReadState;

impl MarmotAppRuntime {
    /// This account's own devices, from the roster of the device group this
    /// device trusts: this device first, then by when each was linked. Empty
    /// until this device trusts a device group, and while device groups are
    /// off. Refresh on `LinkedDevicesChanged`.
    /// An unreadable roster is `DeviceGroupRefused("roster_unavailable")`.
    pub async fn linked_devices(
        &self,
        account_ref: &str,
    ) -> Result<Vec<crate::LinkedDevice>, AppError> {
        self.accounts
            .read_command(account_ref, ReadClass::R6, StateRead::Local, |respond| {
                DeviceSyncCommand::LinkedDevices { respond }.into()
            })
            .await
    }

    /// The held chats whose history from another of this account's devices
    /// is arriving or has arrived (mdk#2628 4.2d): `Receiving` while a
    /// delivery waits to be imported, with `retrying` once an attempt to
    /// get its bundle failed, then `Imported` with the device it came from and when.
    /// Facts only: an empty history sends nothing, and an expired delivery
    /// leaves nothing. Empty while device groups are off. Refresh on
    /// `ChatHistoryImportsChanged`; a device's name follows
    /// `LinkedDevicesChanged`.
    pub async fn chat_history_imports(
        &self,
        account_ref: &str,
    ) -> Result<Vec<crate::ChatHistoryImport>, AppError> {
        self.accounts
            .read_from_state(
                account_ref,
                ReadClass::R2,
                StateRead::DiagnosedLocal,
                ReadState::chat_history_imports,
                |respond| DeviceSyncCommand::ChatHistoryImports { respond }.into(),
            )
            .await
    }

    /// Whether outbound post-link sender work is currently pending or in
    /// flight on this device: owed sibling Welcomes (`kind:461`) or outbound
    /// chat history deliveries (`history_deliveries_owed`, queued/unresolved
    /// in-flight sends, or Blossom uploads). Host apps that pause maintenance
    /// in the background should keep maintenance resumed while this returns
    /// `true`, even after `LinkChatProgress.remaining` drops to `0`, subject
    /// to a host-side time cap: this value can stay `true` for days while a
    /// relay or Blossom server is unreachable, so hosts must bound how long
    /// they stay awake for it. Always `false` while device groups are off or
    /// no device group is trusted (except while an already-started detached
    /// Blossom upload is still winding down).
    /// Refresh on `PendingPostLinkSenderWorkChanged` (when device groups are
    /// enabled, fires once each time the worker opens or reconnects and on
    /// active/idle transitions; when device groups are disabled, no event is
    /// emitted). Computing the answer reads local state without a network
    /// round-trip, though a cold read before the account's worker is running
    /// reconciles and starts the worker, activating its relay transport.
    pub async fn pending_post_link_sender_work(&self, account_ref: &str) -> Result<bool, AppError> {
        self.accounts
            .read_from_state_where_held(
                account_ref,
                ReadClass::R2,
                StateRead::DiagnosedLocal,
                ReadState::pending_post_link_sender_work,
                |respond| DeviceSyncCommand::PendingPostLinkSenderWork { respond }.into(),
            )
            .await
    }

    /// Whether this device's KeyPackage refresh is overdue because its device
    /// group can't take the announcement that must come first. While it is,
    /// the device keeps its old KeyPackage in its slot, and after 30 days
    /// inviters stop treating it as fresh, so a host warns the user. True
    /// once its publication is a week old with the refresh still held back;
    /// a routine refresh never shows.
    /// Always false until this device trusts a device group, and while device
    /// groups are off. Refresh on `KeyPackageRefreshOverdueChanged`.
    pub async fn key_package_refresh_overdue(&self, account_ref: &str) -> Result<bool, AppError> {
        self.accounts
            .read_command(account_ref, ReadClass::R6, StateRead::Local, |respond| {
                MaintenanceCommand::KeyPackageRefreshOverdue { respond }.into()
            })
            .await
    }

    /// Sign-ins of this account that this device does not recognize, the
    /// earliest to appear first (mdk#2628 3.2). Each is a fresh, valid
    /// KeyPackage in a slot neither this device nor its device group's roster
    /// knows. One that `before_this_device` was signed in before this device
    /// was; ask whether the user still has it. Any other is new; ask whether
    /// it was them. Always empty while device groups are off. Refresh on
    /// `UnrecognizedSignInsChanged`.
    pub async fn unrecognized_sign_ins(
        &self,
        account_ref: &str,
    ) -> Result<Vec<crate::UnrecognizedSignIn>, AppError> {
        self.accounts
            .read_command(account_ref, ReadClass::R6, StateRead::Local, |respond| {
                DeviceSyncCommand::UnrecognizedSignIns { respond }.into()
            })
            .await
    }

    /// Answer the unrecognized sign-in in `slot_id_hex`. `NotNow` keeps it
    /// listed without a prompt; `Reject` records it as not the user's in the
    /// device group's roster, now or once that is possible; `Dismiss` ends a
    /// prompt another device already answered. Linking one is device
    /// pairing's. Refusals are `DeviceGroupRefused` with `sign_in_unknown`,
    /// `sign_in_answered`, `sign_in_answered_elsewhere`, `sign_in_unanswered`
    /// (Dismiss before any device answered), or `roster_unsupported`.
    pub async fn answer_sign_in(
        &self,
        account_ref: &str,
        slot_id_hex: &str,
        response: crate::SignInResponse,
    ) -> Result<(), AppError> {
        self.accounts
            .send_command(account_ref, |respond| {
                DeviceSyncCommand::AnswerSignIn {
                    slot_id_hex: slot_id_hex.to_owned(),
                    response,
                    respond,
                }
                .into()
            })
            .await
    }

    /// Check the account's KeyPackage slots for new sign-ins now, rather than
    /// at the next scheduled check, and return the list after it. A read that
    /// reached no relay is `DeviceGroupRefused("key_packages_unreachable")`.
    pub async fn check_sign_ins(
        &self,
        account_ref: &str,
    ) -> Result<Vec<crate::UnrecognizedSignIn>, AppError> {
        self.accounts
            .send_command(account_ref, |respond| {
                DeviceSyncCommand::CheckSignIns { respond }.into()
            })
            .await
    }

    /// Start this device without the devices its first check found (mdk#2628
    /// 3.7a, "No, start fresh"): every sign-in from before this device is
    /// answered Not now, now and when one is listed later. It rejects nothing
    /// and raises no warning, so one of those devices can still link this
    /// one. Refusals are `DeviceGroupRefused` with `sign_ins_unchecked`
    /// (before the first check), `device_group_exists` (this device trusts a
    /// device group), or `roster_unsupported`.
    pub async fn start_fresh(&self, account_ref: &str) -> Result<(), AppError> {
        self.accounts
            .send_command(account_ref, |respond| {
                DeviceSyncCommand::StartFresh { respond }.into()
            })
            .await
    }

    /// Whether this device started fresh and still has no device group, so
    /// the host can say that only chats it is invited to from now on are
    /// here. Always false while device groups are off.
    /// Refresh on `UnrecognizedSignInsChanged`.
    pub async fn started_fresh(&self, account_ref: &str) -> Result<bool, AppError> {
        self.accounts
            .read_from_state(
                account_ref,
                ReadClass::R2,
                StateRead::DiagnosedLocal,
                ReadState::started_fresh,
                |respond| DeviceSyncCommand::StartedFresh { respond }.into(),
            )
            .await
    }

    /// The account's open compromise warning on this device (mdk#2628 3.7a):
    /// each rejection the user has not seen here, the earliest gathered
    /// first, with its reason and when it was made. Empty when no warning is
    /// open. A rejection means someone holding the account's signing key, or
    /// a session with its remote signer, published where the account's
    /// devices did not; the host writes the wording and never says the
    /// account's devices stopped them. Rejections already in the first
    /// roster this device trusts count as seen. Always empty while device
    /// groups are off. Refresh on `CompromiseWarningChanged`.
    pub async fn compromise_warning(
        &self,
        account_ref: &str,
    ) -> Result<Vec<crate::CompromiseWarningItem>, AppError> {
        self.accounts
            .read_command(account_ref, ReadClass::R6, StateRead::Local, |respond| {
                DeviceSyncCommand::CompromiseWarning { respond }.into()
            })
            .await
    }

    /// Dismiss the compromise warning on this device: everything it gathers
    /// now is seen here, and it stays closed until something new arrives.
    /// Other devices' warnings are unchanged. Refused with
    /// `DeviceGroupRefused("roster_unsupported")` while device groups are off.
    pub async fn dismiss_compromise_warning(&self, account_ref: &str) -> Result<(), AppError> {
        self.accounts
            .send_command(account_ref, |respond| {
                DeviceSyncCommand::DismissCompromiseWarning { respond }.into()
            })
            .await
    }

    /// The peer post-quantum key alerts on this device (mdk#4157), the
    /// earliest first: each peer account seen with another `ML-DSA-44` key
    /// than the one this device pinned for it on first contact, or without a
    /// `0x8011` proof while pinned. It may be a key substitution by someone
    /// holding the peer's `secp256k1` key, or a contact who lost their key
    /// and made a new one; the host asks the user to check with them. While
    /// an invite's group holds such a leaf, `accept_group_invite` is refused
    /// with `PeerPqKeyUnconfirmed`, and a KeyPackage with such a key is not
    /// used to invite. An alert from a Commit stays until its leaf goes or
    /// the user answers. Answers from the account's last published state, so
    /// it waits for no running work and can miss an alert that work raised
    /// but has not published yet. Until the opening account publishes its
    /// first state, it waits for it. Refresh on `PeerPqKeyAlertsChanged`.
    pub async fn peer_pq_key_alerts(
        &self,
        account_ref: &str,
    ) -> Result<Vec<crate::PeerPqKeyAlert>, AppError> {
        self.accounts
            .read_from_state(
                account_ref,
                ReadClass::R6,
                StateRead::DiagnosedLocal,
                ReadState::peer_pq_key_alerts,
                |respond| DeviceSyncCommand::PeerPqKeyAlerts { respond }.into(),
            )
            .await
    }

    /// Accept the key an alert observed for `peer_account_id_hex`: pin
    /// `observed_pq_key_hash_hex`, or for `None` (no `0x8011` seen) forget
    /// the pin until the account shows a key again. Drops the account's
    /// alerts for that key; a held invite can then be accepted.
    pub async fn confirm_peer_pq_key(
        &self,
        account_ref: &str,
        peer_account_id_hex: &str,
        observed_pq_key_hash_hex: Option<&str>,
    ) -> Result<(), AppError> {
        self.accounts
            .send_command(account_ref, |respond| {
                DeviceSyncCommand::ConfirmPeerPqKey {
                    account_id_hex: peer_account_id_hex.to_owned(),
                    observed_pq_key_hash_hex: observed_pq_key_hash_hex.map(str::to_owned),
                    respond,
                }
                .into()
            })
            .await
    }

    /// Hide the alerts for `observed_pq_key_hash_hex` on
    /// `peer_account_id_hex` without accepting the key: the pin stays, so a
    /// held invite stays refused and its KeyPackages stay unused.
    pub async fn dismiss_peer_pq_key_alert(
        &self,
        account_ref: &str,
        peer_account_id_hex: &str,
        observed_pq_key_hash_hex: Option<&str>,
    ) -> Result<(), AppError> {
        self.accounts
            .send_command(account_ref, |respond| {
                DeviceSyncCommand::DismissPeerPqKeyAlert {
                    account_id_hex: peer_account_id_hex.to_owned(),
                    observed_pq_key_hash_hex: observed_pq_key_hash_hex.map(str::to_owned),
                    respond,
                }
                .into()
            })
            .await
    }

    /// Rename one of this account's devices, this one included, by its
    /// `slot_id_hex` from `linked_devices`: one roster commit in the device
    /// group. Any device may rename any device. The label is at most 64
    /// bytes of UTF-8; empty clears it. Refused with
    /// `DeviceGroupRefused`: `roster_unsupported` (device groups are off),
    /// `label_too_long`, `no_device_group`, `unknown_device`,
    /// `roster_unavailable`, or `device_group_busy` while the device group
    /// has an earlier change in flight (retry later). A rename whose commit
    /// loses a fork is made again on a later maintenance pass, unless another
    /// user edit of that device won; refresh on `LinkedDevicesChanged`.
    pub async fn rename_linked_device(
        &self,
        account_ref: &str,
        slot_id_hex: String,
        label: String,
    ) -> Result<(), AppError> {
        self.accounts
            .send_command(account_ref, |respond| {
                DeviceSyncCommand::RenameLinkedDevice {
                    slot_id_hex,
                    label,
                    respond,
                }
                .into()
            })
            .await
    }

    /// Change the supplied settings of any linked device, this one included.
    /// None leaves a setting unchanged; values are read on the account worker.
    /// Add-to-all permits the available linked-device Add flow; disabling it
    /// leaves joined chats alone. History applies to future sibling Adds and
    /// transfers still owed, without retroactive backfill. Keep-while-inactive
    /// prevents automatic inactivity removal, not explicit removal or sign-out.
    /// Earlier lost user edits recover first; retry `device_group_busy` while
    /// one remains unsettled. Other refusals match `rename_linked_device`,
    /// except label validation. Refresh on `LinkedDevicesChanged`.
    pub async fn update_linked_device_settings(
        &self,
        account_ref: &str,
        slot_id_hex: String,
        add_to_all_chats: Option<bool>,
        bring_history: Option<bool>,
        keep_while_inactive: Option<bool>,
    ) -> Result<(), AppError> {
        self.accounts
            .send_command(account_ref, |respond| {
                DeviceSyncCommand::UpdateLinkedDeviceSettings {
                    slot_id_hex,
                    add_to_all_chats,
                    bring_history,
                    keep_while_inactive,
                    respond,
                }
                .into()
            })
            .await
    }

    /// Remove another of this account's devices, by its `slot_id_hex` from
    /// `linked_devices`, from the device group and every chat, and delete its
    /// KeyPackage slot so inviters stop adding it (mdk#2628 item 3.6b). The
    /// decision is recorded at once and carried out as the device group
    /// allows, so a busy device group only delays it; `linked_devices` shows
    /// the device with `removal_pending` until the device group takes it.
    /// Chats that can't take a same-account removal keep the device's leaf;
    /// `removed_device_leftover_chats` counts them. Refused with
    /// `DeviceGroupRefused`: `roster_unsupported` (device groups are off),
    /// `no_device_group`, `unknown_device`, `this_device` (sign out
    /// instead), `device_link_pending` while the device's link may still
    /// fail, or `roster_unavailable`. Refresh on `LinkedDevicesChanged`.
    pub async fn remove_linked_device(
        &self,
        account_ref: &str,
        slot_id_hex: String,
    ) -> Result<(), AppError> {
        self.accounts
            .send_command(account_ref, |respond| {
                DeviceSyncCommand::RemoveLinkedDevice {
                    slot_id_hex,
                    respond,
                }
                .into()
            })
            .await
    }

    /// How many chats this device is in still hold a device this account no
    /// longer has, because the chat doesn't take a same-account removal; a
    /// chat admin can remove it. The device is one this account removed, or
    /// one its device group stopped listing, as after a failed link. Zero
    /// until this device trusts a device group, and while device groups are
    /// off. Read it when showing the device list; it is not evented.
    pub async fn removed_device_leftover_chats(&self, account_ref: &str) -> Result<u32, AppError> {
        self.accounts
            .read_command(account_ref, ReadClass::R6, StateRead::Local, |respond| {
                DeviceSyncCommand::RemovedDeviceLeftoverChats { respond }.into()
            })
            .await
    }

    /// The chats this device is in that can't take any device of this
    /// account, linked or not, each with its reason: they don't require
    /// `marmot.group.account-devices.v1` (`activation` says what turning it
    /// on waits on there), name no relays a sibling Welcome can carry, or
    /// already hold this account's limit of 20 leaves (mdk#2628 item 3.5c,
    /// mdk#3858). Once a link this device approved is made, the new device
    /// is added to this device's other chats when its "add to all my chats"
    /// setting is on, for a week after the link, and its link progress
    /// counts these as `closed`. A chat that can take this account's devices
    /// but whose requirements the new device's KeyPackages don't meet is
    /// passed over and not listed, so an empty list does not mean the new
    /// device reaches every chat. A chat admin can turn the component on;
    /// removing a device frees its leaves.
    /// Empty until this device trusts a device group, and while device groups
    /// are off. Read it when showing the device list; it is not evented.
    pub async fn chats_closed_to_linked_devices(
        &self,
        account_ref: &str,
    ) -> Result<Vec<crate::ChatClosedToLinkedDevices>, AppError> {
        self.accounts
            .read_command(account_ref, ReadClass::R6, StateRead::Local, |respond| {
                DeviceSyncCommand::ChatsClosedToLinkedDevices { respond }.into()
            })
            .await
    }

    /// What a device-group security screen shows: the device group this
    /// device trusts (its ciphersuite, required app components, and the
    /// account post-quantum key each roster device's leaf carries), this
    /// device's own account post-quantum key, and each of its KeyPackage
    /// slots, primary first. Keys are SHA-256 hashes, as peer key alerts
    /// show them; nothing secret is read. `device_group` is `None` until this
    /// device trusts one, and while device groups are off. An
    /// unreadable roster is `DeviceGroupRefused("roster_unavailable")`.
    /// Refresh on `LinkedDevicesChanged`; it is not otherwise evented.
    pub async fn device_security_status(
        &self,
        account_ref: &str,
    ) -> Result<crate::DeviceSecurityStatus, AppError> {
        self.accounts
            .read_command(account_ref, ReadClass::R6, StateRead::Local, |respond| {
                DeviceSyncCommand::DeviceSecurityStatus { respond }.into()
            })
            .await
    }
}
