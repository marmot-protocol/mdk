//! The account's device group (mdk#2628 item 3.1): a hidden group holding
//! only this account's devices, with their roster
//! (`marmot.account.device-roster.v1`) as group state.
//!
//! - A device group is never a chat. It stays out of the chat list and every
//!   projection, while its transport routes stay live so its commits arrive.
//!   A group is one when the engine says it requires the roster, or when
//!   `device_groups` records it.
//! - This device trusts one only if it created it or joined it through the
//!   Welcome a confirmed link named. Requiring the roster never makes a group
//!   trusted, and holding the account key never authenticates a device.
//! - The engine decides which Welcome that is, before it joins (D28, D30).
//!   The new device records the link's expectation (the group, the signature
//!   key of the existing device's leaf, the end of the wait) before it sends
//!   its own confirmation, and the engine joins a device group only through
//!   the Welcome that matches it. The app never judges a joined group's
//!   Welcome after the fact.
//! - The founding Add may hold this account's own device only through the
//!   exact `KeyPackageRef` a confirmed link names (D14, D21).
//! - While this device trusts one, it names each KeyPackage in its own roster
//!   entry before that KeyPackage reaches its slot (3.4). The runtime holds
//!   publication until the roster does; this module tells it which group.
//! - Siblings hand each other private KeyPackages inside the group
//!   (`private_key_packages.rs`, 3.4b). Messages between this account's
//!   devices there share one send, one dispatch by kind and one sender read
//!   (`device_group/messages.rs`).
//!
//! - While this device trusts one, it tags its KeyPackages and leaves from
//!   its roster (3.1d). The founder's own entry carries its tag signature key
//!   from the start; a device that joins sets its own on its next maintenance
//!   pass.
//!
//! - The host reads the roster only as [`LinkedDevice`]s, this account's own
//!   devices, from the device group this device trusts. The group's own events
//!   never reach the host; `LinkedDevicesChanged` stands in for them.
//! - The host changes a device entry only by renaming a device (3.6, in
//!   `device_renames.rs`), through the runtime's roster write path, the one
//!   slot announcements use. Each announcement also writes this device's
//!   client and platform from the app's config into its own entry. Rejected
//!   sign-ins (3.2) are written as rejected slots, never device entries,
//!   through the runtime's rejected-slot write (`reject_device_slots`). The
//!   app writes the roster itself only in a commit that also removes a
//!   device's leaf (`unlink_device_from_group`): undoing a failed link, or
//!   removing a device (3.6b, in `device_removal.rs`).
//!
//! A confirmed link comes from device pairing (`device_pairing`). The
//! test-policy hooks still supply one directly, for tests.

mod messages;

pub(crate) use messages::{Exchange, KIND_DEVICE_HEARTBEAT, is_device_group_kind};

use cgka_traits::app_components::{
    ACCOUNT_DEVICES_COMPONENT_ID, ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID, AppComponentData,
    AppComponentSet, DEVICE_ROSTER_COMPONENT_ID, DEVICE_ROSTER_TEXT_MAX_LEN, DeviceEntryV1,
    DeviceRosterOperationV1, DeviceRosterUpdateV1, DeviceRosterV1, DeviceSettingsV1, DeviceSlotId,
    DeviceStatusV1, NOSTR_ROUTING_COMPONENT_ID, decode_device_roster_v1,
    encode_device_roster_update_v1, encode_device_roster_v1, encode_nostr_routing_v1,
};
use cgka_traits::engine::{CreateGroupRequest, SendIntent};
use cgka_traits::storage::{
    DeviceGroupWelcomeExpectation, DeviceGroupWelcomeStorage as _, GroupStorage as _,
    MaintenanceStorage as _, StorageError,
};
use cgka_traits::{
    EpochId, Group, GroupCapabilities, GroupId, KeyPackage, Timestamp, TransportGroupSubscription,
};
use marmot_session::DeviceSelfReport;
use rand::RngCore as _;
use rand::rngs::OsRng;
use std::collections::BTreeMap;
use storage_sqlite::{DeviceActivityRecord, DeviceGroupRecord, DeviceGroupTrust};

use super::device_heartbeats::sibling_inactive;
use super::device_pairing::DeviceLinkChoices;
use super::device_renames::fresh_rename_id;
use super::{AppClient, UnpublishedWelcomeDelivery, UnpublishedWelcomeKind, group_is_terminal};
use crate::{AppError, unix_now_seconds};

/// A link both devices confirmed, as device pairing produces it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmedDeviceLink {
    /// The new device's published KeyPackage event.
    pub key_package_event_id_hex: String,
    /// That KeyPackage's `KeyPackageRef`, covered by the new device's
    /// confirmation.
    pub key_package_ref_hex: String,
    /// The device group, covered by the existing device's confirmation. On a
    /// first link the existing device chooses it before the group exists.
    pub device_group_id: GroupId,
    /// The MLS signature key of the existing device's leaf in that group,
    /// covered by the same confirmation: the only sender whose Welcome into
    /// it the new device joins (D28).
    pub welcome_sender_key: Vec<u8>,
}

/// How long the new device waits for its Welcome after it records a
/// confirmed link, in seconds: the pairing session's lifetime (D27). The
/// engine joins no Welcome under the link after it.
pub(crate) const WELCOME_WAIT_SECS: u64 = 600;

/// How long, in seconds after its roster entry's `linked_at`, a device this
/// device linked has to make its first commit in the device group before the
/// link fails and this device removes it (D40). It outlasts the new
/// device's Welcome wait, the epoch-gap holds and a short suspend.
pub(crate) const LINK_DEADLINE_SECS: u64 = 3_600;
const _: () = assert!(LINK_DEADLINE_SECS > WELCOME_WAIT_SECS);

/// One of this account's devices, as the roster of the device group this
/// device trusts lists it. Every entry is this account's own device: the
/// engine refuses a device group that holds another account's leaf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkedDevice {
    /// The device's KeyPackage slot (the Nostr `d`), 64 lowercase hex
    /// characters. Actions on the device name it by this.
    pub slot_id_hex: String,
    /// Whether this is the calling device.
    pub is_this_device: bool,
    /// The name the user gave the device; empty until set.
    pub label: String,
    /// The device's client name; empty until set.
    pub client: String,
    /// The device's platform; empty until set.
    pub platform: String,
    /// When the device was linked, in Unix seconds, as its linker wrote it.
    pub linked_at: u64,
    /// The slot of the device that linked it; `None` for the founder.
    pub linked_by_slot_id_hex: Option<String>,
    pub status: LinkedDeviceStatus,
    /// Its siblings add it to the chats the account's devices were already
    /// in when it was linked.
    pub add_to_all_chats: bool,
    /// Its siblings bring it chat history when they add it to a chat.
    pub bring_history: bool,
    /// Inactivity never removes it.
    pub keep_while_inactive: bool,
    /// When a heartbeat last showed it running, in Unix seconds: the newest,
    /// over its heartbeats that counted, of when each was created or, if
    /// earlier, when this device read it (D35). `None` for this device, and
    /// for a sibling none of whose heartbeats has counted yet.
    pub last_active_at: Option<u64>,
    /// This device judges it inactive: 30 days have passed since its last
    /// activity or since this device first found it in the roster,
    /// whichever is later. Never this device. Judged here only; `status`
    /// [`LinkedDeviceStatus::Inactive`] is the roster's mark.
    pub inactive: bool,
    /// The user removed it on this device, and the device group has not
    /// taken the removal yet (mdk#2628 item 3.6b).
    pub removal_pending: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkedDeviceStatus {
    Active,
    /// Its siblings marked it inactive.
    Inactive,
    /// It recorded that it is signing out.
    Leaving,
    /// It moved to another device group; old cleanup keeps its chats.
    Moved,
}

impl AppClient {
    /// Whether `group_id` is a device group.
    pub(crate) fn is_device_group(&self, group_id: &GroupId) -> Result<bool, AppError> {
        if self
            .app
            .account_storage(&self.state.label)?
            .app_storage()
            .device_group(&hex::encode(group_id.as_slice()))?
            .is_some()
        {
            return Ok(true);
        }
        self.holds_device_group(group_id)
    }

    /// Whether the engine holds `group_id` as a group requiring the roster.
    fn holds_device_group(&self, group_id: &GroupId) -> Result<bool, AppError> {
        Ok(self
            .stored_group(group_id)?
            .is_some_and(|group| requires_roster(&group)))
    }

    /// The engine's durable record of `group_id`. Every device-group decision
    /// reads it rather than the live group, which a deferred open has not
    /// hydrated yet and a quarantine hides, so neither changes a verdict.
    pub(super) fn stored_group(&self, group_id: &GroupId) -> Result<Option<Group>, AppError> {
        match self
            .app
            .account_storage(&self.state.label)?
            .get_group(group_id)
        {
            Ok(group) => Ok(Some(group)),
            Err(StorageError::NotFound) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Whether the host may learn of `group_id`: never for a device group,
    /// and never through a check that failed. Every host surface built from
    /// engine or recovery state rather than the projection filters with this:
    /// quarantine, history notices and their changes, epoch-stall
    /// escalations, deferred events, recovery-status and superseded-change
    /// updates, convergence park notices, and Welcome redelivery.
    pub(crate) fn host_may_see_group(&self, group_id: &GroupId) -> bool {
        self.is_device_group(group_id)
            .is_ok_and(|is_device_group| !is_device_group)
    }

    /// [`Self::host_may_see_group`] for a hex group id.
    pub(crate) fn host_may_see_group_hex(&self, group_id_hex: &str) -> bool {
        hex::decode(group_id_hex).is_ok_and(|bytes| self.host_may_see_group(&GroupId::new(bytes)))
    }

    /// The device group's current route, or none once the group is terminal
    /// or unreadable. A device group never switches routes, so it keeps no
    /// prior ones. A deferred open may rebuild routes before it hydrates the
    /// group. Managed startup prepares the device group's route before ready.
    pub(super) fn device_group_subscriptions(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<TransportGroupSubscription>, AppError> {
        if group_is_terminal(&self.runtime, group_id)
            || self.skips_quarantined_group_reads(group_id)
        {
            return Ok(Vec::new());
        }
        let routing = match self.nostr_routing_for_group(group_id) {
            Ok(routing) => routing,
            Err(error)
                if matches!(
                    error.as_engine_error(),
                    Some(cgka_traits::error::EngineError::GroupNotHydrated(_))
                ) =>
            {
                return Ok(Vec::new());
            }
            Err(error) => return Err(error),
        };
        Ok(vec![routing.subscription(group_id)?])
    }

    /// Keep the device group's route live with no projection.
    pub(crate) fn ensure_device_group_route(
        &mut self,
        group_id: &GroupId,
    ) -> Result<bool, AppError> {
        let subscriptions = self.device_group_subscriptions(group_id)?;
        Ok(self.routing.replace_group_routes(group_id, subscriptions))
    }

    /// The existing device's side of a confirmed link: create the device group
    /// under the id the link chose, adding the new device's KeyPackage, the
    /// one with the confirmed `KeyPackageRef` and no other, with the label
    /// and settings its user chose. The founding Welcome is never published
    /// from `wait_ends` on, when the new device stops waiting for it (D40).
    ///
    /// Refused unless this device advertises the roster, has no device group
    /// of its own yet, and finds that KeyPackage published by this account.
    pub(crate) async fn create_device_group(
        &mut self,
        link: &ConfirmedDeviceLink,
        choices: &DeviceLinkChoices,
        wait_ends: u64,
    ) -> Result<GroupId, AppError> {
        if !self.app.device_groups_enabled() {
            return Err(AppError::DeviceGroupRefused("roster_unsupported"));
        }
        // The id names no group this device holds, so a restart can take a
        // held group under a `creating` row for this creation's. Nothing else
        // reaches this client before the row is written.
        if self.stored_group(&link.device_group_id)?.is_some() {
            return Err(AppError::DeviceGroupRefused("device_group_exists"));
        }
        let account = self.app.account_home().account(&self.state.label)?;
        let slots = self
            .app
            .read_account_key_package_slots(&self.state.label, None)
            .await?;
        let sibling = slots
            .all_valid_key_packages
            .iter()
            .find(|candidate| {
                candidate.fetched.key_package_event_id == link.key_package_event_id_hex
                    && candidate.fetched.key_package_ref_hex == link.key_package_ref_hex
            })
            .map(|candidate| candidate.fetched.clone())
            .ok_or_else(|| {
                if !slots.complete {
                    AppError::DirectoryLookupIncomplete(account.account_id_hex.clone())
                } else {
                    AppError::DeviceGroupRefused("key_package_not_published")
                }
            })?;
        // The founding exception: this account's own device, through exactly
        // the confirmed KeyPackage. Directory validation already bound the
        // event's author to the credential; check the account and ref again
        // on the bytes the engine adds.
        let metadata = marmot_session::key_package_metadata(&sibling.key_package)
            .map_err(|error| AppError::InvalidKeyPackageEvent(error.to_string()))?;
        if metadata.credential_identity_hex != account.account_id_hex
            || metadata.key_package_ref_hex != link.key_package_ref_hex
        {
            return Err(AppError::DeviceGroupRefused("key_package_not_confirmed"));
        }
        // A first link founds only at this device's strongest suite: never a
        // classical device group once post-quantum is enabled (mdk#4237).
        let target_ciphersuite = metadata.ciphersuite;
        if target_ciphersuite
            != device_group_founding_ciphersuite(&self.runtime.supported_ciphersuite_ids())
        {
            return Err(AppError::DeviceGroupRefused("unsupported_ciphersuite"));
        }
        let own_tag_signature_key = self
            .runtime
            .own_signature_key_for_ciphersuite(target_ciphersuite)
            .map_err(|_| AppError::DeviceGroupRefused("unsupported_ciphersuite"))?;
        let published_sibling_slot = device_slot(&sibling.key_package_id)?;
        let sibling_slot = match resolve_canonical_roster_slot(
            &account.account_id_hex,
            published_sibling_slot,
            target_ciphersuite,
            &slots.all_valid_key_packages,
        ) {
            CanonicalSlotResolution::Resolved(slot) => slot,
            CanonicalSlotResolution::MissingPrimary if !slots.complete => {
                return Err(AppError::DirectoryLookupIncomplete(account.account_id_hex));
            }
            CanonicalSlotResolution::MissingPrimary | CanonicalSlotResolution::AmbiguousPrimary => {
                return Err(AppError::DeviceGroupRefused("slot_unavailable"));
            }
        };
        let profile = device_group_founding_profile(target_ciphersuite);
        let sibling_components = AppComponentSet::new(metadata.app_components.iter().copied());
        if !profile
            .app_components
            .missing_from(&sibling_components)
            .is_empty()
        {
            return Err(AppError::DeviceGroupRefused("missing_capabilities"));
        }
        let own_lifecycle = self
            .app
            .account_storage(&self.state.label)?
            .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)?
            .ok_or(AppError::DeviceGroupRefused("slot_unavailable"))?;
        let own_slot = device_slot(&own_lifecycle.stable_slot_id)?;
        if own_slot == sibling_slot
            || (target_ciphersuite != cgka_traits::DEFAULT_CIPHERSUITE_ID
                && published_sibling_slot
                    == cgka_traits::app_components::derive_suite_slot(
                        &own_slot,
                        target_ciphersuite,
                    ))
        {
            return Err(AppError::DeviceGroupRefused("key_package_not_confirmed"));
        }

        let now = unix_now_seconds();
        let mut roster = DeviceRosterV1::default();
        OsRng.fill_bytes(roster.leaf_tag_key.as_mut());
        // The founding roster lists only this device, its rejections and its
        // recovery key; the founding Add sets the new device's entry, as
        // every later Add does, so no entry ever names a device without its
        // leaf (D41). Each entry announces the KeyPackage in that device's
        // slot (3.4), so neither device owes a roster commit before it
        // publishes. This device's
        // entry also carries its tag signature key, so the engine tags its
        // founding leaf (3.1d), and its history key (4.1), which a later
        // announcement writes if it cannot be read now. Each entry carries the
        // signature key of the leaf the founding adds for it (marmot#521);
        // the new device writes its history key once it joins. Nobody chose settings for the
        // founder, so it takes the defaults a new device starts with:
        // siblings add it to chats it is missing, with their history. Each
        // entry is created with a fresh rename id (3.6a), so a later rename
        // of either never reads as one made before it existed.
        roster.devices.insert(
            own_slot,
            DeviceEntryV1 {
                rename_id: Some(fresh_rename_id()),
                linked_at: now,
                settings: DeviceSettingsV1 {
                    add_to_all_chats: true,
                    bring_history: true,
                    keep_while_inactive: false,
                },
                announced_key_package: own_lifecycle.current_key_package_ref,
                tag_signature_key: Some(own_tag_signature_key),
                history_key: self
                    .runtime
                    .history_public_key_for_ciphersuite(target_ciphersuite)
                    .ok(),
                ..DeviceEntryV1::default()
            },
        );
        let sibling_entry = DeviceEntryV1 {
            label: choices.label.clone(),
            rename_id: Some(fresh_rename_id()),
            linked_at: now,
            linked_by: Some(own_slot),
            settings: DeviceSettingsV1 {
                add_to_all_chats: choices.add_to_all_chats,
                bring_history: choices.bring_history,
                keep_while_inactive: false,
            },
            announced_key_package: Some(hex::decode(&link.key_package_ref_hex)?),
            tag_signature_key: Some(metadata.leaf_signature_key.clone()),
            ..DeviceEntryV1::default()
        };
        // Rejections this device made before it had a device group (3.2).
        self.founding_sign_in_rejections(&mut roster, &sibling_slot)?;
        // The recovery key this device kept without one (4.4a).
        roster.account = self.founding_account_entry(own_slot)?;
        let roster = encode_device_roster_v1(&roster)
            .map_err(|_| AppError::DeviceGroupRefused("roster_invalid"))?;
        let roster_update = DeviceRosterUpdateV1::new(vec![DeviceRosterOperationV1::SetDevice(
            sibling_slot,
            sibling_entry,
        )])
        .and_then(|update| encode_device_roster_update_v1(&update).map_err(|e| e.to_string()))
        .map_err(|_| AppError::DeviceGroupRefused("roster_invalid"))?;
        let routing = encode_nostr_routing_v1(&self.app.new_nostr_routing(None)?)
            .map_err(AppError::InvalidNostrRouting)?;
        let request = CreateGroupRequest {
            name: String::new(),
            description: String::new(),
            members: vec![sibling.key_package],
            // A post-quantum device group requires the v3 account proof by
            // name rather than by negotiation (marmot#562 §1).
            required_features: if marmot_session::is_post_quantum_ciphersuite_id(target_ciphersuite)
            {
                vec![crate::client::push_v2_readiness::ACCOUNT_IDENTITY_PROOF_V3_FEATURE]
            } else {
                Vec::new()
            },
            app_components: vec![
                AppComponentData {
                    component_id: NOSTR_ROUTING_COMPONENT_ID,
                    data: routing,
                },
                AppComponentData {
                    component_id: DEVICE_ROSTER_COMPONENT_ID,
                    data: roster,
                },
            ],
            initial_admins: Vec::new(),
        };
        self.refresh_member_inbox_routes(std::iter::once(account.account_id_hex.as_str()))?;

        // Record the chosen id before the engine writes anything, so a crash
        // between the two leaves a row a restart settles.
        let group_id_hex = hex::encode(link.device_group_id.as_slice());
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        if !storage.insert_device_group(&DeviceGroupRecord {
            group_id_hex: group_id_hex.clone(),
            trust: DeviceGroupTrust::Creating,
            key_package_ref_hex: Some(link.key_package_ref_hex.clone()),
            recorded_at: now,
        })? {
            return Err(AppError::DeviceGroupRefused("device_group_exists"));
        }
        let audit_context = Self::local_human_action_context(
            "create_device_group",
            vec!["members"],
            vec![NOSTR_ROUTING_COMPONENT_ID, DEVICE_ROSTER_COMPONENT_ID],
            Some(1),
        );
        let prepared = match self
            .runtime
            .prepare_create_group_with_chosen_id_and_ciphersuite_and_audit_context(
                request,
                link.device_group_id.clone(),
                target_ciphersuite,
                Some(roster_update),
                Timestamp(wait_ends),
                audit_context.clone(),
            )
            .await
        {
            Ok(prepared) => prepared,
            Err(error) => {
                storage.delete_device_group(&group_id_hex, DeviceGroupTrust::Creating)?;
                return Err(error.into());
            }
        };
        let group_id = prepared.group_id;
        // The group is canonical now, so nothing below may turn this into an
        // error. A restart settles the row and reinstalls the route.
        super::recover_post_canonical_result(
            "record_created_device_group",
            self.trust_device_group(
                &group_id,
                DeviceGroupTrust::Creating,
                DeviceGroupTrust::Created,
                now,
            )
            .map(drop),
        );
        let welcome_intents = super::recover_post_canonical_result(
            "prepare_device_group_welcome_delivery_index",
            Self::founding_welcome_delivery_intent_ids(&prepared.effects),
        );
        self.unpublished_welcome_delivery = Some(Box::new(UnpublishedWelcomeDelivery {
            group_id: group_id.clone(),
            audit_context,
            kind: UnpublishedWelcomeKind::Founding {
                effects: prepared.effects,
                welcome_intents,
            },
        }));
        super::recover_post_canonical_result(
            "install_device_group_route",
            self.ensure_device_group_route(&group_id).map(drop),
        );
        super::recover_post_canonical_result("name_device_tag_group", self.sync_device_tag_group());
        self.note_device_roster_changed();
        Ok(group_id)
    }

    /// The new device's side of a confirmed link, before it sends its own
    /// confirmation: wait [`WELCOME_WAIT_SECS`] for the Welcome into the
    /// device group the link names, from the leaf it names, adding this
    /// device by the KeyPackage it confirmed. The engine joins that group only
    /// through that Welcome, and refuses every other Welcome into its id
    /// meanwhile, so a group someone else founded under the id never joins
    /// and never takes it. Nor does any other Welcome that adds this device
    /// by that KeyPackage, into any group (D41).
    ///
    /// The group must be new to this device. Its waiting row is written
    /// first and removed again if the engine cannot record the expectation.
    /// A crash between the two writes leaves a row with no expectation
    /// behind it, which admits nothing and which the next sweep drops.
    pub(crate) fn record_confirmed_device_link(
        &mut self,
        link: &ConfirmedDeviceLink,
    ) -> Result<(), AppError> {
        if !self.app.device_groups_enabled() {
            return Err(AppError::DeviceGroupRefused("roster_unsupported"));
        }
        let now = unix_now_seconds();
        self.reconcile_pending_device_link_cancel()?;
        self.end_welcome_waits(now)?;
        if self.stored_group(&link.device_group_id)?.is_some() {
            return Err(AppError::DeviceGroupRefused("device_group_exists"));
        }
        if self.trusted_device_group()?.is_some() {
            let expectation = DeviceGroupWelcomeExpectation {
                group_id: link.device_group_id.clone(),
                sender_signature_key: link.welcome_sender_key.clone(),
                key_package_ref: hex::decode(&link.key_package_ref_hex)?,
                expires_at: now.saturating_add(WELCOME_WAIT_SECS),
            };
            if !self
                .runtime
                .prepare_device_group_move(&expectation, self.own_slot()?, now)?
            {
                return Err(AppError::DeviceGroupRefused("move_in_progress"));
            }
            return Ok(());
        }
        let key_package_ref = hex::decode(&link.key_package_ref_hex)?;
        let group_id_hex = hex::encode(link.device_group_id.as_slice());
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        if !storage.insert_device_group(&DeviceGroupRecord {
            group_id_hex: group_id_hex.clone(),
            trust: DeviceGroupTrust::AwaitingWelcome,
            key_package_ref_hex: Some(link.key_package_ref_hex.clone()),
            recorded_at: now,
        })? {
            return Err(AppError::DeviceGroupRefused("device_group_exists"));
        }
        let expected = self
            .runtime
            .expect_device_group_welcome(&DeviceGroupWelcomeExpectation {
                group_id: link.device_group_id.clone(),
                sender_signature_key: link.welcome_sender_key.clone(),
                key_package_ref,
                expires_at: now.saturating_add(WELCOME_WAIT_SECS),
            });
        if let Err(error) = expected {
            storage.delete_device_group(&group_id_hex, DeviceGroupTrust::AwaitingWelcome)?;
            return Err(error.into());
        }
        Ok(())
    }

    /// The new device's side of a withdrawn link: stop waiting for the
    /// Welcome into `group_id`. The engine's expectation goes first, so once
    /// this returns no Welcome under the link joins; then the waiting row. On
    /// an error the caller retries, and a row left without its expectation
    /// admits nothing meanwhile.
    ///
    /// Returns whether the link was still waiting. When it was not, the
    /// Welcome already joined and the group settles as linked.
    pub(crate) fn withdraw_confirmed_device_link(
        &mut self,
        group_id: &GroupId,
    ) -> Result<bool, AppError> {
        self.runtime.withdraw_device_group_welcome(group_id)?;
        if self.stored_group(group_id)?.is_some() {
            return Ok(false);
        }
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        storage.delete_device_group(
            &hex::encode(group_id.as_slice()),
            DeviceGroupTrust::AwaitingWelcome,
        )?;
        Ok(true)
    }

    /// End every wait for a link's Welcome that can no longer join a group:
    /// one that ran out by `now`, whose engine expectation goes first, and one
    /// with no expectation behind it, as a crash inside a record or a
    /// withdrawal leaves. Neither admits a Welcome, and a row left waiting
    /// would refuse a new link until the wait ran out. A group the engine
    /// holds under a waiting row joined in time, since the engine joins none
    /// after the wait or without the expectation, and settles as linked
    /// instead.
    pub(crate) fn end_welcome_waits(&mut self, now: u64) -> Result<(), AppError> {
        // Reconcile best-effort here so a corrupt/unwritable cancel marker
        // neither bricks eager opens (which call this via
        // `reconcile_device_groups`) nor starves unrelated expired waits;
        // Welcome ingest and `record_confirmed_device_link` enforce the gate
        // strictly before admission.
        if let Err(error) = self.reconcile_pending_device_link_cancel() {
            tracing::warn!(
                target: "marmot_app::client::device_group",
                method = "end_welcome_waits",
                error_kind = error.privacy_safe_kind(),
                "could not reconcile pending device-link cancel while sweeping waits; retrying later"
            );
        }
        let account_storage = self.app.account_storage(&self.state.label)?;
        let storage = account_storage.app_storage();
        for record in storage.device_groups()? {
            if record.trust != DeviceGroupTrust::AwaitingWelcome {
                continue;
            }
            let group_id = GroupId::new(hex::decode(&record.group_id_hex)?);
            if self.stored_group(&group_id)?.is_some() {
                continue;
            }
            if now >= record.recorded_at.saturating_add(WELCOME_WAIT_SECS) {
                self.runtime.withdraw_device_group_welcome(&group_id)?;
            } else if account_storage
                .device_group_welcome_expectation(&group_id)?
                .is_some()
            {
                continue;
            }
            storage.delete_device_group(&record.group_id_hex, DeviceGroupTrust::AwaitingWelcome)?;
        }
        Ok(())
    }

    /// Settle the trust of a device group the engine holds, whether its
    /// Welcome was just processed or a restart finds a join the app never saw.
    /// It is trusted only as the one a confirmed link named; any other stays
    /// untrusted and hidden.
    ///
    /// Returns whether the group is a device group. One that took the id a
    /// link named without requiring the roster is not: the link's waiting row
    /// goes, and the group projects as any other.
    pub(crate) fn settle_held_device_group(
        &mut self,
        group_id: &GroupId,
    ) -> Result<bool, AppError> {
        let group_id_hex = hex::encode(group_id.as_slice());
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let Some(group) = self.stored_group(group_id)? else {
            return Ok(true);
        };
        if !requires_roster(&group) {
            if storage.delete_device_group(&group_id_hex, DeviceGroupTrust::AwaitingWelcome)? {
                tracing::warn!(
                    target: "marmot_app::client::device_group",
                    method = "settle_held_device_group",
                    "a group without the roster took the id a confirmed link named; it is no device group"
                );
            }
            return Ok(storage.device_group(&group_id_hex)?.is_some());
        }
        let now = unix_now_seconds();
        if storage
            .device_group(&group_id_hex)?
            .is_some_and(|record| record.trust == DeviceGroupTrust::AwaitingWelcome)
        {
            // Recorded first, so a crash before the trust changes leaves the
            // join to be recorded again: the pairing drive makes this
            // device's first commit there as soon as it can (D40).
            storage.record_device_group_join(&group_id_hex, now)?;
        }
        if storage
            .device_group_move(group_id)?
            .is_some_and(|movement| {
                matches!(
                    movement.phase,
                    storage_sqlite::DeviceGroupMovePhase::Waiting
                        | storage_sqlite::DeviceGroupMovePhase::Joined
                )
            })
        {
            return Ok(true);
        }
        if self.trust_device_group(
            group_id,
            DeviceGroupTrust::AwaitingWelcome,
            DeviceGroupTrust::Linked,
            now,
        )? {
            self.note_device_roster_changed();
            self.sync_device_tag_group()?;
            return Ok(true);
        }
        if storage.device_group(&group_id_hex)?.is_some() {
            return Ok(true);
        }
        storage.insert_device_group(&DeviceGroupRecord {
            group_id_hex,
            trust: DeviceGroupTrust::Untrusted,
            key_package_ref_hex: None,
            recorded_at: now,
        })?;
        tracing::warn!(
            target: "marmot_app::client::device_group",
            method = "settle_held_device_group",
            "holds a device group no confirmed link named; it stays untrusted"
        );
        Ok(true)
    }

    /// Settle creations a restart interrupted, and end waits for a link's
    /// Welcome that ran out. A row becomes `created` only if the engine holds
    /// the group as this device created it: requiring the roster, with a copy
    /// that began at epoch 0, where no Welcome-installed copy begins.
    /// Otherwise the row goes, and a device group the engine holds settles
    /// like any other held one.
    pub(crate) fn reconcile_device_groups(&mut self) -> Result<(), AppError> {
        self.end_welcome_waits(unix_now_seconds())?;
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        for record in storage.device_groups()? {
            if record.trust != DeviceGroupTrust::Creating {
                continue;
            }
            let group_id = GroupId::new(hex::decode(&record.group_id_hex)?);
            let created_here = self.stored_group(&group_id)?.is_some_and(|group| {
                requires_roster(&group) && group.local_copy_install_epoch == EpochId(0)
            });
            if created_here {
                self.trust_device_group(
                    &group_id,
                    DeviceGroupTrust::Creating,
                    DeviceGroupTrust::Created,
                    record.recorded_at,
                )?;
                self.note_device_roster_changed();
            } else {
                storage.delete_device_group(&record.group_id_hex, DeviceGroupTrust::Creating)?;
            }
        }
        Ok(())
    }

    /// Establish the account's signing authority before any managed startup
    /// publication or drain. Confirming an accepted SelfRemove in a chat needs
    /// the device roster to identify the departing sibling.
    pub(crate) async fn prepare_managed_start_authority(&mut self) -> Result<(), AppError> {
        if self.app.cursor_persistence() == crate::CursorPersistence::Frozen
            || !self.app.device_groups_enabled()
            || self.device_unlinked()
        {
            return Ok(());
        }
        self.reconcile_device_groups()?;
        for record in self.engine_storage.app_storage().device_groups()? {
            if record.trust == DeviceGroupTrust::AwaitingWelcome {
                let group_id = GroupId::new(hex::decode(record.group_id_hex)?);
                self.settle_held_device_group(&group_id)?;
            }
        }
        self.sync_device_tag_group()?;
        if let Some(group) = self.runtime.device_tag_group().cloned() {
            self.ensure_device_group_route(&group)?;
        }
        super::boxed(|| self.follow_device_group_removal_live()).await?;
        self.sync_key_package_announcement_group()
    }

    /// Lightweight open/reconnect preparation for `CursorPersistence::Frozen`
    /// runtimes (iOS NSE, notification actions): keep all user chats lazily
    /// hydrated (0 user chats hydrated), reconcile durable device-group state,
    /// settle any held `AwaitingWelcome` device group whose join was
    /// interrupted before trust settled, name `device_tag_group` via
    /// [`Self::sync_device_tag_group`] (hydrating only that single device group
    /// so sibling `SelfRemove` holds and tagged commits remain intact), and
    /// install its hidden route.
    pub(crate) fn prepare_frozen_device_group(&mut self) {
        if let Err(err) = self.reconcile_device_groups() {
            tracing::warn!(
                target: "marmot_app::client::device_group",
                method = "prepare_frozen_device_group",
                error_kind = err.privacy_safe_kind(),
                "frozen device-group reconciliation failed"
            );
        }
        if let Ok(storage) = self.app.account_storage(&self.state.label)
            && let Ok(records) = storage.app_storage().device_groups()
        {
            for record in records {
                if record.trust != DeviceGroupTrust::AwaitingWelcome {
                    continue;
                }
                let Ok(bytes) = hex::decode(&record.group_id_hex) else {
                    continue;
                };
                let group_id = GroupId::new(bytes);
                if matches!(self.stored_group(&group_id), Ok(Some(_)))
                    && let Err(err) = self.settle_held_device_group(&group_id)
                {
                    tracing::warn!(
                        target: "marmot_app::client::device_group",
                        method = "prepare_frozen_device_group",
                        error_kind = err.privacy_safe_kind(),
                        "frozen held device-group settlement failed"
                    );
                }
            }
        }
        if let Err(err) = self.sync_device_tag_group() {
            tracing::warn!(
                target: "marmot_app::client::device_group",
                method = "prepare_frozen_device_group",
                error_kind = err.privacy_safe_kind(),
                "frozen device-tag-group sync failed"
            );
        }
        if let Some(device_group) = self.runtime.device_tag_group().cloned()
            && let Err(err) = self.ensure_device_group_route(&device_group)
        {
            tracing::warn!(
                target: "marmot_app::client::device_group",
                method = "prepare_frozen_device_group",
                error_kind = err.privacy_safe_kind(),
                "frozen device-group route install failed"
            );
        }
    }

    /// Test-policy hook: act on `link` as the existing device, as if pairing
    /// had confirmed it now, and deliver the founding Welcome. The new
    /// device's roster entry has no label and both settings off.
    #[cfg(feature = "test-policy-overrides")]
    #[doc(hidden)]
    pub async fn dev_create_device_group(
        &mut self,
        link: ConfirmedDeviceLink,
    ) -> Result<GroupId, AppError> {
        let choices = DeviceLinkChoices {
            label: String::new(),
            add_to_all_chats: false,
            bring_history: false,
        };
        let wait_ends = unix_now_seconds().saturating_add(WELCOME_WAIT_SECS);
        let group_id = self.create_device_group(&link, &choices, wait_ends).await?;
        // The device group stands either way: an undelivered Welcome stays owed.
        let _ = self.drive_unpublished_welcome_delivery(None).await;
        Ok(group_id)
    }

    /// Test-policy hook: act on `link` as the new device, as if pairing had
    /// confirmed it.
    #[cfg(feature = "test-policy-overrides")]
    #[doc(hidden)]
    pub fn dev_record_confirmed_device_link(
        &mut self,
        link: ConfirmedDeviceLink,
    ) -> Result<(), AppError> {
        self.record_confirmed_device_link(&link)
    }

    /// Test-policy hook: withdraw a link this device recorded as the new
    /// device, as if pairing had cancelled it.
    #[cfg(feature = "test-policy-overrides")]
    #[doc(hidden)]
    pub fn dev_withdraw_confirmed_device_link(
        &mut self,
        group_id: &GroupId,
    ) -> Result<bool, AppError> {
        self.withdraw_confirmed_device_link(group_id)
    }

    /// Tell the runtime which device group this device announces its
    /// KeyPackages in (mdk#2628 3.4): the one [`Self::rostered_device_group`]
    /// picks. Every path that publishes a KeyPackage calls this first, so a
    /// change of trust holds from the next publication. The runtime reads the
    /// roster itself when it publishes, and holds publication back while it
    /// cannot.
    pub(crate) fn sync_key_package_announcement_group(&mut self) -> Result<(), AppError> {
        let group = self.rostered_device_group()?;
        if self.runtime.key_package_announcement_group() != group.as_ref() {
            self.maintenance_due_dirty_from_client = true;
            self.key_package_lifecycle_changed = true;
        }
        self.runtime.set_key_package_announcement_group(group);
        self.runtime
            .set_device_self_report(self.device_self_report());
        Ok(())
    }

    /// What this device says about itself in its roster entry: its
    /// KeyPackage client name and its platform, each trimmed, and left empty
    /// when blank or over the roster's 64 bytes.
    fn device_self_report(&self) -> DeviceSelfReport {
        let fit = |value: &Option<String>| {
            value
                .as_deref()
                .map(str::trim)
                .filter(|value| value.len() <= DEVICE_ROSTER_TEXT_MAX_LEN)
                .unwrap_or_default()
                .to_owned()
        };
        DeviceSelfReport {
            client: fit(&self.app.inner.config.key_package_client_name),
            platform: fit(&self.app.inner.config.device_platform),
        }
    }

    /// Tell the runtime which device group this device tags its KeyPackages
    /// and leaves from (mdk#2628 3.1d): the one it announces in. Naming a
    /// seeded group hydrates it. If it is not live, it stays named.
    pub(crate) fn sync_device_tag_group(&mut self) -> Result<(), AppError> {
        let group = self.rostered_device_group()?;
        let renamed = self.runtime.device_tag_group() != group.as_ref();
        if self.runtime.set_device_tag_group(group).is_err() && renamed {
            tracing::warn!(
                target: "marmot_app::client::device_group",
                method = "sync_device_tag_group",
                "this device's device group is not live; it tags nothing until it is"
            );
        }
        Ok(())
    }

    /// Publish a fresh KeyPackage for an app path that does not wait for
    /// maintenance, announcing it first in this device's device group. If
    /// the announcement, or this device's tag signature key before it, cannot
    /// be set now, the publication is refused with nothing staged, and
    /// maintenance makes them later.
    pub(crate) async fn publish_fresh_key_package_announced(
        &mut self,
    ) -> Result<KeyPackage, AppError> {
        self.sync_key_package_announcement_group()?;
        self.set_device_tag_key().await?;
        self.announce_and_publish_fresh_key_package().await
    }

    async fn announce_and_publish_fresh_key_package(&mut self) -> Result<KeyPackage, AppError> {
        self.announce_key_package(true).await?;
        let result = self.runtime.publish_fresh_key_package().await;
        // Publication may persist a lifecycle promotion or staged replacement
        // even when relay fanout fails; re-arm `KeyPackageCatchUp` (mdk#3265).
        self.key_package_lifecycle_changed = true;
        Ok(result?)
    }

    /// [`Self::publish_fresh_key_package_announced`] for a republication of
    /// the current KeyPackage. When the runtime would publish a fresh one
    /// instead, that one is announced.
    pub(crate) async fn republish_key_package_announced(&mut self) -> Result<KeyPackage, AppError> {
        self.sync_key_package_announcement_group()?;
        // Set first: once this device tags, an untagged current KeyPackage is
        // stale, and the republish falls back to a fresh one.
        self.set_device_tag_key().await?;
        if self.runtime.key_package_announcement_group().is_some()
            && self.runtime.key_package_republish_falls_back()?
        {
            return self.announce_and_publish_fresh_key_package().await;
        }
        self.announce_key_package(false).await?;
        let result = self.runtime.republish_key_package().await;
        self.key_package_lifecycle_changed = true;
        Ok(result?)
    }

    /// Announce the KeyPackage about to go out: a fresh one, staged now if
    /// none is, or the current one. A failed read of this device's device
    /// group refuses the publication, since the runtime treats no group as
    /// nothing to announce. A failed announcement leaves the runtime's gate to
    /// refuse it. The caller has named both groups.
    async fn announce_key_package(&mut self, fresh: bool) -> Result<(), AppError> {
        if self.runtime.key_package_announcement_group().is_none() {
            return Ok(());
        }
        let result = async {
            let held = self.epoch_gap_held_groups()?;
            let effects = if fresh {
                self.runtime
                    .announce_fresh_key_package_holding(&held)
                    .await?
            } else {
                self.runtime.announce_key_package_holding(&held).await?
            };
            self.observe_drained_session_events(&effects)
                .await
                .map(drop)
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(
                target: "marmot_app::client::device_group",
                method = "announce_key_package",
                error_kind = error.privacy_safe_kind(),
                "could not announce this device's key package; maintenance retries"
            );
        }
        Ok(())
    }

    /// Set this device's tag signature key in its roster entry if it is due,
    /// before a KeyPackage publication: the runtime stages none while it is
    /// due (mdk#2628 3.1d). A failed update leaves that gate to refuse the
    /// publication.
    pub(crate) async fn set_device_tag_key(&mut self) -> Result<(), AppError> {
        self.sync_device_tag_group()?;
        if self.runtime.device_tag_group().is_none() {
            return Ok(());
        }
        let result = async {
            let held = self.epoch_gap_held_groups()?;
            let effects = self.runtime.set_device_tag_key_holding(&held).await?;
            self.observe_drained_session_events(&effects)
                .await
                .map(drop)
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(
                target: "marmot_app::client::device_group",
                method = "set_device_tag_key",
                error_kind = error.privacy_safe_kind(),
                "could not set this device's tag signature key; maintenance retries"
            );
        }
        Ok(())
    }

    /// This account's device group, if this device trusts one.
    pub(crate) fn trusted_device_group(&self) -> Result<Option<GroupId>, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        storage
            .device_groups()?
            .into_iter()
            .find(|record| record.trust.is_trusted())
            .map(|record| Ok(GroupId::new(hex::decode(record.group_id_hex)?)))
            .transpose()
    }

    /// The device group whose roster this device reads: the one it trusts,
    /// while device groups are on and it is stored, not terminal, and
    /// requires the roster. A group that cannot be looked up is
    /// `roster_unavailable`, an error that never names the group.
    fn rostered_device_group(&self) -> Result<Option<GroupId>, AppError> {
        if !self.app.device_groups_enabled() {
            return Ok(None);
        }
        let Some(group_id) = self.trusted_device_group()? else {
            return Ok(None);
        };
        if self
            .stored_group(&group_id)
            .map_err(|_| AppError::DeviceGroupRefused("roster_unavailable"))?
            .is_none_or(|group| group.is_terminal() || !requires_roster(&group))
        {
            return Ok(None);
        }
        Ok(Some(group_id))
    }

    /// What decides whether backups are configured: the trusted roster's
    /// group and epoch (a roster changes only with a commit), or with none
    /// whether this device keeps a recovery key. `None` when a read fails.
    pub(crate) fn backup_eligibility(&self) -> Option<super::BackupEligibility> {
        match self.rostered_device_group().ok()? {
            Some(group_id) => {
                let epoch = self.stored_group(&group_id).ok()??.epoch.0;
                Some(super::BackupEligibility::Roster { group_id, epoch })
            }
            None => Some(super::BackupEligibility::KeptKey(
                self.app
                    .account_storage(&self.state.label)
                    .ok()?
                    .app_storage()
                    .kept_recovery_key()
                    .ok()?
                    .is_some(),
            )),
        }
    }

    /// The device group this device trusts and its roster: the one way to
    /// read the roster. None when device groups are off, when this device
    /// trusts none, or when that group is terminal. A roster that cannot be
    /// read is `roster_unavailable`, an error that never names the group.
    pub(crate) fn trusted_device_roster(
        &mut self,
    ) -> Result<Option<(GroupId, DeviceRosterV1)>, AppError> {
        let Some(group_id) = self.rostered_device_group()? else {
            return Ok(None);
        };
        let unavailable = || AppError::DeviceGroupRefused("roster_unavailable");
        let was_live = self.runtime.group_record(&group_id).is_ok();
        if !self
            .runtime
            .ensure_group_hydrated(&group_id)
            .map_err(|_| unavailable())?
        {
            return Err(unavailable());
        }
        if !was_live {
            self.maintenance_due_dirty_from_client = true;
        }
        let roster = self
            .runtime
            .app_component(&group_id, DEVICE_ROSTER_COMPONENT_ID)
            .ok()
            .flatten()
            .and_then(|bytes| decode_device_roster_v1(&bytes).ok())
            .ok_or_else(unavailable)?;
        Ok(Some((group_id, roster)))
    }

    /// This device's KeyPackage slot, the key of its roster entry.
    pub(crate) fn own_slot(&self) -> Result<DeviceSlotId, AppError> {
        let lifecycle = self
            .app
            .account_storage(&self.state.label)?
            .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)?
            .ok_or(AppError::DeviceGroupRefused("slot_unavailable"))?;
        device_slot(&lifecycle.stable_slot_id)
    }

    /// The audit context of an unlink this device's user asked for.
    pub(crate) fn user_unlink_audit_context() -> marmot_forensics::AuditEventContext {
        Self::local_human_action_context(
            "unlink_device",
            vec!["members"],
            vec![DEVICE_ROSTER_COMPONENT_ID],
            Some(1),
        )
    }

    /// Remove the leaf `leaf_signature_key` from the device group and its
    /// roster entry in one commit, as `operations` say: undoing a failed link
    /// (D40) or removing a device (3.6b).
    pub(crate) async fn unlink_device_from_group(
        &mut self,
        group_id: &GroupId,
        leaf_signature_key: Vec<u8>,
        operations: Vec<DeviceRosterOperationV1>,
    ) -> Result<(), AppError> {
        self.unlink_device_from_group_with_context(
            group_id,
            leaf_signature_key,
            operations,
            Self::user_unlink_audit_context(),
        )
        .await
    }

    pub(crate) async fn unlink_moved_device_from_group(
        &mut self,
        group_id: &GroupId,
        leaf_signature_key: Vec<u8>,
        slot: DeviceSlotId,
    ) -> Result<(), AppError> {
        self.unlink_device_from_group_with_context(
            group_id,
            leaf_signature_key,
            vec![DeviceRosterOperationV1::RemoveDevice(slot)],
            marmot_forensics::AuditEventContext::default(),
        )
        .await
    }

    pub(super) async fn unlink_device_from_group_with_context(
        &mut self,
        group_id: &GroupId,
        leaf_signature_key: Vec<u8>,
        operations: Vec<DeviceRosterOperationV1>,
        audit_context: marmot_forensics::AuditEventContext,
    ) -> Result<(), AppError> {
        let roster_update = DeviceRosterUpdateV1::new(operations)
            .and_then(|update| {
                encode_device_roster_update_v1(&update).map_err(|error| error.to_string())
            })
            .map_err(|_| AppError::DeviceGroupRefused("roster_invalid"))?;
        let effects = self
            .runtime
            .send_with_audit_context(
                SendIntent::UnlinkDevice {
                    group_id: group_id.clone(),
                    leaf_signature_key,
                    roster_update,
                },
                audit_context,
            )
            .await?;
        self.observe_recovery_evidence_then_fail_if_publish_failed(&effects)
            .await
    }

    /// This account's devices from the trusted device group's roster: this
    /// device first, then by when each was linked, then by slot. Empty when
    /// [`Self::trusted_device_roster`] has no roster.
    pub(crate) fn linked_devices(&mut self) -> Result<Vec<LinkedDevice>, AppError> {
        let Some((group_id, roster)) = self.trusted_device_roster()? else {
            return Ok(Vec::new());
        };
        // Imported rows name their source from the roster just read.
        self.give_device_labels(Some(&roster));
        let storage = self.app.account_storage(&self.state.label)?;
        // A slot that is not 32 bytes names no roster entry.
        let own_slot = storage
            .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)?
            .and_then(|lifecycle| device_slot(&lifecycle.stable_slot_id).ok());
        let activity: BTreeMap<String, DeviceActivityRecord> = storage
            .app_storage()
            .device_activity()?
            .into_iter()
            .map(|activity| (activity.slot_id_hex.clone(), activity))
            .collect();
        let now = unix_now_seconds();
        let group_id_hex = hex::encode(group_id.as_slice());
        let removing: std::collections::BTreeSet<String> = storage
            .app_storage()
            .device_removals()?
            .into_iter()
            .filter(|removal| removal.group_id_hex == group_id_hex)
            .map(|removal| removal.slot_hex)
            .collect();
        let mut devices: Vec<_> = roster
            .devices
            .into_iter()
            .map(|(slot, entry)| {
                let mut device = linked_device(slot, entry, own_slot.as_ref());
                if !device.is_this_device {
                    // A row kept for an earlier entry of the slot, linked
                    // again since the last pass, says nothing of this one.
                    let activity = activity
                        .get(&device.slot_id_hex)
                        .filter(|activity| activity.linked_at == device.linked_at);
                    device.last_active_at = activity.and_then(|activity| activity.last_active_at);
                    device.inactive = sibling_inactive(activity, now);
                }
                device.removal_pending = removing.contains(&device.slot_id_hex);
                device
            })
            .collect();
        // Stable, so equal keys keep the roster's slot order.
        devices.sort_by_key(|device| (!device.is_this_device, device.linked_at));
        Ok(devices)
    }

    /// A hidden device-group event or a change of trust: the roster this
    /// device reads may differ, and with it the linked devices and how each
    /// unrecognized sign-in is listed.
    pub(crate) fn note_device_roster_changed(&mut self) {
        // The device-group passes may owe work the change brings (mdk#3265).
        self.device_group_work_changed = true;
        self.device_pairing.roster_changed = true;
        self.linked_devices_changed = true;
        self.unrecognized_sign_ins_changed = true;
        // Coalesce the KeyPackage plan comparison once per worker turn in
        // `adopt_schedule_signals` so projected device-group event bursts
        // neither reload OpenMLS state per event nor bypass 15 s retry pacing
        // while relays are refusing publishes (mdk#3265).
        self.device_roster_changed_for_key_package = true;
        self.note_compromise_warning_due();
    }

    /// Whether the linked devices may have changed since the last call. Set
    /// at open and by every hidden device-group event and change of trust.
    pub(crate) fn take_linked_devices_changed(&mut self) -> bool {
        std::mem::take(&mut self.linked_devices_changed) && self.app.device_groups_enabled()
    }

    /// Whether the device group removed this device after its link was made,
    /// so the account must stop here (mdk#2628 D67).
    pub(crate) fn device_unlinked(&self) -> bool {
        self.device_unlinked
    }

    /// Stop the account on this device for good: the device group removed
    /// it after its link was made (mdk#2628 D67). The client stops first and
    /// every publisher of the account refuses from then on, so nothing more
    /// goes out, from this client or any other path, even when the durable
    /// mark fails; the caller
    /// then keeps the device-group copy, and the next open finds the removal
    /// again and retries the mark before it sends anything. Under the runtime,
    /// the deactivation that follows makes the mark too. Once the mark lands,
    /// a crash before the worker stops still leaves the account signed out.
    pub(crate) fn mark_device_unlinked(&mut self) -> Result<(), AppError> {
        self.device_unlinked = true;
        self.app
            .stop_unlinked_account_publishing(&hex::encode(self.adapter.account_id().as_slice()));
        #[cfg(test)]
        if self
            .app
            .inner
            .test_fail_unlink_mark
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Err(AppError::AccountHome(marmot_account::AccountHomeError::Io(
                std::io::Error::other("injected unlink mark failure"),
            )));
        }
        self.app
            .account_home()
            .mark_account_unlinked(&self.state.label)?;
        Ok(())
    }

    /// Whether this device's KeyPackage refresh is overdue because its device
    /// group can't take the announcement, so the host warns the user (D31
    /// choice 6). Always false while device groups are off. It names the
    /// device group first, so a change of trust since the last maintenance
    /// pass counts.
    pub(crate) fn key_package_refresh_overdue(&mut self) -> Result<bool, AppError> {
        if !self.app.device_groups_enabled() {
            return Ok(false);
        }
        let catch_up_before = self.key_package_catch_up_state();
        self.sync_key_package_announcement_group()?;
        let overdue = self.runtime.key_package_refresh_overdue()?;
        if self.key_package_catch_up_state() != catch_up_before {
            self.maintenance_due_dirty_from_client = true;
            self.key_package_lifecycle_changed = true;
        }
        Ok(overdue)
    }

    /// Recompute [`Self::key_package_refresh_overdue`] after a maintenance
    /// pass, and owe hosts a `KeyPackageRefreshOverdueChanged` when it
    /// changed. A failed read keeps the last answer.
    pub(crate) fn note_key_package_refresh_overdue(&mut self) {
        let Ok(overdue) = self.key_package_refresh_overdue() else {
            return;
        };
        if self.key_package_refresh_overdue.replace(overdue) != Some(overdue) {
            self.key_package_refresh_overdue_changed = true;
        }
    }

    /// Whether the overdue-refresh answer may have changed since the last
    /// call. Set at open and when a maintenance pass changes it.
    pub(crate) fn take_key_package_refresh_overdue_changed(&mut self) -> bool {
        std::mem::take(&mut self.key_package_refresh_overdue_changed)
            && self.app.device_groups_enabled()
    }

    fn device_link_cancel_marker_dir(&self) -> Result<std::path::PathBuf, AppError> {
        Ok(self.app.account_home().try_account_dir(&self.state.label)?)
    }

    /// Persist a pending device-link cancellation for `group_id` before
    /// withdrawing its Welcome expectation, so a SQLite failure or crash is
    /// replayed on restart before any Welcome is admitted.
    pub(super) fn persist_device_link_cancel_marker(
        &self,
        group_id: &GroupId,
    ) -> Result<(), AppError> {
        let account_dir = self.device_link_cancel_marker_dir()?;
        fs_private::create_dir_all_private(&account_dir)?;
        let path = account_dir.join(DEVICE_LINK_CANCEL_FILE);
        ensure_not_non_regular_target(&path)?;

        let payload = serde_json::to_vec(&PendingDeviceLinkCancel {
            version: DEVICE_LINK_CANCEL_VERSION,
            group_id_hex: hex::encode(group_id.as_slice()),
        })?;
        crate::sqlcipher::write_private_new_using(&path, &payload, |from, to| {
            std::fs::rename(from, to)
        })?;
        crate::sqlcipher::sync_sqlcipher_directory(&path)?;
        Ok(())
    }

    /// Read a pending durable device-link cancel marker from the account dir.
    /// Rejects symlinks and non-regular files with an error; ignores malformed
    /// JSON or invalid group ids safely without touching live groups.
    pub(super) fn read_device_link_cancel_marker(&self) -> Result<Option<GroupId>, AppError> {
        use std::io::Read as _;

        let path = self
            .device_link_cancel_marker_dir()?
            .join(DEVICE_LINK_CANCEL_FILE);
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        let file = match fs_private::open_existing_regular_nofollow(&path, &mut options) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };

        let mut bytes = Vec::new();
        file.take(MAX_DEVICE_LINK_CANCEL_BYTES + 1)
            .read_to_end(&mut bytes)?;
        let Some(group_id) = parse_device_link_cancel_bytes(&bytes) else {
            tracing::warn!(
                target: "marmot_app::client::device_group",
                method = "read_device_link_cancel_marker",
                "ignoring malformed device-link cancel marker"
            );
            return Ok(None);
        };
        Ok(Some(group_id))
    }

    /// Clear the durable cancel marker, optionally matching `expected_group_id`.
    pub(super) fn clear_device_link_cancel_marker(
        &self,
        expected_group_id: Option<&GroupId>,
    ) -> Result<(), AppError> {
        if let Some(expected) = expected_group_id {
            let Some(stored) = self.read_device_link_cancel_marker()? else {
                return Ok(());
            };
            if &stored != expected {
                return Ok(());
            }
        }
        let account_dir = self.device_link_cancel_marker_dir()?;
        let path = account_dir.join(DEVICE_LINK_CANCEL_FILE);
        ensure_not_non_regular_target(&path)?;
        match std::fs::remove_file(&path) {
            Ok(()) => {
                crate::sqlcipher::sync_sqlcipher_directory(&path)?;
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// Whether `group_id` has already passed atomic engine admission or trust
    /// promotion (so a later cancel must not roll it back).
    pub(super) fn device_link_already_admitted(
        &self,
        group_id: &GroupId,
    ) -> Result<bool, AppError> {
        if self.stored_group(group_id)?.is_some() {
            return Ok(true);
        }
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        if storage
            .device_group(&hex::encode(group_id.as_slice()))?
            .is_some_and(|record| record.trust.is_trusted())
        {
            return Ok(true);
        }
        Ok(storage
            .device_group_move(group_id)?
            .is_some_and(|movement| {
                matches!(
                    movement.phase,
                    storage_sqlite::DeviceGroupMovePhase::Joined
                        | storage_sqlite::DeviceGroupMovePhase::Made
                )
            }))
    }

    /// Replay a persisted device-link cancellation before admitting any Welcome.
    /// If the group or move already committed atomic admission, clear the marker
    /// without rolling back admitted state.
    pub(crate) fn reconcile_pending_device_link_cancel(&mut self) -> Result<(), AppError> {
        let Some(group_id) = self.read_device_link_cancel_marker()? else {
            return Ok(());
        };
        if self.device_link_already_admitted(&group_id)? {
            self.clear_device_link_cancel_marker(Some(&group_id))?;
            return Ok(());
        }
        let withdrew = self.withdraw_confirmed_device_link(&group_id)?;
        if withdrew {
            self.note_durable_cancel_withdrawn(&group_id);
        }
        self.clear_device_link_cancel_marker(Some(&group_id))?;
        Ok(())
    }
}

const DEVICE_LINK_CANCEL_FILE: &str = ".device-link-cancel.json";
const DEVICE_LINK_CANCEL_VERSION: u8 = 1;
const MAX_DEVICE_LINK_CANCEL_BYTES: u64 = 4 * 1024;

#[derive(Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
struct PendingDeviceLinkCancel {
    version: u8,
    group_id_hex: String,
}

fn parse_device_link_cancel_bytes(bytes: &[u8]) -> Option<GroupId> {
    if bytes.len() as u64 > MAX_DEVICE_LINK_CANCEL_BYTES {
        return None;
    }
    let marker: PendingDeviceLinkCancel = serde_json::from_slice(bytes).ok()?;
    if marker.version != DEVICE_LINK_CANCEL_VERSION {
        return None;
    }
    let group_bytes = hex::decode(&marker.group_id_hex).ok()?;
    if group_bytes.is_empty() {
        return None;
    }
    Some(GroupId::new(group_bytes))
}

fn ensure_not_non_regular_target(path: &std::path::Path) -> Result<(), AppError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_file() => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "device-link cancel marker path must be a regular file",
        )
        .into()),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn linked_device(
    slot: DeviceSlotId,
    entry: DeviceEntryV1,
    own_slot: Option<&DeviceSlotId>,
) -> LinkedDevice {
    LinkedDevice {
        slot_id_hex: hex::encode(slot),
        is_this_device: own_slot == Some(&slot),
        label: entry.label,
        client: entry.client,
        platform: entry.platform,
        linked_at: entry.linked_at,
        linked_by_slot_id_hex: entry.linked_by.map(hex::encode),
        status: match entry.status {
            DeviceStatusV1::Active => LinkedDeviceStatus::Active,
            DeviceStatusV1::Inactive => LinkedDeviceStatus::Inactive,
            DeviceStatusV1::Leaving => LinkedDeviceStatus::Leaving,
            DeviceStatusV1::Moved => LinkedDeviceStatus::Moved,
        },
        add_to_all_chats: entry.settings.add_to_all_chats,
        bring_history: entry.settings.bring_history,
        keep_while_inactive: entry.settings.keep_while_inactive,
        last_active_at: None,
        inactive: false,
        removal_pending: false,
    }
}

fn requires_roster(group: &Group) -> bool {
    group
        .required_capabilities
        .app_components
        .contains(DEVICE_ROSTER_COMPONENT_ID)
}

/// The only ciphersuite a first link founds the device group at: this
/// device's strongest supported suite. Once post-quantum is enabled (`0x0020`
/// supported) that is
/// `0x0020`, with no classical fallback; otherwise it is `0x0001`, as before
/// (mdk#4237).
pub(crate) fn device_group_founding_ciphersuite(supported_ciphersuites: &[u16]) -> u16 {
    marmot_session::preferred_ciphersuite_ids(supported_ciphersuites)
        .first()
        .copied()
        .unwrap_or(cgka_traits::DEFAULT_CIPHERSUITE_ID)
}

/// What a device group founded at `ciphersuite` requires of the device a
/// first link adds, before the group exists: routing and the roster, and at a
/// post-quantum suite also account-devices (`0x800d`) and the v3 account proof
/// (`0x8011`) (marmot#562 §1). Creation checks the rest.
pub(crate) fn device_group_founding_profile(ciphersuite: u16) -> GroupCapabilities {
    let mut app_components =
        AppComponentSet::new([DEVICE_ROSTER_COMPONENT_ID, NOSTR_ROUTING_COMPONENT_ID]);
    if marmot_session::is_post_quantum_ciphersuite_id(ciphersuite) {
        app_components.insert(ACCOUNT_DEVICES_COMPONENT_ID);
        app_components.insert(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
    }
    GroupCapabilities {
        app_components,
        ..GroupCapabilities::default()
    }
}

/// Outcome of resolving a published KeyPackage slot to its canonical device
/// roster slot (`0x0001` primary slot).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CanonicalSlotResolution {
    Resolved(DeviceSlotId),
    MissingPrimary,
    AmbiguousPrimary,
}

/// Resolve a validated KeyPackage slot publication to the canonical device
/// roster slot (`0x0001` primary slot). For `0x0001` KeyPackages,
/// `published_slot` is the slot directly. For non-`0x0001` KeyPackages
/// published under a derived secondary suite slot `d_s`, find the unique
/// valid `0x0001` primary KeyPackage of the same account whose
/// `derive_suite_slot(d_primary, cs) == d_s` and whose
/// `LeafNode.capabilities.ciphersuites` advertises `cs`.
pub(crate) fn resolve_canonical_roster_slot(
    account_id_hex: &str,
    published_slot: DeviceSlotId,
    target_ciphersuite: u16,
    all_slots: &[nostr_directory::SlotKeyPackage],
) -> CanonicalSlotResolution {
    if target_ciphersuite == cgka_traits::DEFAULT_CIPHERSUITE_ID {
        return CanonicalSlotResolution::Resolved(published_slot);
    }
    let mut matched_slot: Option<DeviceSlotId> = None;
    for candidate in all_slots {
        if candidate.fetched.account_id_hex != account_id_hex
            || candidate.ciphersuite != cgka_traits::DEFAULT_CIPHERSUITE_ID
            || !candidate
                .advertised_ciphersuites
                .contains(&target_ciphersuite)
        {
            continue;
        }
        let Ok(candidate_slot) = device_slot(&candidate.fetched.key_package_id) else {
            continue;
        };
        if candidate_slot == published_slot
            || cgka_traits::app_components::derive_suite_slot(&candidate_slot, target_ciphersuite)
                != published_slot
        {
            continue;
        }
        match matched_slot {
            Some(prev) if prev != candidate_slot => {
                return CanonicalSlotResolution::AmbiguousPrimary;
            }
            Some(_) => {}
            None => matched_slot = Some(candidate_slot),
        }
    }
    matched_slot.map_or(
        CanonicalSlotResolution::MissingPrimary,
        CanonicalSlotResolution::Resolved,
    )
}

/// A KeyPackage slot as the roster keys it: 32 bytes, the Nostr `d`.
pub(super) fn device_slot(slot_hex: &str) -> Result<DeviceSlotId, AppError> {
    hex::decode(slot_hex)
        .ok()
        .and_then(|bytes| DeviceSlotId::try_from(bytes).ok())
        .ok_or(AppError::DeviceGroupRefused("slot_unavailable"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot_key_package(
        account_id_hex: &str,
        slot: DeviceSlotId,
        ciphersuite: u16,
        advertised_ciphersuites: Vec<u16>,
    ) -> nostr_directory::SlotKeyPackage {
        nostr_directory::SlotKeyPackage {
            fetched: nostr_directory::FetchedKeyPackage {
                account_id_hex: account_id_hex.to_owned(),
                key_package: KeyPackage::new(Vec::new()),
                key_package_id: hex::encode(slot),
                key_package_ref_hex: String::new(),
                key_package_event_id: String::new(),
                created_at: 1,
                source_relays: Vec::new(),
                relay_lists: nostr_directory::AccountRelayListStatus::empty(),
            },
            client: None,
            ciphersuite,
            advertised_ciphersuites,
            leaf_signature_key: Vec::new(),
            fresh: true,
        }
    }

    #[test]
    fn resolve_canonical_roster_slot_resolves_primary_and_rejects_missing_or_unadvertised() {
        const PQ_SUITE: u16 = 0x0020;
        let account = "aa".repeat(32);
        let other_account = "bb".repeat(32);
        let d_primary: DeviceSlotId = [0x11; 32];
        let d_s = cgka_traits::app_components::derive_suite_slot(&d_primary, PQ_SUITE);

        assert_eq!(
            resolve_canonical_roster_slot(
                &account,
                d_primary,
                cgka_traits::DEFAULT_CIPHERSUITE_ID,
                &[],
            ),
            CanonicalSlotResolution::Resolved(d_primary)
        );
        assert_eq!(
            resolve_canonical_roster_slot(&account, d_s, PQ_SUITE, &[]),
            CanonicalSlotResolution::MissingPrimary
        );

        let wrong_account = slot_key_package(
            &other_account,
            d_primary,
            cgka_traits::DEFAULT_CIPHERSUITE_ID,
            vec![cgka_traits::DEFAULT_CIPHERSUITE_ID, PQ_SUITE],
        );
        let unadvertised = slot_key_package(
            &account,
            d_primary,
            cgka_traits::DEFAULT_CIPHERSUITE_ID,
            vec![cgka_traits::DEFAULT_CIPHERSUITE_ID],
        );
        let non_primary_suite = slot_key_package(&account, d_primary, PQ_SUITE, vec![PQ_SUITE]);
        assert_eq!(
            resolve_canonical_roster_slot(
                &account,
                d_s,
                PQ_SUITE,
                &[wrong_account, unadvertised, non_primary_suite],
            ),
            CanonicalSlotResolution::MissingPrimary
        );

        let valid_primary = slot_key_package(
            &account,
            d_primary,
            cgka_traits::DEFAULT_CIPHERSUITE_ID,
            vec![cgka_traits::DEFAULT_CIPHERSUITE_ID, PQ_SUITE],
        );
        let secondary = slot_key_package(&account, d_s, PQ_SUITE, vec![PQ_SUITE]);
        assert_eq!(
            resolve_canonical_roster_slot(
                &account,
                d_s,
                PQ_SUITE,
                &[valid_primary.clone(), valid_primary, secondary],
            ),
            CanonicalSlotResolution::Resolved(d_primary)
        );
    }
}
