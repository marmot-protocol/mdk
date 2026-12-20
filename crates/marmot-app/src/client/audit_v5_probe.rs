//! Bounded Welcome observations from the normal app operation path. When a v5
//! recorder is enabled, the same events are written by its source/session;
//! tests can inspect a private in-memory probe without changing product flow.
//!
//! A received envelope, its actual transport peel, and a committed app
//! checkpoint are distinct evidence boundaries. The sender's Welcome rows,
//! preparation and publication alike, are the account runtime's; the probe
//! records a created group's baseline.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use cgka_traits::engine::OutboundWelcome;
use cgka_traits::error::PeelerError;
use cgka_traits::group::{Group, ProtocolProfile};
use cgka_traits::ingest::PeeledMessage;
use cgka_traits::peeler::InboxSealer;
use cgka_traits::types::MemberId;
use cgka_traits::{GroupEvent, TransportMessage};
use marmot_forensics::v5::*;
use transport_nostr_peeler::AccountGiftWrap;
use transport_nostr_peeler::{NostrInboxSealer, NostrTransportEvent, WelcomePeelProvenance};

use crate::AppGroupRecord;

const MAX_ROWS: usize = 128;
const MAX_BYTES: usize = 256 * 1024;
const MAX_PENDING: usize = 64;

/// One selected AppClient delivery episode. The app arms it before engine
/// ingress and drains it immediately after. No source/session lives here.
#[derive(Default)]
pub(crate) struct PeelSlot {
    armed: Option<(Vec<u8>, LocalId, NostrEventRef)>,
    completed: Option<PeelCompletion>,
    private_control: bool,
}

pub(crate) struct PeelCompletion {
    pub receive_id: LocalId,
    pub outer: NostrEventRef,
    pub result: UnwrapResult,
    pub reason: Option<UnwrapReason>,
    pub provenance: Option<WelcomePeelProvenance>,
    pub elapsed_us: u64,
}

impl PeelSlot {
    pub(crate) fn arm(&mut self, message: &TransportMessage, receive: (LocalId, NostrEventRef)) {
        self.armed = Some((message.id.as_slice().to_vec(), receive.0, receive.1));
        self.completed = None;
        self.private_control = false;
    }

    pub(crate) fn take(&mut self) -> (bool, Option<PeelCompletion>) {
        self.armed = None;
        (
            std::mem::take(&mut self.private_control),
            self.completed.take(),
        )
    }
}

/// App-owned inbox boundary: apply invitation policy only after the one
/// authenticated inner decode, and observe that same peel without repeating it.
pub(crate) struct ProbeSealer {
    pub inner: NostrInboxSealer,
    pub slot: Arc<Mutex<PeelSlot>>,
    pub storage: storage_sqlite::SqliteAppStorage,
    pub account_storage: Option<storage_sqlite::SqliteAccountStorage>,
    /// Takes the pairing messages among the gift wraps to the account.
    pub pairing: Option<super::device_pairing::PairingInbox>,
}

impl ProbeSealer {
    /// Open a gift wrap to the account once: a Welcome peels as before, and
    /// a pairing message goes to the pairing inbox and recovery keeps its
    /// authenticated control payload. Other rumors are still refused.
    async fn open_welcome(
        &self,
        msg: &TransportMessage,
    ) -> Result<(PeeledMessage, Option<WelcomePeelProvenance>), PeelerError> {
        let opened = self.inner.open_account_gift_wrap(msg).await?;
        if let AccountGiftWrap::Other(unwrapped) = &opened {
            // Remember the authenticated inner kind before the engine
            // refuses this non-Welcome, even when pairing is disabled or
            // its content cannot be admitted to the pairing inbox.
            if marmot_pairing::PAIRING_KINDS.contains(&unwrapped.rumor.kind.as_u16()) {
                self.slot.lock().unwrap().private_control = true;
            }
            if let Some(pairing) = &self.pairing {
                pairing.offer(unwrapped);
            }
        }
        let (peeled, mut provenance) = opened.into_welcome()?;
        if let Some(prov) = provenance.as_mut()
            && prov.key_package_event_id.is_none()
            && let Some(kp_ref) = prov.key_package_ref.as_deref()
            && let Some(account_storage) = &self.account_storage
            && let Ok(lifecycles) =
                cgka_traits::storage::MaintenanceStorage::list_key_package_lifecycles(
                    account_storage,
                )
            && let Some((event_id, _)) = lifecycles
                .iter()
                .flat_map(|(_, state)| state.held_publications())
                .find(|(_, held_ref)| *held_ref == kp_ref)
            && let Ok(bytes) = <[u8; 32]>::try_from(event_id.as_slice())
        {
            prov.key_package_event_id = Some(bytes);
        }
        Ok((peeled, provenance))
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl InboxSealer for ProbeSealer {
    async fn unseal(&self, msg: &TransportMessage) -> Result<PeeledMessage, PeelerError> {
        let started = Instant::now();
        let result = self
            .open_welcome(msg)
            .await
            .and_then(|(peeled, provenance)| {
                // The caller holds the account policy lock through admission and
                // projection. Only an authenticated sender-identified Welcome checks
                // blocklists prior to MLS processing; `kind 442` Welcomes authenticate
                // their author inside MLS and check `WelcomeAuthorBlockChecker` there.
                if matches!(
                    &peeled.content,
                    cgka_traits::PeeledContent::Welcome {
                        pq_welcome: None,
                        ..
                    }
                ) {
                    let sender = peeled
                        .sender
                        .as_ref()
                        .ok_or(PeelerError::InvalidSignature)?;
                    let blocked = self
                        .storage
                        .is_user_blocked(&hex::encode(sender.as_slice()))
                        .map_err(|_| {
                            PeelerError::Backend("Welcome policy storage failed".into())
                        })?;
                    if blocked {
                        self.storage
                            .dismiss_blocked_welcome(&hex::encode(msg.id.as_slice()))
                            .map_err(|_| {
                                PeelerError::Backend("Welcome dismissal storage failed".into())
                            })?;
                        return Err(PeelerError::WrongRecipient);
                    }
                }
                Ok((peeled, provenance))
            });
        let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        let mut slot = self.slot.lock().unwrap();
        // Retain the already authenticated classification even without audit
        // capture, and even if runtime recovery processing subsequently fails.
        slot.private_control |= matches!(&result, Ok((peeled, _))
            if matches!(&peeled.content, cgka_traits::PeeledContent::GroupRecovery { .. }));
        if let Some((id, receive_id, outer)) = slot.armed.take()
            && id == msg.id.as_slice()
            && !slot.private_control
        {
            let (outcome, reason, provenance) = match &result {
                Ok((_, provenance)) => (UnwrapResult::Validated, None, provenance.clone()),
                Err(error) => {
                    let (outcome, reason) = match error {
                        PeelerError::WrongRecipient
                        | PeelerError::NotAddressedToThisDevice
                        | PeelerError::LegacyWelcomeRejected => {
                            (UnwrapResult::Rejected, UnwrapReason::WrongRecipient)
                        }
                        PeelerError::InvalidSignature => {
                            (UnwrapResult::Rejected, UnwrapReason::InvalidSignature)
                        }
                        PeelerError::Malformed(_) => {
                            (UnwrapResult::Rejected, UnwrapReason::InvalidEncoding)
                        }
                        PeelerError::DecryptFailed => {
                            (UnwrapResult::Failed, UnwrapReason::UnwrapFailed)
                        }
                        PeelerError::MissingContext { .. }
                        | PeelerError::Storage(_)
                        | PeelerError::Backend(_) => {
                            (UnwrapResult::Failed, UnwrapReason::InternalFailed)
                        }
                        PeelerError::StaleEpoch { .. } | PeelerError::WrapFailed(_) => {
                            (UnwrapResult::Failed, UnwrapReason::Unclassified)
                        }
                    };
                    (outcome, Some(reason), None)
                }
            };
            slot.completed = Some(PeelCompletion {
                receive_id,
                outer,
                result: outcome,
                reason,
                provenance,
                elapsed_us,
            });
        }
        result.map(|(peeled, _)| peeled)
    }

    async fn seal_welcome(
        &self,
        welcome: &OutboundWelcome,
    ) -> Result<TransportMessage, PeelerError> {
        self.inner.seal_welcome(welcome).await
    }

    async fn seal_welcome_with_pow(
        &self,
        welcome: &OutboundWelcome,
        pow_difficulty: u8,
    ) -> Result<TransportMessage, PeelerError> {
        self.inner
            .seal_welcome_with_pow(welcome, pow_difficulty)
            .await
    }

    async fn seal_welcome_for_pow(
        &self,
        welcome: &OutboundWelcome,
        pow_difficulty: u8,
    ) -> Result<(TransportMessage, Option<Vec<u8>>), PeelerError> {
        self.inner
            .seal_welcome_for_pow(welcome, pow_difficulty)
            .await
    }

    async fn rewrap_welcome_with_pow(
        &self,
        message: &TransportMessage,
        rewrap_material: Option<&[u8]>,
        pow_difficulty: u8,
    ) -> Result<Option<TransportMessage>, PeelerError> {
        self.inner
            .rewrap_welcome_with_pow(message, rewrap_material, pow_difficulty)
            .await
    }

    fn message_pow_difficulty(&self, message: &TransportMessage) -> u8 {
        self.inner.message_pow_difficulty(message)
    }

    async fn seal_group_recovery(
        &self,
        message: &cgka_traits::GroupRecoveryMessage,
        recipient: &MemberId,
    ) -> Result<TransportMessage, PeelerError> {
        self.inner.seal_group_recovery(message, recipient).await
    }

    fn sealed_welcome_len(&self, welcome: &OutboundWelcome) -> usize {
        self.inner.sealed_welcome_len(welcome)
    }

    fn sealed_welcome_len_with_pow(&self, welcome: &OutboundWelcome, pow_difficulty: u8) -> usize {
        self.inner
            .sealed_welcome_len_with_pow(welcome, pow_difficulty)
    }

    fn sealed_welcome_content_len(&self, welcome: &OutboundWelcome) -> usize {
        self.inner.sealed_welcome_content_len(welcome)
    }
}

pub(crate) struct WelcomeProbe {
    source: SourceRef,
    session: SessionId,
    producer: Producer,
    started: Instant,
    seq: u64,
    next_id: u64,
    bytes: usize,
    pub(super) rows: Vec<Record>,
    live: bool,
    pending_live: Vec<(Option<GroupRef>, Event)>,
    // Only origins observed at an actual projection path are eligible. Absence
    // of a receive row never implies local replay or successful computation.
    projections: BTreeMap<String, UpdateCause>,
    pub(super) dropped: usize,
    pub(super) invalid: usize,
    #[cfg(test)]
    pub(super) reject_checkpoints: bool,
}

pub(super) struct PendingUpdate {
    group: GroupRef,
    outer: NostrEventRef,
    cause: UpdateCause,
    invite: InviteState,
    projection_key: Option<String>,
}

impl PendingUpdate {
    fn for_group(group: &AppGroupRecord, cause: UpdateCause) -> Option<Self> {
        // This is persisted engine-derived Welcome provenance, never a group
        // routing id or a caller-supplied substitute for the outer event id.
        let welcome_id = hex::decode(group.via_welcome_message_id_hex.as_ref()?).ok()?;
        let id: [u8; 32] = welcome_id.try_into().ok()?;
        Some(Self {
            group: GroupRef::from_group_id(&hex::decode(&group.group_id_hex).ok()?).ok()?,
            outer: NostrEventRef::from_validated_event_id(&id),
            cause,
            invite: if group.pending_confirmation {
                InviteState::PendingConfirmation
            } else {
                InviteState::Accepted
            },
            projection_key: None,
        })
    }
}

impl WelcomeProbe {
    pub(super) fn new(source: SourceRef, session: SessionId, producer: Producer) -> Self {
        Self {
            source,
            session,
            producer,
            started: Instant::now(),
            seq: 0,
            next_id: 0,
            bytes: 0,
            rows: Vec::new(),
            live: false,
            pending_live: Vec::new(),
            projections: BTreeMap::new(),
            dropped: 0,
            invalid: 0,
            #[cfg(test)]
            reject_checkpoints: false,
        }
    }

    pub(crate) fn live() -> Self {
        let mut probe = Self::new(
            "00".repeat(16).try_into().expect("valid placeholder"),
            "00".repeat(16).try_into().expect("valid placeholder"),
            Producer {
                mdk_revision: None,
                build_profile: BuildProfile::Debug,
                platform: Platform::Other,
                host_build: None,
            },
        );
        probe.live = true;
        probe
    }

    pub(super) fn take_live_events(&mut self) -> Vec<(Option<GroupRef>, Event)> {
        std::mem::take(&mut self.pending_live)
    }

    fn local_id(&mut self) -> LocalId {
        self.next_id += 1;
        format!("{:032x}", self.next_id).try_into().unwrap()
    }

    fn record(&mut self, group_ref: Option<GroupRef>, event: Event) {
        if self.live {
            if self.pending_live.len() < MAX_ROWS {
                self.pending_live.push((group_ref, event));
            } else {
                self.dropped += 1;
            }
            return;
        }
        self.seq += 1;
        let row = Record::new(RecordFields {
            schema_version: SchemaVersion::V5,
            source_ref: self.source.clone(),
            session_id: self.session.clone(),
            seq: self.seq.into(),
            wall_time_ms: i64::try_from(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_millis(),
            )
            .unwrap()
            .into(),
            mono_us: u64::try_from(self.started.elapsed().as_micros())
                .unwrap()
                .into(),
            producer: self.producer.clone(),
            group_ref,
            event,
        });
        let Ok(row) = row else {
            self.invalid += 1;
            return;
        };
        let size = row.to_json().unwrap().len();
        if self.rows.len() == MAX_ROWS || self.bytes + size > MAX_BYTES {
            self.dropped += 1;
            return;
        }
        self.bytes += size;
        self.rows.push(row);
    }

    pub(super) fn observe(
        &mut self,
        message: &TransportMessage,
    ) -> Option<(LocalId, NostrEventRef)> {
        // Validate the NIP-01 hash and envelope before deriving a Nostr reference.
        // This is not signature/decryption evidence. The normal peeler still
        // owns those decisions, and probe failure never changes admission.
        let validated = NostrTransportEvent::from_transport_message(message)
            .and_then(|event| event.to_transport_message());
        let Ok(validated) = validated else {
            self.invalid += 1;
            return None;
        };
        if validated.id != message.id {
            self.invalid += 1;
            return None;
        }
        let Ok(id) = <[u8; 32]>::try_from(validated.id.as_slice()) else {
            self.invalid += 1;
            return None;
        };
        let receive_id = self.local_id();
        let outer = NostrEventRef::from_validated_event_id(&id);
        // Allocate the receipt episode now, but record it only after the
        // normal peeler distinguishes a Welcome (or peel failure) from control.
        Some((receive_id, outer))
    }

    pub(super) fn unwrapped(&mut self, completion: PeelCompletion) {
        self.record(
            None,
            Event::WelcomeObserved(WelcomeObserved {
                receive_id: completion.receive_id.clone(),
                outer_event_ref: completion.outer.clone(),
                // The app drain does not expose a reliable live/history distinction.
                acquisition: Acquisition::Unknown,
                endpoint_ref: None,
                fetch_id: None,
            }),
        );
        self.record(
            None,
            Event::WelcomeUnwrapped(WelcomeUnwrapped {
                receive_id: completion.receive_id,
                outer_event_ref: completion.outer,
                result: completion.result,
                rumor_event_ref: completion
                    .provenance
                    .as_ref()
                    .map(|p| NostrEventRef::from_validated_event_id(&p.rumor_event_id)),
                key_package_event_ref: completion
                    .provenance
                    .as_ref()
                    .and_then(|p| p.key_package_event_id.as_ref())
                    .map(NostrEventRef::from_validated_event_id),
                reason: completion.reason,
                elapsed_us: Some(completion.elapsed_us.into()),
            }),
        );
    }

    /// The matching GroupJoined was durably journaled in the engine's join
    /// transaction. The copy-install epoch is written there too; a buffered
    /// group message can advance `group.epoch` before this call returns.
    pub(super) fn joined(&mut self, receive: (LocalId, NostrEventRef), group: &Group) -> bool {
        // A replacement Welcome resets join_epoch to zero. Zero is also the
        // stored unknown-bound sentinel; only equal, known first-join and
        // copy-install epochs establish this subset's initial-join scope.
        if group.protocol_profile != ProtocolProfile::Current
            || group.is_terminal()
            || group.join_epoch.0 == 0
            || group.join_epoch != group.local_copy_install_epoch
        {
            return false;
        }
        let Ok(group_ref) = GroupRef::from_group_id(group.id.as_slice()) else {
            self.invalid += 1;
            return false;
        };
        self.record(
            Some(group_ref),
            Event::WelcomeJoinFinished(WelcomeJoinFinished {
                receive_id: receive.0,
                outer_event_ref: receive.1,
                result: JoinResult::Joined,
                reason: None,
                epoch: Some(group.local_copy_install_epoch.0.into()),
                engine_commit: EngineCommit::Committed,
                elapsed_us: None,
            }),
        );
        true
    }

    /// Snapshot the authoritative stored roster once at a canonical create or
    /// join boundary. Admin policy read failure is explicit partial coverage.
    /// With `add_leaf_not_afters` (the tree read; `None` when it failed), a
    /// `group_added_leaves` row follows the baseline.
    pub(super) fn baseline(
        &mut self,
        group: &Group,
        admins: Option<&[[u8; 32]]>,
        add_leaf_not_afters: Option<&HashMap<MemberId, u64>>,
        reason: BaselineReason,
        cause_outer_event_ref: Option<NostrEventRef>,
    ) {
        if group.protocol_profile != ProtocolProfile::Current || group.is_terminal() {
            return;
        }
        let Ok(group_ref) = GroupRef::from_group_id(group.id.as_slice()) else {
            return;
        };
        let mut invalid_member_identity = false;
        let mut members = group
            .members
            .iter()
            .filter_map(|member| {
                let member_ref = match MemberRef::from_member_identity(member.id.as_slice()) {
                    Ok(member_ref) => member_ref,
                    Err(_) => {
                        invalid_member_identity = true;
                        return None;
                    }
                };
                let admin = admins.and_then(|admins| {
                    let id: [u8; 32] = member.id.as_slice().try_into().ok()?;
                    Some(admins.contains(&id))
                });
                Some(BaselineMember { member_ref, admin })
            })
            .collect::<Vec<_>>();
        // One entry per account: an account with several devices holds
        // several leaves, which is not an identity fault.
        members.sort_by(|a, b| a.member_ref.cmp(&b.member_ref));
        members.dedup_by(|a, b| a.member_ref == b.member_ref);
        let member_count = u32::try_from(crate::groups::member_account_count(&group.members)).ok();
        let mut limitations = Vec::new();
        if invalid_member_identity {
            limitations.push(Limitation::MemberIdentityInvalid);
        }
        if members.len() > MAX_MEMBERS {
            members.truncate(MAX_MEMBERS);
            limitations.push(Limitation::MemberLimit);
        }
        if admins.is_none() || members.iter().any(|member| member.admin.is_none()) {
            limitations.push(Limitation::AdminPolicyUnavailable);
        }
        let members_complete = member_count == Some(members.len() as u32);
        self.record(
            Some(group_ref.clone()),
            Event::GroupBaseline(GroupBaseline {
                reason,
                cause_outer_event_ref,
                epoch: Some(group.epoch.0.into()),
                basis: if reason == BaselineReason::Created {
                    Basis::Founding {}
                } else {
                    Basis::Unavailable {}
                },
                members,
                member_count,
                members_complete,
                limitations: limitations.clone(),
                capture: if limitations.is_empty() && members_complete {
                    Capture::Complete
                } else {
                    Capture::Partial
                },
            }),
        );
        if let Some(not_afters) = add_leaf_not_afters {
            let mut members = not_afters
                .iter()
                .filter_map(|(id, not_after)| {
                    Some(AddedLeafMember {
                        member_ref: MemberRef::from_member_identity(id.as_slice()).ok()?,
                        add_leaf_not_after: (*not_after).into(),
                    })
                })
                .collect::<Vec<_>>();
            // Past the limit, keep the earliest lifetimes: those are the
            // ones holding invites back.
            members.sort_by(|a, b| {
                (a.add_leaf_not_after.get(), &a.member_ref)
                    .cmp(&(b.add_leaf_not_after.get(), &b.member_ref))
            });
            let members_complete = members.len() <= MAX_MEMBERS;
            members.truncate(MAX_MEMBERS);
            members.sort_by(|a, b| a.member_ref.cmp(&b.member_ref));
            self.record(
                Some(group_ref),
                Event::GroupAddedLeaves(GroupAddedLeaves {
                    reason,
                    epoch: group.epoch.0.into(),
                    members,
                    members_complete,
                }),
            );
        }
    }

    /// Counts the selected stored groups and read failures without claiming
    /// that a later recorder write was durable.
    pub(super) fn baseline_inventory(
        &mut self,
        reason: BaselineReason,
        counts: Option<(u32, u32, u32, u32)>,
    ) {
        let (eligible_group_count, selected_group_count, omitted_by_limit_count, failed_read_count) =
            match counts {
                Some((eligible, selected, omitted, failed)) => {
                    (Some(eligible), Some(selected), Some(omitted), Some(failed))
                }
                None => (None, None, None, None),
            };
        self.record(
            None,
            Event::GroupBaselineInventory(GroupBaselineInventory {
                reason,
                eligible_group_count,
                selected_group_count,
                omitted_by_limit_count,
                failed_read_count,
            }),
        );
    }

    pub(super) fn projected(&mut self, event: &GroupEvent, cause: UpdateCause) {
        if let GroupEvent::GroupJoined { via_welcome, .. } = event {
            let key = hex::encode(via_welcome.as_slice());
            if self.projections.len() < MAX_PENDING || self.projections.contains_key(&key) {
                self.projections.insert(key, cause);
            } else {
                self.dropped += 1;
            }
        }
    }

    // Attribute acceptance at the same checkpoint as Welcome projection work.
    // If the operation rolls its candidate back, restore the prior origin too.
    pub(super) fn begin_confirmation(
        &mut self,
        group: &AppGroupRecord,
    ) -> Option<(String, Option<UpdateCause>)> {
        let key = group.via_welcome_message_id_hex.clone()?;
        if self.projections.len() == MAX_PENDING && !self.projections.contains_key(&key) {
            self.dropped += 1;
            return None;
        }
        let previous = self
            .projections
            .insert(key.clone(), UpdateCause::InviteConfirmation);
        Some((key, previous))
    }

    pub(super) fn rollback_confirmation(&mut self, origin: (String, Option<UpdateCause>)) {
        let (key, previous) = origin;
        if let Some(cause) = previous {
            self.projections.insert(key, cause);
        } else {
            self.projections.remove(&key);
        }
    }

    pub(super) fn pending_updates(
        &self,
        groups: &[AppGroupRecord],
        dirty: &HashSet<String>,
    ) -> Vec<PendingUpdate> {
        groups
            .iter()
            .filter_map(|group| {
                if !dirty.contains(&group.group_id_hex) {
                    return None;
                }
                let key = group.via_welcome_message_id_hex.as_ref()?;
                let cause = *self.projections.get(key)?;
                let mut update = PendingUpdate::for_group(group, cause)?;
                update.projection_key = Some(key.clone());
                Some(update)
            })
            .collect()
    }

    pub(super) fn finish_checkpoint(
        &mut self,
        updates: Vec<PendingUpdate>,
        success: bool,
        known_before_commit: bool,
    ) {
        for update in updates {
            let update_id = self.local_id();
            self.record(
                Some(update.group),
                Event::AppGroupUpdateFinished(AppGroupUpdateFinished {
                    update_id,
                    outer_event_ref: update.outer,
                    cause: update.cause,
                    compute: Compute::Completed,
                    checkpoint: if success {
                        Checkpoint::Committed
                    } else if known_before_commit {
                        Checkpoint::FailedBeforeCommit
                    } else {
                        Checkpoint::Unknown
                    },
                    invite_state: if success {
                        update.invite
                    } else {
                        InviteState::Unknown
                    },
                    reason: (!success).then_some(UpdateReason::Unclassified),
                    // No misleading ingest-to-checkpoint timing: this slice has not
                    // instrumented the complete computation/checkpoint interval.
                    elapsed_us: None,
                }),
            );
            if success && let Some(key) = update.projection_key {
                self.projections.remove(&key);
            }
        }
    }
}

#[cfg(test)]
mod tests;
