//! Same-account Adds and Removes for `SendIntent::AddOwnAccountDevices` and
//! `SendIntent::RemoveOwnAccountDevices` (account-devices-v1.md,
//! "Same-account operations"; mdk#2628 item 2.1e).
//!
//! In a group that requires `marmot.group.account-devices.v1`, a device adds
//! KeyPackages of its own account, or removes other leaves of its account,
//! without admin authority. The Commit carries every proposal by value and
//! nothing else. Its builder never reads the proposal store, so proposals
//! pending in the group stay pending: OpenMLS's own Add and Remove would
//! commit them by reference, which no same-account Commit may do.
//!
//! The checks before staging only name the reason for a refusal. The decision
//! is [`crate::commit_class`]'s, on the parent state replay reads: a Commit it
//! does not call same-account is refused before anything is recorded or
//! published, whoever commits it. An admin gets the same answer, and so does
//! every committer in a group that does not require the component.
//!
//! A same-account Add adds siblings, each with a private KeyPackage it handed
//! this device (device-group.md, "Sibling Welcomes"). Each added sibling gets
//! a sibling Welcome, staged with the Commit as an Invite's Welcome is and
//! owed once it confirms, but never a transport message: the host sends it as
//! a kind-461 message in the device group. A published KeyPackage of this
//! account never adds a sibling (mdk#2628 D14).
//! Like a self-update, neither intent keeps an `OwnCommitIntent`: when branch
//! selection supersedes one, nothing re-issues it (mdk#1734).
//!
//! Source-bound rejoin shares the by-value member-edit builder below. Its
//! source checks and durable publish lifecycle remain in maintenance/send;
//! the same staged classifier authorizes the resulting atomic Remove+Add.

use crate::commit_class::CommitClass;
use crate::engine::Engine;
use crate::private_key_packages::SiblingWelcome;
use crate::provider::EngineOpenMlsProvider;
use crate::ratchet_tree_custody::{UNRELEASED, accept_handoff, settle_blob, sibling_delivery_tree};
use cgka_traits::app_components::{
    DeviceRosterV1, DeviceSlotId, MAX_LEAVES_PER_ACCOUNT, valid_sibling_welcome_relays,
};
use cgka_traits::engine::{
    ForwardedInvitation, KeyPackage, SendIntent, SendResult, SiblingKeyPackage,
};
use cgka_traits::engine_state::{EpochState, InvalidTransition};
use cgka_traits::error::{EngineError, SiblingAddRefusal};
use cgka_traits::message::{
    MessageRecord, MessageState, SiblingWelcomeOrigin, StoredMessagePayload,
};
use cgka_traits::ratchet_tree_reference::{
    OutboundRatchetTreeBlobState, OutboundRatchetTreeMode, RatchetTreeReference,
};
use cgka_traits::storage::{StorageError, StorageProvider};
use cgka_traits::transport::{EncryptedPayload, Timestamp};
use cgka_traits::types::{EpochId, GroupId, MemberId, MessageId};
use openmls::group::MlsGroup;
use openmls::prelude::{LeafNodeIndex, MlsMessageOut};
use openmls_traits::OpenMlsProvider as _;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use tls_codec::Serialize as _;

const ADD: &str = "AddOwnAccountDevices";
const REMOVE: &str = "RemoveOwnAccountDevices";

/// Read-only inspection of outbound sibling Welcomes for scheduling checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwedSiblingWelcomePeek {
    /// Ready, non-expired sibling Welcomes that may be sent now.
    pub owed: Vec<OwedSiblingWelcome>,
    /// Whether any `OutboundSiblingWelcome` row (ready, held, or unretired)
    /// exists in `MessageState::Sent`. When `false`, no in-memory state
    /// transition can make a sibling Welcome owed without a `cgka_messages`
    /// storage write.
    pub has_stored_rows: bool,
}

/// What every sibling Welcome of one Add carries besides its own fields,
/// settled before anything is staged.
pub(crate) struct SiblingWelcomePlan {
    from: DeviceSlotId,
    relays: Vec<String>,
    pub(crate) invitation_generation: Option<[u8; 32]>,
    pub(crate) forwarded: ForwardedInvitation,
}

/// A sibling Welcome plan, or why the Add is refused and the reason it gives.
type CheckedPlan = Result<SiblingWelcomePlan, (SiblingAddRefusal, String)>;

/// A sibling Welcome built for one added KeyPackage, not yet recorded.
pub(crate) struct BuiltSiblingWelcome {
    pub(crate) id: MessageId,
    pub(crate) content: Vec<u8>,
    pub(crate) key_package_ref: Vec<u8>,
    pub(crate) deliver_until: Timestamp,
}

/// A sibling Welcome this device owes: its Commit confirmed, no kind-461
/// message carrying it was published yet, and its KeyPackage's lifetime has
/// not ended ([`Engine::owed_sibling_welcomes`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwedSiblingWelcome {
    /// The Welcome's row id, which each transition names.
    pub id: MessageId,
    /// The chat the Welcome joins.
    pub group_id: GroupId,
    /// The encoded sibling Welcome: a 461's content once base64-encoded. One
    /// that was not released yet names the deadline its ratchet tree gets if
    /// this content is reserved ([`Engine::carry_sibling_welcome`]).
    pub content: Vec<u8>,
    /// The app event id of the 461 sent to carry it, while that send is not
    /// resolved.
    pub carrier: Option<Vec<u8>>,
}

/// Result of a due delivered-Welcome repair check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SiblingWelcomeResendOutcome {
    Rearmed,
    Held,
    Complete,
}

/// Whether a retained sibling Welcome can begin a new carrier delivery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SiblingWelcomeOriginState {
    /// Its originating operation is still canonical and available.
    Ready,
    /// Its group or originating operation is temporarily unavailable.
    Held,
    /// Its origin is terminal, or a legacy row never retained one.
    Withdrawn,
}

/// Convergence can re-adopt a deferred branch. Only a terminal disposition
/// ends the Welcome; mere non-selection must not strand a later winning Add.
fn sibling_commit_origin_state(state: MessageState) -> SiblingWelcomeOriginState {
    match state {
        MessageState::EpochInvalidated | MessageState::Failed => {
            SiblingWelcomeOriginState::Withdrawn
        }
        MessageState::Processed => SiblingWelcomeOriginState::Ready,
        _ => SiblingWelcomeOriginState::Held,
    }
}

/// The row id of the sibling Welcome for the KeyPackage `key_package_ref`
/// that the Commit `commit_id` adds. A KeyPackage added again after its
/// Commit rolled back gets a row per attempt.
fn sibling_welcome_row_id(commit_id: &MessageId, key_package_ref: &[u8]) -> MessageId {
    let mut hasher = Sha256::new();
    hasher.update(b"marmot sibling welcome row v1");
    hasher.update((commit_id.as_slice().len() as u64).to_be_bytes());
    hasher.update(commit_id.as_slice());
    hasher.update(key_package_ref);
    MessageId::new(hasher.finalize().to_vec())
}

impl<S: StorageProvider> Engine<S> {
    /// Variant of `SendIntent::AddOwnAccountDevices` that chooses between
    /// inline ratchet tree delivery and external Blossom reference (`R5`/`R7`).
    pub fn add_own_devices_with_ratchet_tree_mode(
        &mut self,
        group_id: GroupId,
        siblings: Vec<SiblingKeyPackage>,
        forwarded: ForwardedInvitation,
        ratchet_tree_mode: OutboundRatchetTreeMode,
    ) -> Result<SendResult, EngineError> {
        if siblings.is_empty() {
            return Err(EngineError::Other(
                "adding own account devices requires at least one KeyPackage".into(),
            ));
        }
        self.do_send_own_account_devices(
            group_id,
            siblings,
            forwarded,
            Vec::new(),
            ADD,
            ratchet_tree_mode,
        )
    }

    /// Measure the encoded `SiblingWelcome` byte size of an inline
    /// `AddOwnAccountDevices` Commit inside a rolled-back transaction (zero
    /// persistent SQLite/MLS/cache writes), returning `(max_bytes, all_support_0xf2e1)`.
    pub fn measure_inline_sibling_add_welcome(
        &self,
        group_id: &GroupId,
        siblings: &[SiblingKeyPackage],
        forwarded: ForwardedInvitation,
    ) -> Result<(usize, bool), EngineError> {
        if siblings.is_empty() {
            return Ok((0, true));
        }
        enum DryExit {
            Measured(usize, bool),
            Storage(StorageError),
            Engine(EngineError),
        }
        impl From<StorageError> for DryExit {
            fn from(error: StorageError) -> Self {
                Self::Storage(error)
            }
        }
        let account = crate::app_components::admin_pubkey_from_member_id(self.identity.self_id())?;
        let existing = self.live_group_record(group_id)?;
        let key_packages: Vec<KeyPackage> = siblings
            .iter()
            .map(|sibling| sibling.key_package.clone())
            .collect();
        let res = self
            .storage
            .with_transaction(|storage| -> Result<(), DryExit> {
                let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, storage.mls_storage());
                let mut mls_group = self
                    .load_mls_group_in(storage.mls_storage(), group_id)
                    .map_err(DryExit::Engine)?
                    .ok_or_else(|| DryExit::Engine(EngineError::UnknownGroup(group_id.clone())))?;
                if crate::commit_class::classify_member_edit(
                    &mls_group,
                    self.identity.self_id(),
                    self.identity.self_id(),
                )
                .map_err(DryExit::Engine)?
                    != CommitClass::SameAccount
                {
                    return Err(DryExit::Engine(EngineError::InvalidTransition(
                        InvalidTransition {
                            from: "AccountDevicesNotRequired",
                            to: ADD,
                            reason: "the group does not require marmot.group.account-devices.v1",
                        },
                    )));
                }
                let parsed_kps = self
                    .own_account_key_packages(&mls_group, &existing, &key_packages, &account)
                    .map_err(DryExit::Engine)?;
                let sibling_plan = SiblingWelcomePlan {
                    forwarded,
                    ..self
                        .sibling_welcome_plan(&mls_group, siblings)
                        .map_err(DryExit::Engine)?
                };
                let pre_commit_ctx =
                    crate::group_lifecycle::build_group_context_snapshot(&mls_group, &provider)
                        .map_err(DryExit::Engine)?;
                let (commit_out, welcome_out) = self
                    .stage_member_edits_with_ratchet_tree(
                        &mut mls_group,
                        &provider,
                        &parsed_kps,
                        &[],
                        true,
                    )
                    .map_err(DryExit::Engine)?;
                let commit_bytes = commit_out
                    .tls_serialize_detached()
                    .map_err(|e| DryExit::Engine(EngineError::Serialize(format!("{e:?}"))))?;
                let commit_msg = self
                    .peeler
                    .wrap_group_message(
                        &EncryptedPayload {
                            ciphertext: commit_bytes,
                            aad: vec![],
                        },
                        &pre_commit_ctx,
                    )
                    .map_err(|e| DryExit::Engine(EngineError::Peeler(e)))?;
                let welcome = welcome_out.ok_or_else(|| {
                    DryExit::Engine(EngineError::Backend(
                        "sibling dry measure produced no Welcome".into(),
                    ))
                })?;
                let split = crate::welcome_split::SplitWelcome::from_mls_message(&welcome)
                    .map_err(DryExit::Engine)?;
                let built = build_sibling_welcomes_with_ref(
                    &sibling_plan,
                    siblings,
                    &parsed_kps,
                    &split,
                    &commit_msg.id,
                    None,
                )
                .map_err(DryExit::Engine)?;
                let max_bytes = built.iter().map(|w| w.content.len()).max().unwrap_or(0);
                let all_support = parsed_kps.iter().all(
                    crate::ratchet_tree_custody::mls_key_package_supports_ratchet_tree_reference,
                );
                let _ = mls_group.clear_pending_commit(provider.storage());
                Err(DryExit::Measured(max_bytes, all_support))
            });
        match res {
            Err(DryExit::Measured(bytes, all_support)) => Ok((bytes, all_support)),
            Err(DryExit::Storage(err)) => Err(err.into()),
            Err(DryExit::Engine(err)) => Err(err),
            Ok(()) => Err(EngineError::Backend(
                "sibling dry measure exited without result".into(),
            )),
        }
    }

    /// Largest encoded `SiblingWelcome` payload staged for `commit_id` in
    /// `group_id`, or `None` when no `StagedSiblingWelcome` rows exist for that
    /// commit.
    pub fn staged_sibling_welcome_max_bytes(
        &self,
        group_id: &GroupId,
        commit_id: &MessageId,
    ) -> Result<Option<usize>, EngineError> {
        let mut max_bytes: Option<usize> = None;
        for record in self.storage.list_openmls_messages_in_states(
            group_id,
            &[MessageState::Sent],
            EpochId(0),
            cgka_traits::storage::OpenMlsContentFilter::NoOpenMlsMessage,
        )? {
            let Ok(payload) = StoredMessagePayload::decode(&record.payload) else {
                continue;
            };
            if let StoredMessagePayload::StagedSiblingWelcome {
                welcome,
                origin_commit_id,
                ..
            } = payload
                && &origin_commit_id == commit_id
            {
                max_bytes = Some(max_bytes.map_or(welcome.len(), |prev| prev.max(welcome.len())));
            }
        }
        Ok(max_bytes)
    }

    /// Refuse now a same-account Add whose siblings a direct send would
    /// refuse now. Run before it is queued, so the sender is answered at
    /// once with nothing written; the drain checks a queued one again when
    /// it prepares it, and refuses it there as `QueuedIntentRefused`.
    pub(crate) fn check_queued_sibling_add(&self, intent: &SendIntent) -> Result<(), EngineError> {
        let SendIntent::AddOwnAccountDevices {
            group_id, siblings, ..
        } = intent
        else {
            return Ok(());
        };
        if siblings.is_empty() {
            return Err(EngineError::Other(
                "adding own account devices requires at least one KeyPackage".into(),
            ));
        }
        let mls_group = self.load_mls_group(group_id)?;
        self.sibling_welcome_plan(&mls_group, siblings).map(|_| ())
    }

    /// Why a same-account Add of `sibling` to `group_id` would be refused
    /// now, or `None` when it would go through (mdk#2628 3.5c). An advisory
    /// read that writes nothing and spends no KeyPackage, so a host can pass
    /// over a chat that would refuse before it takes a KeyPackage for it. It
    /// runs the Add's checks short of staging its Commit, and the account's
    /// leaf limit, which the Commit's own validation would apply; the send
    /// runs them again under the engine lock.
    pub fn sibling_add_refusal(
        &self,
        group_id: &GroupId,
        sibling: &SiblingKeyPackage,
    ) -> Result<Option<SiblingAddRefusal>, EngineError> {
        self.ensure_group_live(group_id)?;
        self.with_mls_group(group_id, |mls_group| {
            if let Some(refusal) = chat_sibling_add_refusal(mls_group, self.identity.self_id())? {
                return Ok(Some(refusal));
            }
            if let Err((refusal, _)) =
                self.checked_sibling_welcome_plan(mls_group, std::slice::from_ref(sibling))?
            {
                return Ok(Some(refusal));
            }
            let account =
                crate::app_components::admin_pubkey_from_member_id(self.identity.self_id())?;
            let existing = self.live_group_record(group_id)?;
            let checked = self
                .own_account_key_packages(
                    mls_group,
                    &existing,
                    std::slice::from_ref(&sibling.key_package),
                    &account,
                )
                .and_then(|parsed| {
                    crate::capability_manager::check_key_packages_carry_profile(
                        existing.protocol_profile,
                        &parsed,
                    )
                });
            match checked {
                Ok(()) => Ok(None),
                Err(EngineError::Storage(error)) => Err(EngineError::Storage(error)),
                Err(_) => Ok(Some(SiblingAddRefusal::KeyPackage)),
            }
        })
    }

    /// Why `group_id` takes no same-account Add of any sibling now, or
    /// `None`: the refusals of [`Self::sibling_add_refusal`] that are facts
    /// about the chat. An advisory read.
    pub fn chat_sibling_add_refusal(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<SiblingAddRefusal>, EngineError> {
        self.ensure_group_live(group_id)?;
        self.with_mls_group(group_id, |mls_group| {
            chat_sibling_add_refusal(mls_group, self.identity.self_id())
        })
    }

    pub(crate) fn do_send_remove_own_account_devices(
        &mut self,
        group_id: GroupId,
        leaf_signature_keys: Vec<Vec<u8>>,
    ) -> Result<SendResult, EngineError> {
        let mut seen = HashSet::new();
        let leaf_signature_keys: Vec<_> = leaf_signature_keys
            .into_iter()
            .filter(|key| seen.insert(key.clone()))
            .collect();
        if leaf_signature_keys.is_empty() {
            return Err(EngineError::Other(
                "removing own account devices requires at least one device".into(),
            ));
        }
        self.do_send_own_account_devices(
            group_id,
            Vec::new(),
            ForwardedInvitation::default(),
            leaf_signature_keys,
            REMOVE,
            OutboundRatchetTreeMode::Inline,
        )
    }

    fn do_send_own_account_devices(
        &mut self,
        group_id: GroupId,
        siblings: Vec<SiblingKeyPackage>,
        forwarded: ForwardedInvitation,
        leaf_signature_keys: Vec<Vec<u8>>,
        intent: &'static str,
        ratchet_tree_mode: OutboundRatchetTreeMode,
    ) -> Result<SendResult, EngineError> {
        let include_ratchet_tree = ratchet_tree_mode == OutboundRatchetTreeMode::Inline;
        if !include_ratchet_tree && siblings.is_empty() {
            return Err(EngineError::Other(
                "external ratchet tree requires at least one added sibling".into(),
            ));
        }
        self.epoch_manager.ensure_pending_space()?;
        let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, self.storage.mls_storage());
        let mut mls_group = self.load_mls_group(&group_id)?;
        if let Some(state) = self.epoch_manager.state(&group_id)
            && !matches!(state, EpochState::Stable { .. })
        {
            return Err(EngineError::InvalidTransition(InvalidTransition {
                from: state.name(),
                to: intent,
                reason: "same-account commit requires Stable",
            }));
        }
        // account-devices-v1.md, "Sender rules": same-account operations need
        // a canonical state that requires the component. A legacy group never
        // does.
        if crate::commit_class::classify_member_edit(
            &mls_group,
            self.identity.self_id(),
            self.identity.self_id(),
        )? != CommitClass::SameAccount
        {
            return Err(EngineError::InvalidTransition(InvalidTransition {
                from: "AccountDevicesNotRequired",
                to: intent,
                reason: "the group does not require marmot.group.account-devices.v1",
            }));
        }
        let account = crate::app_components::admin_pubkey_from_member_id(self.identity.self_id())?;
        let existing = self.live_group_record(&group_id)?;
        let key_packages: Vec<KeyPackage> = siblings
            .iter()
            .map(|sibling| sibling.key_package.clone())
            .collect();
        let parsed_kps =
            self.own_account_key_packages(&mls_group, &existing, &key_packages, &account)?;
        if !include_ratchet_tree
            && !parsed_kps
                .iter()
                .all(crate::ratchet_tree_custody::mls_key_package_supports_ratchet_tree_reference)
        {
            return Err(EngineError::Other(
                "external ratchet tree sibling add requires 0xf2e1 capability".into(),
            ));
        }
        let removed_leaves = own_account_leaves(&mls_group, &leaf_signature_keys, &account)?;
        // The selected tree may have gained this sibling after the caller's
        // presence read or while this intent waited in the queue. Check the
        // device slot before staging, even when its MLS signer changed.
        let sibling_plan = if siblings.is_empty() {
            None
        } else {
            Some(SiblingWelcomePlan {
                forwarded,
                ..self.sibling_welcome_plan(&mls_group, &siblings)?
            })
        };

        let pre_commit_epoch = EpochId(mls_group.epoch().as_u64());
        let pending_commit_guard = self.arm_pending_commit_guard(group_id.clone());
        let pre_commit_ctx =
            crate::group_lifecycle::build_group_context_snapshot(&mls_group, &provider)?;
        let (commit_out, welcome_out) = self.stage_member_edits_with_ratchet_tree(
            &mut mls_group,
            &provider,
            &parsed_kps,
            &removed_leaves,
            include_ratchet_tree,
        )?;
        let staged_commit = mls_group.pending_commit().ok_or_else(|| {
            EngineError::Backend("own account devices produced no pending commit".into())
        })?;
        let class = self.validate_own_commit(&mls_group, &group_id, staged_commit)?;
        if class != CommitClass::SameAccount {
            return Err(EngineError::InvalidTransition(InvalidTransition {
                from: "NotSameAccount",
                to: intent,
                reason: "the commit is not a same-account commit",
            }));
        }
        crate::capability_manager::check_key_packages_carry_profile(
            existing.protocol_profile,
            &parsed_kps,
        )?;
        let commit_bytes = commit_out
            .tls_serialize_detached()
            .map_err(|e| EngineError::Serialize(format!("{e:?}")))?;
        let split_welcome = match (welcome_out, &sibling_plan) {
            (Some(welcome), Some(plan)) => Some((
                crate::welcome_split::SplitWelcome::from_mls_message(&welcome)?,
                plan,
            )),
            (None, None) => None,
            _ => {
                return Err(EngineError::Backend(
                    "own account devices Welcome does not match its Adds".into(),
                ));
            }
        };
        let commit_msg = self
            .peeler
            .wrap_group_message(
                &EncryptedPayload {
                    ciphertext: commit_bytes.clone(),
                    aad: vec![],
                },
                &pre_commit_ctx,
            )
            .map_err(EngineError::Peeler)?;
        let commit_msg =
            crate::message_processor::route_wrapped_group_message(commit_msg, &pre_commit_ctx);
        let sibling_welcomes = match split_welcome {
            Some((welcome, plan)) => build_sibling_welcomes_with_ref(
                plan,
                &siblings,
                &parsed_kps,
                &welcome,
                &commit_msg.id,
                None,
            )?,
            None => Vec::new(),
        };
        let new_epoch = EpochId(pre_commit_epoch.0.saturating_add(1));
        let staged_ratchet_tree_blob = if !include_ratchet_tree {
            let mut added_leaves = Vec::with_capacity(parsed_kps.len());
            for parsed in &parsed_kps {
                let kp_ref = crate::key_package::key_package_ref(parsed)?;
                added_leaves.push(crate::ratchet_tree_custody::StagedAddedLeafInput {
                    invitee_identity: self.identity.self_id().as_slice().to_vec(),
                    key_package_event_id: MessageId::new(kp_ref.as_slice().to_vec()),
                    leaf_signature_key: parsed.leaf_node().signature_key().as_slice().to_vec(),
                    is_own_device: true,
                });
            }
            Some(
                crate::ratchet_tree_custody::build_blob_and_custody_from_staged_commit(
                    &self.crypto,
                    &mls_group,
                    staged_commit,
                    crate::ratchet_tree_custody::StagedRatchetTreeCustody {
                        group_id: &group_id,
                        source_epoch: pre_commit_epoch,
                        target_epoch: new_epoch,
                        origin_commit_id: Some(commit_msg.id.clone()),
                        added_leaves: &added_leaves,
                        created_at: self.wall_clock.now().0,
                    },
                )?,
            )
        } else {
            None
        };
        // `members()` shows the requested leaves while the publish is
        // pending; `confirm_published` and `publish_failed` re-derive the
        // record from MLS state. Every added leaf shares an account with a
        // current one, so the projection goes by leaf, never by account.
        let mut group_record = existing;
        group_record.members = crate::group_lifecycle::marmot_members(&mls_group);
        group_record
            .members
            .retain(|member| !leaf_signature_keys.contains(&member.credential));
        for kp in &parsed_kps {
            group_record.members.push(cgka_traits::group::Member {
                id: crate::identity::validated_member_id_of_leaf(kp.leaf_node())?,
                credential: kp.leaf_node().signature_key().as_slice().to_vec(),
            });
        }

        let prepared_pending = self.prepare_membership_publish(&group_id, pre_commit_epoch)?;

        let content_id = self.storage.with_transaction(|storage| {
            let content_id = self.persist_sent_openmls_message_with_application_stamp(
                &commit_msg,
                commit_bytes.as_slice(),
                &group_id,
                pre_commit_epoch,
                None,
            )?;
            if let Some((blob, custody_records)) = &staged_ratchet_tree_blob {
                storage.put_outbound_ratchet_tree_blob(blob)?;
                storage.put_ratchet_tree_invite_custody(custody_records)?;
            }
            for sibling_welcome in sibling_welcomes {
                self.record_staged_sibling_welcome(
                    sibling_welcome,
                    &commit_msg.id,
                    &group_id,
                    pre_commit_epoch,
                )?;
            }
            storage.put_group_keeping_roster(&group_record)?;
            Ok::<_, EngineError>(content_id)
        })?;
        self.sent_message_ids.insert(commit_msg.id.clone());
        self.sent_message_ids.insert(content_id);

        let pending_ref = self.install_membership_publish(&group_id, prepared_pending, &commit_msg);
        pending_commit_guard.disarm();

        Ok(SendResult::GroupEvolution {
            msg: commit_msg,
            welcomes: Vec::new(),
            pending: pending_ref,
        })
    }

    /// Check the siblings a same-account Add names, as device-group.md
    /// ("Sibling Welcomes") needs them, and settle what their sibling
    /// Welcomes carry. This device must be tagged in the device group it
    /// trusts. Each KeyPackage names no publication (D14) and passes the check
    /// a hand-off from its named slot passes: this account's, single-use,
    /// unexpired, its device tag reading as that slot in that roster, another
    /// roster device whose link that group's tree shows made, one KeyPackage
    /// each. The chat names one to 16 relays for
    /// the new member to fetch from.
    pub(crate) fn sibling_welcome_plan(
        &self,
        mls_group: &MlsGroup,
        siblings: &[SiblingKeyPackage],
    ) -> Result<SiblingWelcomePlan, EngineError> {
        self.checked_sibling_welcome_plan(mls_group, siblings)?
            .map_err(|(_, reason)| EngineError::Other(format!("adding a sibling: {reason}")))
    }

    /// [`Self::sibling_welcome_plan`], with a refusal as its kind and reason
    /// rather than an error; the error is a failed read.
    pub(crate) fn checked_sibling_welcome_plan(
        &self,
        mls_group: &MlsGroup,
        siblings: &[SiblingKeyPackage],
    ) -> Result<CheckedPlan, EngineError> {
        let refused = |refusal, reason: &str| Ok(Err((refusal, reason.to_owned())));
        let Some(own) = self.own_device_tag(&self.storage)? else {
            return refused(
                SiblingAddRefusal::NotTagged,
                "this device is not tagged in a trusted device group",
            );
        };
        // Creation uses this same admission before its first Group record is
        // inserted. A fresh membership has no departure history. All other
        // read failures remain errors; no historical hold is guessed.
        let departed =
            match self.live_group_record(&GroupId::new(mls_group.group_id().as_slice().to_vec())) {
                Ok(group) => group.self_removed_sibling_slots,
                Err(EngineError::Storage(StorageError::NotFound)) => Default::default(),
                Err(error) => return Err(error),
            };
        let made = self
            .own_device_group_made_links(&self.storage, own.roster())?
            .unwrap_or_default();
        let mut slots = HashSet::new();
        for sibling in siblings {
            if sibling.key_package.source.is_some() {
                return refused(
                    SiblingAddRefusal::KeyPackage,
                    "a published KeyPackage never adds a sibling",
                );
            }
            if sibling.slot == own.slot() {
                return refused(
                    SiblingAddRefusal::KeyPackage,
                    "the named slot is this device's",
                );
            }
            if !slots.insert(sibling.slot) {
                return refused(
                    SiblingAddRefusal::KeyPackage,
                    "two KeyPackages name the same sibling",
                );
            }
            let metadata = match crate::private_key_packages::validate_received_private_key_package_for_ciphersuite(
                &sibling.key_package,
                self.identity.self_id(),
                own.roster(),
                &sibling.slot,
                self.wall_clock.now().0,
                own.tag_ciphersuite(),
            ) {
                Ok(metadata) => metadata,
                Err(error) => return refused(SiblingAddRefusal::KeyPackage, &error.to_string()),
            };
            if metadata.ciphersuite != u16::from(mls_group.ciphersuite()) {
                return refused(
                    SiblingAddRefusal::KeyPackage,
                    "the KeyPackage ciphersuite does not match the chat",
                );
            }
            let tag_key = own
                .roster()
                .devices
                .get(&sibling.slot)
                .and_then(|entry| entry.tag_signature_key.as_deref());
            let present = mls_group.members().any(|member| {
                if !openmls::prelude::BasicCredential::try_from(member.credential.clone())
                    .is_ok_and(|credential| {
                        credential.identity() == self.identity.self_id().as_slice()
                    })
                {
                    return false;
                }
                tag_key == Some(member.signature_key.as_slice())
                    || mls_group
                        .public_group()
                        .leaf(member.index)
                        .is_some_and(|leaf| {
                            crate::device_tag::device_tag_claim_for_ciphersuite(
                                leaf,
                                own.roster(),
                                own.tag_ciphersuite(),
                            ) == cgka_traits::app_components::DeviceTagClaim::Device(sibling.slot)
                        })
            });
            if present {
                return refused(
                    SiblingAddRefusal::AlreadyPresent,
                    "the chat already holds the sibling",
                );
            }
            if departed.contains(&sibling.slot) {
                return refused(SiblingAddRefusal::SiblingLeft, "the sibling left this chat");
            }
            // The Add that linked the sibling set its key, so its KeyPackage
            // verifies before its link is made (marmot#521).
            if !made.contains(&sibling.slot) {
                return refused(
                    SiblingAddRefusal::LinkPending,
                    "the sibling's link is not made yet",
                );
            }
        }
        let Some(relays) = sibling_welcome_relays(mls_group)? else {
            return refused(
                SiblingAddRefusal::ChatRelays,
                "the chat must name one to 16 relays, none repeated once parsed",
            );
        };
        Ok(Ok(SiblingWelcomePlan {
            from: own.slot(),
            relays,
            invitation_generation: self
                .storage
                .invitation_admission(&GroupId::new(mls_group.group_id().as_slice().to_vec()))?
                .map(|admission| admission.generation),
            forwarded: ForwardedInvitation::default(),
        }))
    }

    /// Sibling Welcomes Ready for delivery at `now` in their live chats
    /// (device-group.md, "Sending a sibling Welcome"). Held origins are
    /// omitted; use [`Self::carried_sibling_welcomes`] to settle exact existing
    /// carriers even while held. The host sends each as a kind-461 message in
    /// the device group. One with a `carrier` already has a 461 on its way,
    /// and gets another only once that one failed. A disbanded chat owes none:
    /// its sibling would join a group every other member has left.
    pub fn owed_sibling_welcomes(
        &self,
        now: Timestamp,
    ) -> Result<Vec<OwedSiblingWelcome>, EngineError> {
        Ok(self.owed_sibling_welcomes_inner(now, true)?.owed)
    }

    /// Strictly read-only variant of [`Self::owed_sibling_welcomes`] for
    /// scheduling due checks: never persists `MessageState::Failed` for
    /// withdrawn Welcomes, leaving durable retirement to maintenance passes.
    pub fn peek_owed_sibling_welcomes(
        &self,
        now: Timestamp,
    ) -> Result<OwedSiblingWelcomePeek, EngineError> {
        self.owed_sibling_welcomes_inner(now, false)
    }

    fn owed_sibling_welcomes_inner(
        &self,
        now: Timestamp,
        persist_withdrawn: bool,
    ) -> Result<OwedSiblingWelcomePeek, EngineError> {
        let mut owed = Vec::new();
        let mut has_stored_rows = false;
        for group_id in self.storage.list_groups()? {
            for record in self.storage.list_openmls_messages_in_states(
                &group_id,
                &[MessageState::Sent],
                EpochId(0),
                cgka_traits::storage::OpenMlsContentFilter::NoOpenMlsMessage,
            )? {
                let Ok(payload @ StoredMessagePayload::OutboundSiblingWelcome { .. }) =
                    StoredMessagePayload::decode(&record.payload)
                else {
                    continue;
                };
                has_stored_rows = true;
                owed.extend(self.owed_sibling_welcome(record, payload, now, persist_withdrawn)?);
            }
        }
        Ok(OwedSiblingWelcomePeek {
            owed,
            has_stored_rows,
        })
    }

    /// The sibling or recovery Welcome `id` read again at `now`, `None` once
    /// it is not owed any more. The host calls this right before it builds the
    /// carrier, as the passes before it may have taken a while and the
    /// recipient's time with the ratchet tree starts here.
    pub fn owed_sibling_delivery(
        &self,
        id: &MessageId,
        now: Timestamp,
    ) -> Result<Option<OwedSiblingWelcome>, EngineError> {
        let record = match self.storage.get_message(id) {
            Ok(record) if record.state == MessageState::Sent => record,
            Ok(_) | Err(StorageError::NotFound) => return Ok(None),
            Err(error) => return Err(EngineError::Storage(error)),
        };
        match StoredMessagePayload::decode(&record.payload) {
            Ok(payload @ StoredMessagePayload::OutboundSiblingWelcome { .. }) => {
                self.owed_sibling_welcome(record, payload, now, true)
            }
            Ok(payload @ StoredMessagePayload::OutboundSiblingRecoveryWelcome { .. }) => {
                self.owed_sibling_recovery_welcome(record, payload, now)
            }
            _ => Ok(None),
        }
    }

    /// The sibling Welcome stored as `payload` in `record`, if it may be
    /// delivered at `now`.
    fn owed_sibling_welcome(
        &self,
        record: MessageRecord,
        payload: StoredMessagePayload,
        now: Timestamp,
        persist_withdrawn: bool,
    ) -> Result<Option<OwedSiblingWelcome>, EngineError> {
        let StoredMessagePayload::OutboundSiblingWelcome {
            welcome,
            deliver_until,
            carrier,
            origin,
            ..
        } = payload
        else {
            return Ok(None);
        };
        if self.check_sibling_welcome_origin(&record, &origin, persist_withdrawn)?
            != SiblingWelcomeOriginState::Ready
            || self.sibling_welcome_expired(&welcome, deliver_until, now)
        {
            return Ok(None);
        }
        Ok(Some(OwedSiblingWelcome {
            id: record.id,
            group_id: record.group_id,
            content: with_release_deadline(welcome, self.release_deadline(now))?,
            carrier,
        }))
    }

    fn sibling_welcome_expired(
        &self,
        welcome: &[u8],
        deliver_until: Timestamp,
        now: Timestamp,
    ) -> bool {
        self.sibling_welcome_delivery_expired(deliver_until, now, || sibling_welcome_tree(welcome))
    }

    pub(crate) fn sibling_welcome_delivery_expired(
        &self,
        deliver_until: Timestamp,
        now: Timestamp,
        ratchet_tree: impl FnOnce() -> Option<RatchetTreeReference>,
    ) -> bool {
        if now >= deliver_until {
            return true;
        }
        let Some(ratchet_tree) = ratchet_tree() else {
            return false;
        };
        let unreleased = ratchet_tree.available_until == UNRELEASED;
        if !unreleased && now.0 >= ratchet_tree.available_until {
            return true;
        }
        // The blob's own deadline is the latest of all its deliveries, so it
        // says nothing about this one.
        match self
            .storage
            .get_outbound_ratchet_tree_blob(&ratchet_tree.blob_sha256)
        {
            Ok(Some(blob)) => blob.state == OutboundRatchetTreeBlobState::Condemned,
            Ok(None) => unreleased,
            Err(_) => false,
        }
    }

    /// The deadline of a delivery that is released at `now`.
    pub(crate) fn release_deadline(&self, now: Timestamp) -> u64 {
        now.0
            .saturating_add(self.ratchet_tree_custody_policy.retention_secs)
    }

    /// Retire the sibling or recovery delivery `record` for good, and end the
    /// custody of its ratchet tree if nothing else keeps it.
    pub(crate) fn end_sibling_delivery(&self, record: &MessageRecord) -> Result<(), EngineError> {
        let tree = StoredMessagePayload::decode(&record.payload)
            .ok()
            .and_then(|payload| sibling_delivery_tree(&payload));
        self.storage.with_transaction(|storage| {
            self.update_stored_message_state(&record.id, MessageState::Failed)?;
            if let Some(tree) = tree {
                settle_blob(
                    storage,
                    &record.group_id,
                    &tree.blob_sha256,
                    self.wall_clock.now().0,
                )?;
            }
            Ok(())
        })
    }

    /// End pending new delivery of sibling Welcomes (`kind 461` and `kind 479`)
    /// and discard all reserved `SiblingRecovery` private KeyPackages when the
    /// host cuts device-group trust. Only Sent source records retire; delivered
    /// records remain unchanged. Immutable bodies, carriers and admitted native
    /// fanout remain intact for ordinary settlement. The caller composes this
    /// with its trust/debt transaction, including old delivered-Welcome repair
    /// timing.
    pub fn retire_sibling_welcome_deliveries(&mut self) -> Result<(), EngineError> {
        let cleared_leaving_groups = self.storage.with_transaction(|store| {
            for group in store.list_groups()? {
                // Made also deletes the old resend timing rows, so Processed
                // Welcomes cannot be re-owed through the host repair path.
                let mut pending = Vec::new();
                store.visit_messages_in_states(
                    &group,
                    &[MessageState::Sent],
                    EpochId(0),
                    &mut |record| {
                        if matches!(
                            StoredMessagePayload::decode(&record.payload),
                            Ok(StoredMessagePayload::OutboundSiblingWelcome { .. }
                                | StoredMessagePayload::OutboundSiblingRecoveryWelcome { .. }
                                | StoredMessagePayload::StagedSiblingRecoveryWelcome { .. })
                        ) {
                            pending.push(record);
                        }
                        true
                    },
                )?;
                // The visitor may hold the storage connection lock.
                for record in pending {
                    self.end_sibling_delivery(&record)?;
                }
            }
            // Also discard every active sibling recovery grant (resolving any
            // covered Disbanding/Leaving gates) and every reserved
            // `SiblingRecovery` private KeyPackage across all slots (including
            // recovery-only slots invisible to `issued_private_key_packages()`),
            // so no pre-cut recovery key remains usable after a device-group
            // trust cut.
            let mut cleared_leaving_groups = Vec::new();
            if let Some(grant_store) = store.sibling_recovery_grant_storage() {
                for grant in grant_store.list_active_sibling_recovery_grants()? {
                    if Self::discard_sibling_recovery_grant_in(store, &grant.group_id)? {
                        cleared_leaving_groups.push(grant.group_id);
                    }
                }
            }
            if let Some(private) = store.private_key_package_storage() {
                for record in private.list_issued_private_key_packages()? {
                    if matches!(
                        record.kind,
                        cgka_traits::storage::PrivateKeyPackageKind::SiblingRecovery { .. }
                    ) {
                        crate::private_key_packages::delete_issued(store, &record)?;
                    }
                }
            }
            Ok::<_, EngineError>(cleared_leaving_groups)
        })?;
        for group_id in cleared_leaving_groups {
            self.leave_requests.remove(&group_id);
            self.leaving_groups.remove(&group_id);
        }
        Ok(())
    }

    /// Re-owe an already published sibling Welcome after the host's durable
    /// post-publication activity wait. This reuses the exact Welcome and
    /// private KeyPackage; the host must first settle outstanding transport
    /// targets of its previous carrier. Current selected device tags identify
    /// the target, while only an Update/Commit leaf proves participation.
    /// Unknown, unreadable or settling state never authorizes a new delivery.
    /// Before supplying a roster that omits the target, the host establishes
    /// authoritative gone-slot evidence; unproven absence keeps repair held.
    pub fn rearm_sibling_welcome(
        &self,
        id: &MessageId,
        carrier: &[u8],
        now: Timestamp,
        roster: &DeviceRosterV1,
    ) -> Result<SiblingWelcomeResendOutcome, EngineError> {
        let mut record = match self.storage.get_message(id) {
            Ok(record) => record,
            Err(StorageError::NotFound) => return Ok(SiblingWelcomeResendOutcome::Complete),
            Err(error) => return Err(error.into()),
        };
        if self.sibling_welcome_resend_has_ended(id, now)? {
            return Ok(SiblingWelcomeResendOutcome::Complete);
        }
        let StoredMessagePayload::OutboundSiblingWelcome {
            welcome,
            key_package_ref,
            deliver_until,
            origin,
            carrier: current_carrier,
        } = StoredMessagePayload::decode(&record.payload)
            .map_err(|error| EngineError::Serialize(format!("{error:?}")))?
        else {
            return Ok(SiblingWelcomeResendOutcome::Complete);
        };
        if !matches!(record.state, MessageState::Processed | MessageState::Sent)
            || self.check_sibling_welcome_origin(&record, &origin, true)?
                != SiblingWelcomeOriginState::Ready
        {
            return Ok(SiblingWelcomeResendOutcome::Held);
        }
        let target = SiblingWelcome::decode(&welcome)
            .map_err(|error| {
                EngineError::Other(format!("invalid retained sibling Welcome: {error:?}"))
            })?
            .to;
        let Some(entry) = roster.devices.get(&target) else {
            self.end_sibling_delivery(&record)?;
            return Ok(SiblingWelcomeResendOutcome::Complete);
        };
        if matches!(
            entry.status,
            cgka_traits::app_components::DeviceStatusV1::Leaving
                | cgka_traits::app_components::DeviceStatusV1::Moved
        ) || entry.tag_signature_key.is_none()
        {
            return Ok(SiblingWelcomeResendOutcome::Held);
        }
        let participated = self.has_own_device_participation(&record.group_id, roster, &target)?;
        if participated {
            // A due repair may already be rearmed while new preparation is
            // held. Complete that debt durably before retiring its high-water;
            // the preceding successful publication remains the delivery proof.
            if record.state == MessageState::Sent {
                self.update_stored_message_state(id, MessageState::Processed)?;
            }
            return Ok(SiblingWelcomeResendOutcome::Complete);
        }
        if record.state != MessageState::Processed || current_carrier.as_deref() != Some(carrier) {
            return Ok(SiblingWelcomeResendOutcome::Held);
        }
        record.state = MessageState::Sent;
        record.payload = StoredMessagePayload::outbound_sibling_welcome(
            welcome,
            key_package_ref,
            deliver_until,
            None,
            origin,
        )
        .encode()
        .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
        self.storage.put_message(&record)?;
        self.audit_group(
            &record.group_id,
            crate::audit_helpers::message_state_transition_event(
                hex::encode(id.as_slice()),
                Some(MessageState::Processed),
                MessageState::Sent,
                Some(record.epoch),
                "state_update",
            ),
        );
        Ok(SiblingWelcomeResendOutcome::Rearmed)
    }

    /// Whether retained repair metadata has ended, even before a heartbeat
    /// qualifies repair. Expiry becomes terminal in the engine row before callers
    /// drop the carrier high-water, so clock rollback cannot make it owed again.
    /// This does not cancel already-handed-off transport fanout settlement.
    pub fn sibling_welcome_resend_has_ended(
        &self,
        id: &MessageId,
        now: Timestamp,
    ) -> Result<bool, EngineError> {
        let record = match self.storage.get_message(id) {
            Ok(record) => record,
            Err(StorageError::NotFound) => return Ok(true),
            Err(error) => return Err(error.into()),
        };
        let Ok(StoredMessagePayload::OutboundSiblingWelcome {
            welcome,
            deliver_until,
            origin,
            ..
        }) = StoredMessagePayload::decode(&record.payload)
        else {
            return Ok(true);
        };
        if record.state == MessageState::Failed {
            return Ok(true);
        }
        if self.sibling_welcome_expired(&welcome, deliver_until, now) {
            self.end_sibling_delivery(&record)?;
            return Ok(true);
        }
        Ok(self.check_sibling_welcome_origin(&record, &origin, true)?
            == SiblingWelcomeOriginState::Withdrawn)
    }

    /// Existing sibling-Welcome carriers whose transport outcomes still need
    /// settling. Unlike new-send eligibility, settlement remains possible
    /// while the originating chat or Add is temporarily held.
    pub fn carried_sibling_welcomes(&self) -> Result<Vec<(MessageId, Vec<u8>)>, EngineError> {
        self.carried_sibling_welcomes_matching(None)
    }

    /// Carried sibling Welcomes matching these exact opaque carrier ids.
    /// Unmatched origins are neither checked nor retired. Group and Sent-row
    /// scans still span storage and their errors propagate; selected origins
    /// retain the same checks and fallible retirement as the full query.
    pub fn carried_sibling_welcomes_for_carriers(
        &self,
        carriers: &[&[u8]],
    ) -> Result<Vec<(MessageId, Vec<u8>)>, EngineError> {
        if carriers.is_empty() {
            return Ok(Vec::new());
        }
        self.carried_sibling_welcomes_matching(Some(carriers))
    }

    fn carried_sibling_welcomes_matching(
        &self,
        carriers: Option<&[&[u8]]>,
    ) -> Result<Vec<(MessageId, Vec<u8>)>, EngineError> {
        let mut carried = Vec::new();
        for group_id in self.storage.list_groups()? {
            for record in self.storage.list_openmls_messages_in_states(
                &group_id,
                &[MessageState::Sent],
                EpochId(0),
                cgka_traits::storage::OpenMlsContentFilter::NoOpenMlsMessage,
            )? {
                let Ok(StoredMessagePayload::OutboundSiblingWelcome {
                    carrier: Some(carrier),
                    origin,
                    ..
                }) = StoredMessagePayload::decode(&record.payload)
                else {
                    continue;
                };
                if carriers.is_some_and(|ids| !ids.contains(&carrier.as_slice())) {
                    continue;
                }
                if self.check_sibling_welcome_origin(&record, &origin, true)?
                    != SiblingWelcomeOriginState::Withdrawn
                {
                    carried.push((record.id, carrier));
                }
            }
        }
        Ok(carried)
    }

    /// Derive withdrawal from persisted state rather than an in-memory
    /// convergence event. A temporarily unhydrated or settling group holds
    /// delivery; only a proven loss or an unprovable legacy origin retires it.
    pub(crate) fn check_sibling_welcome_origin(
        &self,
        record: &MessageRecord,
        origin: &SiblingWelcomeOrigin,
        persist_withdrawn: bool,
    ) -> Result<SiblingWelcomeOriginState, EngineError> {
        use SiblingWelcomeOriginState::{Held, Ready, Withdrawn};
        if record.state == MessageState::Failed {
            return Ok(Withdrawn);
        }
        let terminal_chat = self.epoch_manager.is_unrecoverable(&record.group_id)
            || self.epoch_manager.is_disbanded(&record.group_id)
            || self.epoch_manager.is_reinitialized(&record.group_id)
            || match self.live_group_record(&record.group_id) {
                Ok(group) => group.disbanded.is_some() || group.reinitialized.is_some(),
                Err(EngineError::Storage(StorageError::NotFound)) => true,
                // A quarantined group's record is not live state (mdk#364,
                // mdk#3272). The disband tombstone, written with the record's
                // marker and outside every snapshot, answers from live state.
                Err(EngineError::UnknownGroup(_)) => {
                    self.storage.disband_tombstone(&record.group_id)?.is_some()
                        || self.has_reinit_tombstone(&record.group_id)?
                }
                Err(error) => return Err(error),
            };
        let disposition = if terminal_chat {
            Withdrawn
        } else {
            match origin {
                SiblingWelcomeOrigin::LegacyUnproven => Withdrawn,
                SiblingWelcomeOrigin::CanonicalFounding => Ready,
                SiblingWelcomeOrigin::ConfirmedCommit(id) => match self.storage.get_message(id) {
                    Ok(commit) if commit.group_id != record.group_id => Withdrawn,
                    Ok(commit) => sibling_commit_origin_state(commit.state),
                    Err(StorageError::NotFound) => Held,
                    Err(error) => return Err(error.into()),
                },
            }
        };
        if disposition == Withdrawn {
            if persist_withdrawn {
                self.end_sibling_delivery(record)?;
            }
            return Ok(Withdrawn);
        }
        if disposition == Held
            || self.ensure_group_live(&record.group_id).is_err()
            || self
                .epoch_state(&record.group_id)
                .is_none_or(|state| !state.is_stable())
        {
            return Ok(Held);
        }
        Ok(Ready)
    }

    /// Record `carrier`, the app event id of the 461 about to carry `owed`,
    /// before that 461 is sent. This releases a Welcome that was held until
    /// now: its content, with the ratchet tree deadline it names, is stored as
    /// it is and sent unchanged from then on. `false`, recording nothing, when
    /// the Welcome is not owed with this content or already has a carrier.
    pub fn carry_sibling_welcome(
        &self,
        owed: &OwedSiblingWelcome,
        carrier: &[u8],
    ) -> Result<bool, EngineError> {
        self.update_owed_sibling_welcome(&owed.id, Some(&owed.content), |current, _| {
            if current.is_some() {
                return false;
            }
            *current = Some(carrier.to_vec());
            true
        })
    }

    /// Mark the sibling Welcome `id` delivered once the 461 `carrier` was
    /// published. A repair requires a fresh post-publication authenticated
    /// target observation and its fixed 600-second wait. Exact carrier
    /// outcomes settle even while new delivery
    /// is held. `false` when the carrier differs or the row is retired or
    /// already settled.
    pub fn sibling_welcome_delivered(
        &self,
        id: &MessageId,
        carrier: &[u8],
    ) -> Result<bool, EngineError> {
        self.update_owed_sibling_welcome(id, None, |current, state| {
            let carried = current.as_deref() == Some(carrier);
            if carried {
                *state = MessageState::Processed;
            }
            carried
        })
    }

    /// Clear `carrier` from the sibling Welcome `id` once that 461 failed and
    /// reached no one. A held origin still waits before another handoff.
    /// `false` when the carrier differs or the row is retired or settled.
    pub fn sibling_welcome_send_failed(
        &self,
        id: &MessageId,
        carrier: &[u8],
    ) -> Result<bool, EngineError> {
        self.update_owed_sibling_welcome(id, None, |current, _| {
            let carried = current.as_deref() == Some(carrier);
            if carried {
                *current = None;
            }
            carried
        })
    }

    /// Apply `update` to the carrier and state of the owed sibling Welcome
    /// `id`, writing them back when it returns `true`. Like withdrawal, it
    /// rechecks the Welcome's origin before changing its own row. Only a new
    /// handoff, which names the `handoff` content it sends, requires Ready; an
    /// exact existing carrier can settle while Held.
    fn update_owed_sibling_welcome(
        &self,
        id: &MessageId,
        handoff: Option<&[u8]>,
        update: impl FnOnce(&mut Option<Vec<u8>>, &mut MessageState) -> bool,
    ) -> Result<bool, EngineError> {
        let mut record = match self.storage.get_message(id) {
            Ok(record) => record,
            Err(StorageError::NotFound) => return Ok(false),
            Err(error) => return Err(EngineError::Storage(error)),
        };
        let previous = record.state;
        if previous != MessageState::Sent {
            return Ok(false);
        }
        let Ok(StoredMessagePayload::OutboundSiblingWelcome {
            mut welcome,
            key_package_ref,
            deliver_until,
            mut carrier,
            origin,
        }) = StoredMessagePayload::decode(&record.payload)
        else {
            return Ok(false);
        };
        let now = self.wall_clock.now();
        if handoff.is_some() && self.sibling_welcome_expired(&welcome, deliver_until, now) {
            return Ok(false);
        }
        match self.check_sibling_welcome_origin(&record, &origin, true)? {
            SiblingWelcomeOriginState::Withdrawn => return Ok(false),
            SiblingWelcomeOriginState::Held if handoff.is_some() => return Ok(false),
            _ => {}
        }
        if !update(&mut carrier, &mut record.state) {
            return Ok(false);
        }
        let mut released = None;
        if let Some(content) = handoff {
            let Some(tree) = accept_handoff(
                &welcome,
                content,
                self.release_deadline(now),
                sibling_welcome_tree,
                with_release_deadline,
            )?
            else {
                return Ok(false);
            };
            welcome = content.to_vec();
            released = tree.map(|tree| (MessageId::new(key_package_ref.clone()), tree));
        }
        record.payload = StoredMessagePayload::outbound_sibling_welcome(
            welcome,
            key_package_ref,
            deliver_until,
            carrier,
            origin,
        )
        .encode()
        .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
        self.store_sibling_delivery(&record, released.as_ref(), now)?;
        // Its state moves as an invite Welcome's does, with the same row.
        if record.state != previous {
            self.audit_group(
                &record.group_id,
                crate::audit_helpers::message_state_transition_event(
                    hex::encode(id.as_slice()),
                    Some(previous),
                    record.state,
                    Some(record.epoch),
                    "state_update",
                ),
            );
        }
        Ok(true)
    }

    /// Store the sibling or recovery delivery `record` and, if this releases
    /// it, the deadline of the tree it names, as one write.
    pub(crate) fn store_sibling_delivery(
        &self,
        record: &MessageRecord,
        released: Option<&(MessageId, RatchetTreeReference)>,
        now: Timestamp,
    ) -> Result<(), EngineError> {
        self.storage.with_transaction(|storage| {
            storage.put_message(record)?;
            if let Some((key_package, tree)) = released {
                storage.release_ratchet_tree_delivery(
                    &tree.blob_sha256,
                    key_package,
                    now.0,
                    tree.available_until,
                )?;
            }
            Ok(())
        })
    }

    /// Stage only the requested by-value Adds/Removes, leaving the proposal
    /// store untouched, and controlling whether this Commit carries the inline
    /// `ratchet_tree` extension or omits it per Commit (`R7`). Callers
    /// authorize the complete staged Commit before exposing it; this primitive
    /// grants no membership authority itself.
    pub(crate) fn stage_member_edits_with_ratchet_tree(
        &self,
        group: &mut MlsGroup,
        provider: &EngineOpenMlsProvider<'_, S>,
        adds: &[openmls::prelude::KeyPackage],
        removals: &[LeafNodeIndex],
        include_ratchet_tree: bool,
    ) -> Result<(MlsMessageOut, Option<MlsMessageOut>), EngineError> {
        let leaf_node_parameters = self.own_commit_leaf_parameters(group, &[])?;
        let signer_kp = self.group_signer_key_pair(group)?;
        let signer = signer_kp.signer(&self.crypto);
        let (commit, welcome, _group_info) = group
            .commit_builder()
            .consume_proposal_store(false)
            .propose_adds(adds.iter().cloned())
            .propose_removals(removals.iter().copied())
            .leaf_node_parameters(leaf_node_parameters)
            .load_psks(provider.storage())
            .map_err(|e| EngineError::Backend(format!("member edits load_psks: {e:?}")))?
            .use_ratchet_tree_extension(include_ratchet_tree)
            .build(provider.crypto(), &signer, |_| true)
            .map_err(|e| EngineError::Backend(format!("member edits build: {e:?}")))?
            .stage_commit(provider)
            .map_err(|e| EngineError::Backend(format!("member edits stage: {e:?}")))?
            .into_messages();
        Ok((commit, welcome))
    }

    /// Parse `key_packages` for a same-account Add: each belongs to
    /// `account` and advertises everything the group requires, as an Invite's
    /// KeyPackages must (key-packages.md, "Capability advertising").
    fn own_account_key_packages(
        &self,
        mls_group: &MlsGroup,
        existing: &cgka_traits::group::Group,
        key_packages: &[KeyPackage],
        account: &[u8; 32],
    ) -> Result<Vec<openmls::prelude::KeyPackage>, EngineError> {
        let required = crate::capability_manager::effective_required_capabilities(
            &existing.required_capabilities,
            mls_group,
        );
        let mut parsed_kps = Vec::with_capacity(key_packages.len());
        for kp in key_packages {
            let parsed = self.parse_sibling_key_package(kp)?;
            if parsed.ciphersuite() != mls_group.ciphersuite() {
                return Err(EngineError::UnsupportedCiphersuite {
                    got: u16::from(parsed.ciphersuite()),
                    required: u16::from(mls_group.ciphersuite()),
                });
            }
            if kp.protocol_profile != existing.protocol_profile {
                return Err(EngineError::InvalidAccountIdentityProof(format!(
                    "cannot add a {:?} KeyPackage into a {:?} group",
                    kp.protocol_profile, existing.protocol_profile
                )));
            }
            if crate::app_components::credential_account_pubkey(
                parsed.leaf_node().credential().clone(),
            )
            .as_ref()
                != Some(account)
            {
                return Err(EngineError::Other(
                    "a KeyPackage to add belongs to another account".into(),
                ));
            }
            crate::capability_manager::check_key_package_capabilities_and_proofs(
                mls_group,
                &required,
                &parsed,
                "own account KeyPackage",
            )?;
            parsed_kps.push(parsed);
        }
        Ok(parsed_kps)
    }
}

/// The refusals of a same-account Add that are facts about the chat
/// `mls_group`, the same for every sibling: what it requires, the relays it
/// names, and how many leaves `account` holds in it.
fn chat_sibling_add_refusal(
    mls_group: &MlsGroup,
    account: &MemberId,
) -> Result<Option<SiblingAddRefusal>, EngineError> {
    if !crate::app_components::group_requires_account_devices(mls_group)? {
        return Ok(Some(SiblingAddRefusal::AccountDevicesNotRequired));
    }
    if sibling_welcome_relays(mls_group)?.is_none() {
        return Ok(Some(SiblingAddRefusal::ChatRelays));
    }
    let account_leaves = mls_group
        .members()
        .filter(|member| {
            openmls::prelude::BasicCredential::try_from(member.credential.clone())
                .is_ok_and(|credential| credential.identity() == account.as_slice())
        })
        .count();
    if account_leaves >= MAX_LEAVES_PER_ACCOUNT {
        return Ok(Some(SiblingAddRefusal::AccountLeaves));
    }
    Ok(None)
}

/// `welcome` as it leaves if it is released with its tree available until
/// `available_until`. One that was released already, or names no tree, is
/// returned unchanged.
fn with_release_deadline(welcome: Vec<u8>, available_until: u64) -> Result<Vec<u8>, EngineError> {
    if let Ok(mut decoded) = SiblingWelcome::decode(&welcome)
        && let Some(tree) = &mut decoded.ratchet_tree
        && tree.available_until == UNRELEASED
    {
        tree.available_until = available_until;
        return decoded.encode();
    }
    Ok(welcome)
}

/// The ratchet tree that the encoded sibling `welcome` names.
pub(crate) fn sibling_welcome_tree(welcome: &[u8]) -> Option<RatchetTreeReference> {
    SiblingWelcome::decode(welcome).ok()?.ratchet_tree
}

/// The relays a sibling Welcome into `mls_group` carries: the chat's own,
/// when it names one to 16, none repeated once parsed.
fn sibling_welcome_relays(mls_group: &MlsGroup) -> Result<Option<Vec<String>>, EngineError> {
    let relays: Vec<String> = crate::group_lifecycle::welcome_relays_for_group(mls_group)?
        .unwrap_or_default()
        .into_iter()
        .map(|relay| relay.0)
        .collect();
    Ok(valid_sibling_welcome_relays(&relays).then_some(relays))
}

/// What a sibling Welcome forwards for a copy with `generation`. A
/// generation's shared decision settles its copies (account-sync.md,
/// "Invitation decisions"), so only a copy without one forwards confirmation.
pub(crate) fn sent_forwarded(
    forwarded: &ForwardedInvitation,
    generation: Option<[u8; 32]>,
) -> ForwardedInvitation {
    ForwardedInvitation {
        inviter: forwarded.inviter,
        confirmed: forwarded.confirmed && generation.is_none(),
    }
}

/// One sibling Welcome per added KeyPackage, each naming its own KeyPackage
/// and carrying only that sibling's single-recipient Welcome (device-group.md,
/// "Sending a sibling Welcome"). It is deliverable until the KeyPackage's
/// lifetime ends, after which the sibling no longer holds its key.
pub(crate) fn build_sibling_welcomes_with_ref(
    plan: &SiblingWelcomePlan,
    siblings: &[SiblingKeyPackage],
    parsed_kps: &[openmls::prelude::KeyPackage],
    welcome: &crate::welcome_split::SplitWelcome,
    commit_id: &MessageId,
    ratchet_tree: Option<RatchetTreeReference>,
) -> Result<Vec<BuiltSiblingWelcome>, EngineError> {
    siblings
        .iter()
        .zip(parsed_kps)
        .map(|(sibling, parsed)| {
            let key_package_ref = crate::key_package::key_package_ref(parsed)?
                .as_slice()
                .to_vec();
            let content = SiblingWelcome {
                from: plan.from,
                to: sibling.slot,
                invitation_generation: plan.invitation_generation,
                forwarded: sent_forwarded(&plan.forwarded, plan.invitation_generation),
                key_package_ref: key_package_ref.clone(),
                welcome: welcome.for_key_package_ref(&key_package_ref)?,
                relays: plan.relays.clone(),
                ratchet_tree: ratchet_tree.clone(),
            }
            .encode()?;
            Ok(BuiltSiblingWelcome {
                id: sibling_welcome_row_id(commit_id, &key_package_ref),
                content,
                key_package_ref,
                deliver_until: Timestamp(parsed.life_time().not_after()),
            })
        })
        .collect()
}

/// The leaves a same-account Remove targets: each signature key names a
/// current leaf of `account` other than this device's own.
pub(crate) fn own_account_leaves(
    mls_group: &MlsGroup,
    leaf_signature_keys: &[Vec<u8>],
    account: &[u8; 32],
) -> Result<Vec<LeafNodeIndex>, EngineError> {
    let own_leaf = mls_group.own_leaf_index();
    leaf_signature_keys
        .iter()
        .map(|key| {
            let member = mls_group
                .members()
                .find(|member| &member.signature_key == key)
                .ok_or_else(|| {
                    EngineError::Other("no current leaf has a device's signature key".into())
                })?;
            if member.index == own_leaf {
                return Err(EngineError::Other(
                    "use SendIntent::Leave to remove this device".into(),
                ));
            }
            if crate::app_components::credential_account_pubkey(member.credential).as_ref()
                != Some(account)
            {
                return Err(EngineError::Other(
                    "a leaf to remove belongs to another account".into(),
                ));
            }
            Ok(member.index)
        })
        .collect()
}

#[cfg(test)]
mod origin_disposition_tests {
    use super::{SiblingWelcomeOriginState, sibling_commit_origin_state};
    use cgka_traits::message::MessageState;

    /// A losing candidate may be selected later; treating deferred as final
    /// would strand the KeyPackage leaf without its Welcome after re-adoption.
    #[test]
    fn a_deferred_add_holds_its_welcome_until_reselected_or_terminal() {
        for (state, expected) in [
            (
                MessageState::ConvergenceDeferred,
                SiblingWelcomeOriginState::Held,
            ),
            (MessageState::Sent, SiblingWelcomeOriginState::Held),
            (MessageState::Created, SiblingWelcomeOriginState::Held),
            (MessageState::Retryable, SiblingWelcomeOriginState::Held),
            (MessageState::PeelDeferred, SiblingWelcomeOriginState::Held),
            (MessageState::Processed, SiblingWelcomeOriginState::Ready),
            (
                MessageState::EpochInvalidated,
                SiblingWelcomeOriginState::Withdrawn,
            ),
            (MessageState::Failed, SiblingWelcomeOriginState::Withdrawn),
        ] {
            assert_eq!(sibling_commit_origin_state(state), expected, "{state:?}");
        }
    }
}
