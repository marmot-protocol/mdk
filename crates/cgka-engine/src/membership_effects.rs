//! Canonical device effects are independent of renderable account activity.

use crate::Engine;
use cgka_traits::{
    EngineError, Group, GroupId, MemberId,
    engine::{GroupEvent, GroupMemberLeaf, LeafDeparture, SendIntent},
    storage::StorageProvider,
};
use openmls::prelude::{BasicCredential, MlsGroup};
use std::collections::BTreeMap;

/// Durable membership work prepared inside its caller's transaction. Native
/// notifications and derived engine bookkeeping are released only after commit.
pub(crate) struct CanonicalMembershipEffects {
    events: Vec<GroupEvent>,
    termination: Option<crate::message_processor::LocalGroupTermination>,
    announce_termination: bool,
}

/// Retain leaf keys privately so reuse of an index by the same account is a real transition.
/// Keys never leave the engine or enter diagnostics.
pub(crate) struct MembershipSnapshot {
    leaves: Vec<(GroupMemberLeaf, Vec<u8>)>,
    local_active: bool,
    record_removed: bool,
}

impl MembershipSnapshot {
    pub(crate) fn capture(group: &MlsGroup, identity: &MemberId, record_removed: bool) -> Self {
        Self {
            leaves: group
                .members()
                .filter_map(|member| {
                    BasicCredential::try_from(member.credential)
                        .ok()
                        .map(|credential| {
                            (
                                GroupMemberLeaf {
                                    member: MemberId::new(credential.identity().to_vec()),
                                    leaf_index: member.index.u32(),
                                },
                                member.signature_key,
                            )
                        })
                })
                .collect(),
            local_active: crate::identity::local_leaf_is_active(group, identity),
            record_removed,
        }
    }
    /// Derive a leaf notification from immutable trees; this performs no writes.
    fn departed_leaf_event(
        &self,
        after: &Self,
        group_id: &GroupId,
        epoch: cgka_traits::EpochId,
    ) -> Option<GroupEvent> {
        let leaves: Vec<_> = self
            .leaves
            .iter()
            .filter(|leaf| !after.leaves.contains(leaf))
            .map(|(leaf, _)| leaf.clone())
            .collect();
        let mut departed_members = Vec::new();
        for leaf in &leaves {
            if !after
                .leaves
                .iter()
                .any(|(active, _)| active.member == leaf.member)
                && !departed_members.contains(&leaf.member)
            {
                departed_members.push(leaf.member.clone());
            }
        }
        if !leaves.is_empty() {
            return Some(GroupEvent::GroupMemberLeavesRemoved {
                group_id: group_id.clone(),
                epoch,
                leaves,
                departed_members,
            });
        }
        None
    }
}

/// Current trusted tag namespace, pinned before historical reconstruction.
/// A leaf must authenticate both this account and the exact tagged slot.
/// No roster that cannot be read can make a leaf read as a sibling.
pub(crate) struct SiblingSelfRemovalContext {
    account: MemberId,
    roster: cgka_traits::app_components::DeviceRosterV1,
    signature_scheme: openmls_traits::types::SignatureScheme,
}

impl SiblingSelfRemovalContext {
    pub(crate) fn proposal_slots<'a>(
        &self,
        group: &MlsGroup,
        proposals: impl IntoIterator<Item = &'a openmls::prelude::QueuedProposal>,
    ) -> std::collections::BTreeSet<cgka_traits::app_components::DeviceSlotId> {
        use openmls::prelude::{Proposal, Sender};
        proposals
            .into_iter()
            .filter_map(|proposal| {
                if !matches!(proposal.proposal(), Proposal::SelfRemove) {
                    return None;
                }
                let Sender::Member(index) = proposal.sender() else {
                    return None;
                };
                if *index == group.own_leaf_index() {
                    return None;
                }
                self.leaf_slot(group.public_group().leaf(*index)?)
            })
            .collect()
    }

    fn leaf_slot(
        &self,
        leaf: &openmls::prelude::LeafNode,
    ) -> Option<cgka_traits::app_components::DeviceSlotId> {
        use cgka_traits::app_components::DeviceTagClaim;
        if !crate::identity::validated_member_id_of_leaf(leaf)
            .is_ok_and(|account| account == self.account)
        {
            return None;
        }
        match crate::device_tag::device_tag_claim_for_scheme(
            leaf,
            &self.roster,
            self.signature_scheme,
        ) {
            DeviceTagClaim::Device(slot) => Some(slot),
            _ => None,
        }
    }

    /// Only the final selected tree can end a current-membership hold.
    pub(crate) fn clear_present(&self, group: &MlsGroup, record: &mut cgka_traits::Group) {
        for member in group.members() {
            if let Some(slot) = group
                .public_group()
                .leaf(member.index)
                .and_then(|leaf| self.leaf_slot(leaf))
            {
                record.self_removed_sibling_slots.remove(&slot);
            }
        }
    }
}

impl<S: StorageProvider> Engine<S> {
    pub(crate) fn sibling_self_removal_context(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<SiblingSelfRemovalContext>, EngineError> {
        let Some(trusted) = self
            .device_tag_group
            .as_ref()
            .filter(|trusted| *trusted != group_id)
        else {
            return Ok(None);
        };
        match self.ensure_group_live(trusted) {
            Ok(()) => {}
            Err(EngineError::UnknownGroup(_) | EngineError::GroupNotHydrated(_)) => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        }
        // Reading another leaf's tag does not require this observer's own
        // entry to have announced its tag key. Reuse the same trusted live
        // roster, but preserve real load/storage errors for transaction retry.
        let Some(device_group) = self.load_mls_group_in(self.storage.mls_storage(), trusted)?
        else {
            return Ok(None);
        };
        if !device_group.is_active()
            || !crate::app_components::group_requires_device_roster(&device_group)?
        {
            return Ok(None);
        }
        let signature_scheme = device_group.ciphersuite().signature_algorithm();
        Ok(
            crate::app_components::device_roster_of_group(&device_group).map(|roster| {
                SiblingSelfRemovalContext {
                    account: self.identity.self_id().clone(),
                    roster,
                    signature_scheme,
                }
            }),
        )
    }

    pub(crate) fn canonical_membership_snapshot(
        &self,
        group_id: &GroupId,
    ) -> Result<MembershipSnapshot, EngineError> {
        let removed = self.live_group_record(group_id)?.removed;
        self.with_mls_group(group_id, |group| {
            Ok(MembershipSnapshot::capture(
                group,
                self.identity.self_id(),
                removed,
            ))
        })
    }

    /// Compare the actual pre-apply and selected trees once. Replayed common-prefix
    /// removals must not delete a replacement device's newer registration.
    #[cfg(test)]
    pub(crate) fn emit_canonical_membership_effects(
        &mut self,
        group_id: &GroupId,
        before: &MembershipSnapshot,
    ) -> Result<(), EngineError> {
        let after = self.canonical_membership_snapshot(group_id)?;
        let effects = self.storage.with_transaction(|storage| {
            self.prepare_canonical_membership_effects_on_storage(
                storage, group_id, before, &after, None,
            )
        })?;
        self.finish_canonical_membership_effects(group_id, effects);
        Ok(())
    }

    /// Prepare all fallible storage work before a merge consumes its pending
    /// slot. The supplied snapshots describe the actual pre/post-merge trees.
    pub(crate) fn prepare_canonical_membership_effects_on_storage(
        &self,
        storage: &S,
        group_id: &GroupId,
        before: &MembershipSnapshot,
        after: &MembershipSnapshot,
        self_removal_evidence: Option<&crate::sibling_recovery::SelfRemovalCommitEvidence>,
    ) -> Result<CanonicalMembershipEffects, EngineError> {
        let mut record = self.live_group_record_in(storage, group_id)?;
        let mut events = Vec::new();
        if let Some(event) = before.departed_leaf_event(after, group_id, record.epoch) {
            events.push(event);
        }
        let mut termination = None;
        if record.disbanded.is_none() {
            if !after.local_active {
                let disposition = Self::reconcile_sibling_recovery_on_local_removal_in(
                    storage,
                    group_id,
                    self_removal_evidence,
                    self.wall_clock.now().0,
                )?;
                let preserve_leave_request = disposition
                    == crate::sibling_recovery::SiblingRecoveryRemovalDisposition::Covered;
                termination = Some(
                    crate::message_processor::prepare_local_group_termination_with_options(
                        storage,
                        record,
                        preserve_leave_request,
                    )?,
                );
            } else {
                Self::clear_sibling_recovery_coverage_on_restore_in(storage, group_id)?;
                // Historical selection can restore an old removed marker even
                // when the source copy was already live. Normalize the selected
                // record independently of whether membership actually changed.
                if record.removed {
                    record.removed = false;
                    storage.put_group_keeping_roster(&record)?;
                }
                if before.record_removed || !before.local_active {
                    events.push(GroupEvent::LocalGroupCopyRestored {
                        group_id: group_id.clone(),
                    });
                }
            }
        }
        Ok(CanonicalMembershipEffects {
            events,
            termination,
            announce_termination: before.local_active || !before.record_removed,
        })
    }

    /// Finish leaves that the selected branch undid. A member whose SelfRemove
    /// was committed on another branch may have applied it there. Its copy is
    /// gone then and nobody asks again, so the selected branch would keep a
    /// member that left. An admin's device removes it, through the queue that
    /// drains after the pass. Several admins may do so at once: one Commit wins
    /// and the others find the member gone.
    pub(crate) fn queue_undone_leaves_in(
        &self,
        storage: &S,
        group_id: &GroupId,
        group: &MlsGroup,
        undone: &[LeafDeparture],
    ) -> Result<(), EngineError> {
        if undone.is_empty() {
            return Ok(());
        }
        let record = self.live_group_record_in(storage, group_id)?;
        let queued = storage.list_queued_outbound_intents(group_id)?;
        for (_, leaves) in self.undone_leavers(&record, group, undone) {
            let intent = SendIntent::FinishUndoneLeaves {
                group_id: group_id.clone(),
                leaves,
            };
            // Losing branches are replayed on every pass.
            if queued.iter().any(|queued| queued.intent == intent) {
                continue;
            }
            match self.prepare_queued_outbound_intent_in(storage, group_id.clone(), intent, 0) {
                Ok(queued) => storage.put_queued_outbound_intent(&queued)?,
                // A later pass finds the leave again.
                Err(EngineError::QueuedOutboundAtCapacity { .. }) => break,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// The accounts in `group` that left with every leaf they hold there, each
    /// with those leaves, if this device may remove them. A leaf that was
    /// filled again, or whose device committed on this branch, is not the one
    /// that left: the last admin can cancel a leave this branch undid, and
    /// stays.
    fn undone_leavers(
        &self,
        record: &Group,
        group: &MlsGroup,
        undone: &[LeafDeparture],
    ) -> Vec<(MemberId, Vec<LeafDeparture>)> {
        let own = self.identity.self_id();
        // Another device of this account may still be an admin there.
        if !crate::identity::local_leaf_is_active(group, own)
            || crate::app_components::require_admin(group, &record.id, own).is_err()
        {
            return Vec::new();
        }
        let mut accounts = BTreeMap::new();
        for member in group.members() {
            let leaf = member.index.u32();
            let filled = crate::reinit::leaf_incarnation_start(record, leaf);
            let departure = undone.iter().find(|departure| {
                departure.leaf_index == leaf
                    && departure.encryption_key == member.encryption_key
                    && filled <= departure.source_epoch.0
            });
            if let Ok(credential) = BasicCredential::try_from(member.credential) {
                let account = credential.identity().to_vec();
                let left = accounts.entry(account).or_insert_with(|| Some(Vec::new()));
                // One leaf that stays keeps the account.
                *left = left.take().zip(departure).map(|(mut leaves, leaf)| {
                    leaves.push(leaf.clone());
                    leaves
                });
            }
        }
        accounts.remove(own.as_slice());
        accounts
            .into_iter()
            .filter_map(|(account, left)| Some((MemberId::new(account), left?)))
            .collect()
    }

    /// [`Self::undone_leavers`] of the canonical group as it is now.
    pub(crate) fn current_undone_leavers(
        &self,
        group_id: &GroupId,
        undone: &[LeafDeparture],
    ) -> Result<Vec<MemberId>, EngineError> {
        let record = self.live_group_record(group_id)?;
        let group = self.load_mls_group(group_id)?;
        let leavers = self.undone_leavers(&record, &group, undone);
        Ok(leavers.into_iter().map(|(account, _)| account).collect())
    }

    /// Publish a successfully committed membership plan without reading storage.
    pub(crate) fn finish_canonical_membership_effects(
        &mut self,
        group_id: &GroupId,
        prepared: CanonicalMembershipEffects,
    ) {
        self.events_buf.extend(prepared.events);
        if let Some(termination) = prepared.termination {
            self.finish_local_group_termination(
                group_id,
                termination,
                prepared.announce_termination,
            );
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "tests read stored records directly to assert what the engine persisted"
)]
mod tests {
    use super::*;
    use crate::distributed_convergence::tests::test_engine;
    use crate::engine::test_support::{
        PassthroughPeeler, SeedProofSigner, join_raw, seal_and_bind, signing_key,
    };
    use cgka_traits::app_components::{ACCOUNT_DEVICES_COMPONENT_ID, default_group_components};
    use cgka_traits::capabilities::{Capability, CapabilityRequirement, Feature, RequirementLevel};
    use cgka_traits::engine::SupersededIntentOutcome;
    use cgka_traits::engine::{CgkaEngine, CreateGroupRequest, SendResult};
    use cgka_traits::transport::TransportEnvelope;
    use cgka_traits::types::EpochId;
    use cgka_traits::{GroupStorage, OutboundIntentStorage};
    use openmls::prelude::{MlsMessageIn, ProcessedMessageContent};
    use std::sync::Arc;
    use tls_codec::Deserialize as _;

    type TestEngine = Engine<storage_sqlite::SqliteAccountStorage>;

    const ACCOUNT_DEVICES: Feature = Feature("account-devices");

    /// A device of the account `seed` that may share a group with its siblings.
    fn device_engine(seed: &[u8]) -> TestEngine {
        let key = signing_key(seed);
        let mut features = crate::feature_registry::FeatureRegistry::new();
        features.register(
            ACCOUNT_DEVICES,
            CapabilityRequirement {
                requires: Capability::AppComponent(ACCOUNT_DEVICES_COMPONENT_ID),
                level: RequirementLevel::Optional,
                description: "account-devices",
            },
        );
        let mut supported: Vec<_> = default_group_components().into_iter().collect();
        supported.push(ACCOUNT_DEVICES_COMPONENT_ID);
        let storage = storage_sqlite::SqliteAccountStorage::in_memory_for_test().unwrap();
        crate::EngineBuilder::new(storage)
            .identity(key.verifying_key().to_bytes().to_vec())
            .account_identity_proof_signer(Arc::new(SeedProofSigner(key)))
            .peeler(Box::new(PassthroughPeeler))
            .feature_registry(features)
            .supported_app_components(supported)
            .build()
            .unwrap()
    }

    fn confirmed_group(name: &str) -> (TestEngine, GroupId) {
        let mut engine = test_engine();
        let (group, created) = engine
            .create_group(CreateGroupRequest {
                name: name.into(),
                description: String::new(),
                members: vec![],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            })
            .unwrap();
        let SendResult::GroupCreated { pending, .. } = created else {
            panic!("legacy creation");
        };
        engine.confirm_published(pending).unwrap();
        engine.drain_events();
        (engine, group)
    }

    /// Selected historical metadata must agree with the authenticated live leaf,
    /// without inventing restoration when the source copy was already active.
    #[test]
    fn active_selection_normalizes_removed_metadata_without_false_restoration() {
        let (mut engine, group) = confirmed_group("selected membership");
        for source_removed in [false, true] {
            for selected_removed in [false, true] {
                let mut record = engine.storage.get_group(&group).unwrap();
                record.removed = source_removed;
                engine.storage.put_group(&record).unwrap();
                let before = engine.canonical_membership_snapshot(&group).unwrap();
                // Model historical selection replacing only device-local record
                // metadata; the authenticated MLS leaf remains active.
                record.removed = selected_removed;
                engine.storage.put_group(&record).unwrap();
                engine
                    .emit_canonical_membership_effects(&group, &before)
                    .unwrap();
                assert!(!engine.storage.get_group(&group).unwrap().removed);
                let events = engine.drain_events();
                assert_eq!(events.len(), usize::from(source_removed));
                assert!(events.iter().all(|event| matches!(event,
                    GroupEvent::LocalGroupCopyRestored { group_id } if group_id == &group)));
                let current = engine.canonical_membership_snapshot(&group).unwrap();
                engine
                    .emit_canonical_membership_effects(&group, &current)
                    .unwrap();
                assert!(engine.drain_events().is_empty());
            }
        }
    }

    /// A reused slot and account still represent a different device when its
    /// authenticated leaf key changes. Replayed unchanged prefixes stay silent.
    #[test]
    fn membership_effects_distinguish_reused_leaf_keys_and_suppress_common_prefix() {
        let (mut engine, group) = confirmed_group("device effects");
        let unchanged = engine.canonical_membership_snapshot(&group).unwrap();
        engine
            .emit_canonical_membership_effects(&group, &unchanged)
            .unwrap();
        assert!(engine.drain_events().is_empty());
        // Pure diff control: model a different key in the immutable snapshot.
        // This does not assert that an inbound tree authenticated that key.
        let mut replaced = engine.canonical_membership_snapshot(&group).unwrap();
        replaced.leaves[0].1[0] ^= 0xff;
        engine
            .emit_canonical_membership_effects(&group, &replaced)
            .unwrap();
        let events = engine.drain_events();
        assert_eq!(
            events,
            vec![GroupEvent::GroupMemberLeavesRemoved {
                group_id: group.clone(),
                epoch: engine.epoch(&group).unwrap(),
                leaves: vec![replaced.leaves[0].0.clone()],
                departed_members: vec![],
            }]
        );
        let current = engine.canonical_membership_snapshot(&group).unwrap();
        engine
            .emit_canonical_membership_effects(&group, &current)
            .unwrap();
        assert!(
            engine.drain_events().is_empty(),
            "a common-prefix replay must preserve newer destinations"
        );
    }

    /// An undone leave is the only thing that makes an admin's device remove a
    /// member unasked, so everything that is not one must queue nothing.
    #[test]
    fn an_undone_leave_queues_one_removal_and_only_of_an_account_that_left_entirely() {
        let mut alice = device_engine(b"undone-alice");
        let mut bob = device_engine(b"undone-bob");
        let mut carol_phone = device_engine(b"undone-carol");
        let mut carol_laptop = device_engine(b"undone-carol");
        let members = [&mut bob, &mut carol_phone, &mut carol_laptop]
            .map(|member| member.fresh_key_package().unwrap());
        let (group_id, created) = alice
            .create_group(CreateGroupRequest {
                name: "undone leaves".into(),
                description: String::new(),
                members: members.to_vec(),
                required_features: vec![ACCOUNT_DEVICES],
                app_components: vec![],
                initial_admins: vec![],
            })
            .unwrap();
        let SendResult::FoundingGroupCreated { welcomes } = created else {
            panic!("founding creation");
        };
        let welcomes = seal_and_bind(&mut alice, &welcomes);
        let (bob_id, carol_id) = (bob.self_id(), carol_phone.self_id());
        let welcome = welcomes.into_iter().find(|welcome| {
            matches!(&welcome.envelope, TransportEnvelope::Welcome { recipient } if *recipient == bob_id)
        });
        join_raw(&mut bob, welcome.unwrap());

        // The leaves of `account`, as if it had left from the current epoch.
        let left = |engine: &TestEngine, account: &MemberId| -> Vec<LeafDeparture> {
            let snapshot = engine.canonical_membership_snapshot(&group_id).unwrap();
            let source_epoch = engine.epoch(&group_id).unwrap();
            let group = engine.load_mls_group(&group_id).unwrap();
            let key_of = |index| {
                let mut members = group.members();
                let member = members.find(|member| member.index.u32() == index);
                member.unwrap().encryption_key
            };
            let leaves = snapshot.leaves.into_iter();
            leaves
                .filter(|(leaf, _)| leaf.member == *account)
                .map(|(leaf, _)| LeafDeparture {
                    leaf_index: leaf.leaf_index,
                    encryption_key: key_of(leaf.leaf_index),
                    source_epoch,
                })
                .collect()
        };
        let queued_after = |engine: &TestEngine, undone: &[LeafDeparture]| -> Vec<SendIntent> {
            let group = engine.load_mls_group(&group_id).unwrap();
            engine
                .queue_undone_leaves_in(&engine.storage, &group_id, &group, undone)
                .unwrap();
            let queued = engine.storage.list_queued_outbound_intents(&group_id);
            queued.unwrap().into_iter().map(|row| row.intent).collect()
        };

        let bob_left = left(&alice, &bob_id);
        let carol_left = left(&alice, &carol_id);
        assert_eq!((bob_left.len(), carol_left.len()), (1, 2));
        assert_eq!(queued_after(&alice, &[]), []);
        assert_eq!(queued_after(&alice, &left(&alice, &alice.self_id())), []);
        assert_eq!(
            queued_after(&alice, &carol_left[..1]),
            [],
            "carol's other device stays"
        );
        let mut earlier = bob_left.clone();
        earlier[0].encryption_key[0] ^= 0xff;
        assert_eq!(
            queued_after(&alice, &earlier),
            [],
            "bob's device committed since"
        );
        assert_eq!(
            queued_after(&bob, &left(&bob, &carol_id)),
            [],
            "only an admin may remove"
        );

        let record = alice.storage.get_group(&group_id).unwrap();
        let mut added_again = record.clone();
        let filled = EpochId(bob_left[0].source_epoch.0 + 1);
        added_again
            .leaf_incarnations
            .insert(bob_left[0].leaf_index, filled);
        alice.storage.put_group(&added_again).unwrap();
        assert_eq!(queued_after(&alice, &bob_left), [], "bob was added again");
        alice.storage.put_group(&record).unwrap();

        let finish = |leaves: &[LeafDeparture]| SendIntent::FinishUndoneLeaves {
            group_id: group_id.clone(),
            leaves: leaves.to_vec(),
        };
        let bob_leaves = finish(&bob_left);
        let first_pass = [&bob_left[..], &carol_left[..1]].concat();
        assert_eq!(
            queued_after(&alice, &first_pass),
            std::slice::from_ref(&bob_leaves),
            "carol's first leave waits for her other device's"
        );
        let both = [&bob_left[..], &carol_left].concat();
        for _ in 0..2 {
            assert_eq!(
                queued_after(&alice, &both),
                [bob_leaves.clone(), finish(&carol_left)],
                "each pass finds the same leaves again"
            );
        }

        // Membership can change while the removal waits, and again while its
        // Commit does.
        alice.storage.put_group(&added_again).unwrap();
        assert!(matches!(
            alice.do_send_ready(bob_leaves.clone()).unwrap(),
            SendResult::NoChange { .. }
        ));
        alice.storage.put_group(&record).unwrap();
        let sent = alice.do_send_ready(bob_leaves.clone()).unwrap();
        let SendResult::GroupEvolution { msg, pending, .. } = sent else {
            panic!("bob is removed");
        };
        let own_commit = alice.storage.own_commit_intent(&msg.id).unwrap().unwrap();
        alice.storage.put_group(&added_again).unwrap();
        let lost = alice.reissue_superseded_own_commit(&msg.id).unwrap();
        assert_eq!(
            lost.unwrap().outcome,
            SupersededIntentOutcome::AlreadySatisfied
        );
        alice.storage.put_group(&record).unwrap();
        alice.storage.put_own_commit_intent(&own_commit).unwrap();
        let lost = alice.reissue_superseded_own_commit(&msg.id).unwrap();
        assert_eq!(lost.unwrap().outcome, SupersededIntentOutcome::Reissued);
        let queued = alice.storage.list_queued_outbound_intents(&group_id);
        assert_eq!(queued.unwrap().last().unwrap().intent, bob_leaves);

        alice.confirm_published(pending).unwrap();
        let members = alice.members(&group_id).unwrap();
        assert!(members.iter().all(|member| member.id != bob_id));
        assert!(members.iter().any(|member| member.id == carol_id));
    }

    /// The account of a removed device can still be an admin through another
    /// device. The removed copy has dropped its queue and must not fill it.
    #[test]
    fn a_removed_admin_device_queues_no_undone_leave() {
        let mut phone = device_engine(b"removed-alice");
        let mut laptop = device_engine(b"removed-alice");
        let mut bob = device_engine(b"removed-bob");
        let members = [&mut laptop, &mut bob].map(|member| member.fresh_key_package().unwrap());
        let (group_id, created) = phone
            .create_group(CreateGroupRequest {
                name: "removed device".into(),
                description: String::new(),
                members: members.to_vec(),
                required_features: vec![ACCOUNT_DEVICES],
                app_components: vec![],
                initial_admins: vec![],
            })
            .unwrap();
        let SendResult::FoundingGroupCreated { welcomes } = created else {
            panic!("founding creation");
        };
        let welcomes = seal_and_bind(&mut phone, &welcomes);
        let own_id = laptop.self_id();
        let welcome = welcomes.into_iter().find(|welcome| {
            matches!(&welcome.envelope, TransportEnvelope::Welcome { recipient } if *recipient == own_id)
        });
        join_raw(&mut laptop, welcome.unwrap());
        let departures = |group: &MlsGroup| -> Vec<LeafDeparture> {
            let bob_id = bob.self_id();
            group
                .members()
                .filter(|member| {
                    let credential = BasicCredential::try_from(member.credential.clone()).unwrap();
                    credential.identity() == bob_id.as_slice()
                })
                .map(|member| LeafDeparture {
                    leaf_index: member.index.u32(),
                    encryption_key: member.encryption_key,
                    source_epoch: EpochId(group.epoch().as_u64()),
                })
                .collect()
        };
        let record = laptop.storage.get_group(&group_id).unwrap();
        let before = laptop.load_mls_group(&group_id).unwrap();
        assert_eq!(
            laptop.undone_leavers(&record, &before, &departures(&before)),
            [(bob.self_id(), departures(&before))],
            "the laptop is an admin's device too"
        );

        let own_leaf = before.own_leaf_index();
        let signature_key = before.member_at(own_leaf).unwrap().signature_key;
        let sent = phone.send(SendIntent::RemoveOwnAccountDevices {
            group_id: group_id.clone(),
            leaf_signature_keys: vec![signature_key],
        });
        let SendResult::GroupEvolution { msg, pending, .. } = sent.unwrap() else {
            panic!("the laptop is removed");
        };
        phone.confirm_published(pending).unwrap();
        let provider =
            crate::provider::EngineOpenMlsProvider::<storage_sqlite::SqliteAccountStorage>::new(
                &laptop.crypto,
                laptop.storage.mls_storage(),
            );
        let mut after = laptop.load_mls_group(&group_id).unwrap();
        let commit = MlsMessageIn::tls_deserialize_exact(&msg.payload).unwrap();
        let processed = after
            .process_message(&provider, commit.try_into_protocol_message().unwrap())
            .unwrap();
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
            panic!("a Commit");
        };
        after.merge_staged_commit(&provider, *staged).unwrap();
        assert_eq!(departures(&after).len(), 1, "bob is still a member there");
        assert!(
            laptop
                .undone_leavers(&record, &after, &departures(&after))
                .is_empty()
        );
    }
}
