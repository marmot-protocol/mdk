//! Compact live-engine facts for conversation capture. This is advisory
//! presentation data; mutation entry points still validate current authority.
use cgka_traits::app_components::GROUP_LIFECYCLE_COMPONENT_ID;
use cgka_traits::storage::StorageProvider;
use cgka_traits::{EngineError, EpochId, GroupId, GroupLifecycleState, MemberId};

use crate::Engine;

/// Canonical device membership, distinct from staged account roster projections.
/// Leaf indexes identify which device owns a notification destination.
pub struct CanonicalGroupMembership {
    pub local_leaf_active: bool,
    pub member_leaves: Vec<cgka_traits::engine::GroupMemberLeaf>,
}

/// Compact membership/capability scalars. No roster, administrator list,
/// unsupported-member identities, profile strings or MLS secrets escape.
/// Terminal groups retain mirrored epoch/member count but zero MLS-derived
/// administrator/blocker values, which are unavailable after removal/disband.
/// Membership is the existing record projection (including staged changes);
/// The admin policy remains canonical until commit acceptance; effective
/// self-admin status also requires projected membership.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupAuthorityFacts {
    pub epoch: EpochId,
    pub member_count: usize,
    pub is_member: bool,
    /// Whether the record's members list this account, terminal or not. A
    /// removed copy that still lists it lost only this device's leaf while
    /// the account stays in the group (mdk#2628 D62).
    pub account_listed: bool,
    /// Canonical admin policy membership gated by `is_member`. A staged
    /// membership change can suppress this before the admin policy changes.
    pub is_admin: bool,
    /// Distinct active administrator accounts in the canonical tree, or zero
    /// when terminal; not gated by self membership.
    pub admin_count: usize,
    pub removed: bool,
    pub unrecoverable: bool,
    pub disbanded: bool,
    pub reinitialized: bool,
    /// Whether the lifecycle component is enabled, matching the existing
    /// shared group projection; self permissions are gated separately.
    pub disbanding_enabled: bool,
    pub has_disbanding_blockers: bool,
}

/// One live engine borrow and one backend read boundary. Never combine a
/// startup/recovery copy of this with newer account rows: capture both under
/// the same worker operation and outer `StorageProvider::with_read_snapshot`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupAuthoritySnapshot {
    pub facts: GroupAuthorityFacts,
    pub lifecycle: GroupLifecycleState,
    pub disbanding: bool,
}

impl<S: StorageProvider> Engine<S> {
    /// Read authenticated canonical leaves without treating a sibling as this device.
    /// Pending commits do not change these facts until they merge.
    pub fn canonical_group_membership(
        &self,
        group_id: &GroupId,
    ) -> Result<CanonicalGroupMembership, EngineError> {
        self.ensure_group_live(group_id)?;
        self.storage.with_read_snapshot(|storage| {
            let terminal = self.live_group_record_in(storage, group_id)?.is_terminal();
            self.with_mls_group(group_id, |group| {
                let member_leaves = group
                    .members()
                    .map(|member| {
                        let credential =
                            openmls::prelude::BasicCredential::try_from(member.credential)
                                .map_err(|_| {
                                    EngineError::Backend("invalid member credential".into())
                                })?;
                        Ok(cgka_traits::engine::GroupMemberLeaf {
                            leaf_index: member.index.u32(),
                            member: MemberId::new(credential.identity().to_vec()),
                        })
                    })
                    .collect::<Result<Vec<_>, EngineError>>()?;
                let local_leaf_active = !terminal
                    && crate::identity::local_leaf_is_active(group, self.identity.self_id());
                Ok(CanonicalGroupMembership {
                    local_leaf_active,
                    member_leaves,
                })
            })
        })
    }

    /// Capture compact authority from the live, validated engine within one
    /// backend read snapshot. Reuse the engine's existing MLS cache; derive
    /// scalars and read lifecycle/disband gates on every capture. No network,
    /// readiness work or read acknowledgement is performed.
    pub fn group_authority(
        &self,
        group_id: &GroupId,
    ) -> Result<GroupAuthoritySnapshot, EngineError> {
        self.ensure_group_live(group_id)?;
        self.storage.with_read_snapshot(|_| {
            let facts = self.capture_group_authority_facts(group_id)?;
            let lifecycle = if facts.disbanded {
                GroupLifecycleState::Disbanded
            } else if facts.reinitialized {
                GroupLifecycleState::Reinitialized
            } else {
                self.epoch_manager
                    .state(group_id)
                    .map(GroupLifecycleState::from)
                    .ok_or_else(|| EngineError::UnknownGroup(group_id.clone()))?
            };
            Ok(GroupAuthoritySnapshot {
                facts,
                lifecycle,
                disbanding: self.disbanding_in_progress(group_id)?,
            })
        })
    }

    pub(crate) fn capture_group_authority_facts(
        &self,
        group_id: &GroupId,
    ) -> Result<GroupAuthorityFacts, EngineError> {
        let group = self.live_group_record(group_id)?;
        let reinitialized =
            group.reinitialized.is_some() || self.storage.reinit_successor(group_id)?.is_some();
        let account_listed = group
            .members
            .iter()
            .any(|m| &m.id == self.identity.self_id());
        let mut facts = GroupAuthorityFacts {
            epoch: group.epoch,
            member_count: group.members.len(),
            is_member: !group.is_terminal() && account_listed,
            account_listed,
            is_admin: false,
            admin_count: 0,
            removed: group.removed,
            unrecoverable: group.unrecoverable,
            disbanded: group.disbanded.is_some(),
            reinitialized,
            disbanding_enabled: group.disbanded.is_none()
                && !reinitialized
                && group
                    .required_capabilities
                    .app_components
                    .contains(GROUP_LIFECYCLE_COMPONENT_ID),
            has_disbanding_blockers: false,
        };
        if group.is_terminal() {
            return Ok(facts);
        }
        // The enclosing read pins both the mirrored record and data_version,
        // so existing MLS cache generation checks use this account snapshot.
        self.with_mls_group(group_id, |mls_group| {
            let mut admins = crate::app_components::admins_of_group(mls_group)?;
            admins.sort();
            admins.dedup();
            let active_accounts: std::collections::BTreeSet<_> = mls_group
                .members()
                .filter_map(|member| {
                    openmls::prelude::BasicCredential::try_from(member.credential).ok()
                })
                .map(|credential| credential.identity().to_vec())
                .collect();
            admins.retain(|admin| active_accounts.contains(admin.as_slice()));
            facts.admin_count = admins.len();
            facts.is_admin = facts.is_member
                && admins
                    .iter()
                    .any(|key| key.as_slice() == self.identity.self_id().as_slice());
            facts.has_disbanding_blockers = !facts.disbanding_enabled
                && !crate::app_components::lifecycle_support_blockers(mls_group)?.is_empty();
            Ok(facts)
        })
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
    use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent};
    use cgka_traits::engine::{CgkaEngine, CreateGroupRequest, SendIntent, SendResult};
    use cgka_traits::storage::GroupStorage;

    fn fixture() -> (Engine<storage_sqlite::SqliteAccountStorage>, GroupId) {
        let mut engine = test_engine();
        let (group, created) = engine
            .create_group(CreateGroupRequest {
                name: "authority".into(),
                description: String::new(),
                members: vec![],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            })
            .unwrap();
        if let SendResult::GroupCreated { pending, .. } = created {
            assert_eq!(
                engine.group_authority(&group).unwrap().lifecycle,
                GroupLifecycleState::PendingPublish
            );
            engine.confirm_published(pending).unwrap();
        }
        (engine, group)
    }

    #[test]
    fn canonical_membership_ignores_staged_roster_and_honors_terminal_copy() {
        let (engine, group) = fixture();
        let canonical = engine.canonical_group_membership(&group).unwrap();
        assert!(canonical.local_leaf_active);
        assert_eq!(canonical.member_leaves.len(), 1);
        assert_eq!(canonical.member_leaves[0].member, engine.self_id());
        let mut record = engine.storage.get_group(&group).unwrap();
        record.members.clear();
        engine.storage.put_group(&record).unwrap();
        assert!(!engine.group_authority(&group).unwrap().facts.is_member);
        assert!(
            engine
                .canonical_group_membership(&group)
                .unwrap()
                .local_leaf_active
        );
        record.removed = true;
        engine.storage.put_group(&record).unwrap();
        assert!(
            !engine
                .canonical_group_membership(&group)
                .unwrap()
                .local_leaf_active
        );
    }

    #[test]
    fn group_authority_stays_consistent_across_message_ratchets_and_other_groups() {
        let (mut engine, group) = fixture();
        let first = engine.group_authority(&group).unwrap();
        assert!(first.facts.is_member);
        assert!(first.facts.is_admin);
        assert_eq!(first.facts.admin_count, 1);
        assert_eq!(first.facts.member_count, 1);
        assert_eq!(first.lifecycle, GroupLifecycleState::Stable);
        assert_eq!(
            first.facts.has_disbanding_blockers,
            !engine
                .disbanding_support_blockers(&group)
                .unwrap()
                .is_empty()
        );
        let payload = MarmotAppEvent::new(
            hex::encode(engine.self_id().as_slice()),
            1_700_000_000,
            MARMOT_APP_EVENT_KIND_CHAT,
            vec![],
            "hello",
        )
        .encode()
        .unwrap();
        engine
            .send(SendIntent::AppMessage {
                group_id: group.clone(),
                payload,
                expected_epoch: None,
                only_to_members: None,
            })
            .unwrap();
        engine
            .create_group(CreateGroupRequest {
                name: "unrelated".into(),
                description: String::new(),
                members: vec![],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            })
            .unwrap();
        assert_eq!(engine.group_authority(&group).unwrap(), first);
    }

    #[test]
    fn group_authority_reads_aborted_and_replaced_records_consistently() {
        let (engine, group) = fixture();
        let initial = engine.group_authority(&group).unwrap();
        let mut record = engine.storage.get_group(&group).unwrap();
        let error = engine
            .storage
            .with_transaction(|store| {
                record.unrecoverable = true;
                store.put_group(&record)?;
                assert!(engine.group_authority(&group)?.facts.unrecoverable);
                Err::<(), EngineError>(EngineError::Other("rollback".into()))
            })
            .unwrap_err();
        assert!(matches!(error, EngineError::Other(msg) if msg == "rollback"));
        assert_eq!(engine.group_authority(&group).unwrap(), initial);
        record.unrecoverable = false;
        record.removed = true;
        engine.storage.put_group(&record).unwrap();
        let removed = engine.group_authority(&group).unwrap();
        assert!(removed.facts.removed);
        assert!(!removed.facts.is_member);
        assert!(!removed.facts.is_admin);
        record.removed = false;
        engine.storage.put_group(&record).unwrap();
        assert_eq!(engine.group_authority(&group).unwrap(), initial);
    }

    #[test]
    fn group_authority_missing_or_unhydrated_epoch_never_defaults_to_stable() {
        let (mut engine, group) = fixture();
        engine.group_authority(&group).unwrap();
        engine.epoch_manager.clear_group_state(&group);
        assert!(matches!(
            engine.group_authority(&group),
            Err(EngineError::UnknownGroup(_))
        ));
        engine.unhydrated_groups.insert(group.clone());
        assert!(matches!(
            engine.group_authority(&group),
            Err(EngineError::GroupNotHydrated(_))
        ));
        engine.storage.close().unwrap();
        engine.unhydrated_groups.remove(&group);
        assert!(matches!(
            engine.group_authority(&group),
            Err(EngineError::Storage(cgka_traits::StorageError::Closed(_)))
        ));
    }
    #[test]
    fn group_authority_reads_lifecycle_again() {
        let (mut engine, group) = fixture();
        engine.group_authority(&group).unwrap();
        engine.epoch_manager.mark_unrecoverable(&group);
        assert_eq!(
            engine.group_authority(&group).unwrap().lifecycle,
            GroupLifecycleState::Unrecoverable
        );
    }
    #[test]
    fn group_authority_preserves_enabled_component_after_removal() {
        let (engine, group) = fixture();
        let mut record = engine.storage.get_group(&group).unwrap();
        record
            .required_capabilities
            .app_components
            .insert(GROUP_LIFECYCLE_COMPONENT_ID);
        record.removed = true;
        engine.storage.put_group(&record).unwrap();
        let facts = engine.group_authority(&group).unwrap().facts;
        assert!(facts.disbanding_enabled);
        assert!(!facts.is_member);
        assert!(!facts.is_admin);
        assert_eq!(facts.admin_count, 0);
        assert!(!facts.has_disbanding_blockers);
        assert!(!facts.reinitialized);
    }

    #[test]
    fn group_authority_tracks_reinitialized_lifecycle_and_facts() {
        let (engine, group) = fixture();
        let mut record = engine.storage.get_group(&group).unwrap();
        record
            .required_capabilities
            .app_components
            .insert(GROUP_LIFECYCLE_COMPONENT_ID);
        record.reinitialized = Some(cgka_traits::group::ReInitTombstone {
            old_group_epoch: EpochId(1),
            old_ciphersuite: 0x0001,
            new_group_id: GroupId::new(vec![0x99; 16]),
            new_version: 1,
            new_ciphersuite: 0x0021,
            primary_creator: MemberId::new(vec![0x11; 32]),
            old_creator_leaf_index: 0,
            primary_creator_signature_key: vec![0x22; 32],
            local_was_committer_leaf: true,
            old_leaf_keys: Vec::new(),
            former_members: Vec::new(),
            origin_commit_id: None,
            commit_digest: [0u8; 32],
            openmls_reinit_info: None,
            resumption_psk_erased: true,
            staged_creator_offers: None,
            settled_at: 10,
            abandonment_deadline: 100,
            dismissed: false,
            announced: false,
            accepted_reinit_welcomes: Vec::new(),
            new_extensions_tls: Vec::new(),
        });
        engine.storage.put_group(&record).unwrap();
        let authority = engine.group_authority(&group).unwrap();
        assert!(authority.facts.reinitialized);
        assert!(!authority.facts.disbanded);
        assert!(!authority.facts.is_member);
        assert!(!authority.facts.disbanding_enabled);
        assert_eq!(authority.lifecycle, GroupLifecycleState::Reinitialized);

        // Multi-hop lineage persistence and successor lookups.
        let g2 = GroupId::new(vec![0x99; 16]);
        let g3 = GroupId::new(vec![0xaa; 16]);
        let e12 = cgka_traits::group::GroupReInitLineageEdge {
            predecessor_group_id: group.clone(),
            successor_group_id: g2.clone(),
            old_group_epoch: EpochId(1),
            new_ciphersuite: 0x0021,
            authenticated_at: cgka_traits::Timestamp(10),
        };
        let e23 = cgka_traits::group::GroupReInitLineageEdge {
            predecessor_group_id: g2.clone(),
            successor_group_id: g3.clone(),
            old_group_epoch: EpochId(3),
            new_ciphersuite: 0x0021,
            authenticated_at: cgka_traits::Timestamp(20),
        };
        engine.storage.record_group_reinit_lineage(&e12).unwrap();
        engine.storage.record_group_reinit_lineage(&e23).unwrap();
        assert_eq!(
            engine.storage.reinit_successor(&group).unwrap(),
            Some(e12.clone())
        );
        assert_eq!(
            engine.storage.reinit_successor(&g2).unwrap(),
            Some(e23.clone())
        );
        assert_eq!(
            engine.storage.list_group_reinit_lineage().unwrap(),
            vec![e12, e23]
        );
    }
}
