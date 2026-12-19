//! Re-advertising newly supported app components in this device's own leaf
//! (spec `app-components/README.md`, "Enabling a Component in an Existing
//! Group").
//!
//! `marmot.group.avatar-url.v1` is the vehicle: it is optional for new
//! groups, so a group created by builds that did not support it does not
//! require it, which is exactly the shape a new component has in every existing
//! group. A "new build" is an engine reopened on the same storage with a
//! larger supported set.
//!
//! Covers:
//! - A self-update re-advertises newly supported components in the own leaf,
//!   and a peer accepts the refreshed leaf.
//! - A leaf is reported stale only while a self-update would change it.

use cgka_engine::Engine;
use cgka_traits::app_components::{
    APP_COMPONENTS_COMPONENT_ID, AppComponentId, GROUP_AVATAR_URL_COMPONENT_ID,
    decode_components_list, default_group_components,
};
use cgka_traits::engine::{CgkaEngine, SendIntent, SendResult};
use cgka_traits::group::ProtocolProfile;
use cgka_traits::types::{GroupId, MemberId, MessageId};
use sha2::{Digest, Sha256};
use storage_sqlite::SqliteAccountStorage;

use super::fixtures::{
    MockPeeler, builder, found_group, group_request, pad32, publish, self_remove_registry,
};
use crate::support::raw_inbox::join_raw;

fn leaf_builder(
    id: &[u8],
    storage: SqliteAccountStorage,
    supported: Vec<AppComponentId>,
) -> cgka_engine::EngineBuilder<SqliteAccountStorage> {
    let peeler = MockPeeler(|bytes: &[u8]| MessageId::new(Sha256::digest(bytes).to_vec()));
    builder(id, storage, self_remove_registry(), Box::new(peeler))
        .supported_app_components(supported)
}

const NEW: AppComponentId = GROUP_AVATAR_URL_COMPONENT_ID;

/// The supported set of a build that predates the vehicle component.
fn old_components() -> Vec<AppComponentId> {
    default_group_components().into_iter().collect()
}

fn new_components() -> Vec<AppComponentId> {
    let mut components = old_components();
    components.push(NEW);
    components
}

fn open(
    id: &[u8],
    storage: SqliteAccountStorage,
    supported: Vec<AppComponentId>,
    clock: &cgka_engine::ManualConvergenceClock,
) -> Engine<SqliteAccountStorage> {
    let mut engine = leaf_builder(id, storage, supported)
        .protocol_profile(ProtocolProfile::Current)
        .convergence_clock(std::sync::Arc::new(clock.clone()))
        .build()
        .unwrap();
    engine.hydrate_all_stored_groups().unwrap();
    engine
}

struct Device {
    id: &'static [u8],
    storage: SqliteAccountStorage,
    engine: Engine<SqliteAccountStorage>,
    clock: cgka_engine::ManualConvergenceClock,
}

impl Device {
    fn old(id: &'static [u8]) -> Self {
        let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let clock = cgka_engine::ManualConvergenceClock::new(0, 1_800_000_000_000);
        let engine = open(id, storage.clone(), old_components(), &clock);
        Self {
            id,
            storage,
            engine,
            clock,
        }
    }

    /// Reopen on the same storage as a build that supports the vehicle.
    fn upgrade(&mut self) {
        self.engine = open(self.id, self.storage.clone(), new_components(), &self.clock);
    }
}

/// A two-member group created by builds that predate the vehicle component.
/// Alice is the creator and only admin.
fn old_group(alice: &mut Device, bob: &mut Device) -> GroupId {
    let bob_kp = bob.engine.fresh_key_package().unwrap();
    let (gid, mut welcomes) = found_group(
        &mut alice.engine,
        group_request("predates the component", vec![bob_kp]),
    );
    join_raw(&mut bob.engine, welcomes.remove(0)).unwrap();
    assert!(
        !required_components(&alice.engine, &gid).contains(&NEW),
        "the vehicle group must not require the component yet"
    );
    gid
}

fn required_components(
    engine: &Engine<SqliteAccountStorage>,
    gid: &GroupId,
) -> Vec<AppComponentId> {
    decode_components_list(
        &engine
            .app_component(gid, APP_COMPONENTS_COMPONENT_ID)
            .unwrap()
            .expect("current-profile groups carry app_components"),
    )
    .unwrap()
    .into_iter()
    .collect()
}

/// Send `intent` from `from`, confirm it, and deliver the commit to `to`.
fn commit_and_deliver(
    from: &mut Engine<SqliteAccountStorage>,
    to: &mut Engine<SqliteAccountStorage>,
    gid: &GroupId,
    intent: SendIntent,
    clock: &cgka_engine::ManualConvergenceClock,
) {
    let commit = publish(from, intent);
    let target = from.epoch(gid).unwrap();
    to.ingest(commit).unwrap();
    for _ in 0..24 {
        if to.epoch(gid).unwrap() == target {
            return;
        }
        clock.advance_ms(250);
        to.advance_convergence(gid).unwrap();
    }
    assert_eq!(to.epoch(gid).unwrap(), target, "peer applied the commit");
}

#[test]
fn self_update_readvertises_newly_supported_components() {
    let mut alice = Device::old(b"alice-leaf-refresh");
    let mut bob = Device::old(b"bob-leaf-refresh");
    let gid = old_group(&mut alice, &mut bob);
    assert!(
        alice
            .engine
            .own_leaf_missing_app_components(&gid)
            .unwrap()
            .is_empty()
    );

    alice.upgrade();
    assert_eq!(
        alice
            .engine
            .own_leaf_missing_app_components(&gid)
            .unwrap()
            .ids
            .into_iter()
            .collect::<Vec<_>>(),
        vec![NEW],
        "the new build notices its leaf is stale"
    );

    commit_and_deliver(
        &mut alice.engine,
        &mut bob.engine,
        &gid,
        SendIntent::SelfUpdate {
            group_id: gid.clone(),
        },
        &bob.clock,
    );

    assert!(
        alice
            .engine
            .own_leaf_missing_app_components(&gid)
            .unwrap()
            .is_empty(),
        "the self-update re-advertised the supported set"
    );
    let bob_member = MemberId::new(pad32(b"bob-leaf-refresh"));
    assert_eq!(
        bob.engine
            .app_component_support_blockers(&gid, NEW)
            .unwrap(),
        vec![bob_member],
        "the peer accepted alice's refreshed leaf; only bob's own leaf is still stale"
    );
}

#[test]
fn a_legacy_profile_leaf_is_refreshed_once_not_on_every_cycle() {
    // `own_leaf_missing_app_components` reports a leaf stale only when a
    // self-update would change it. Legacy-profile leaves carry the legacy proof
    // extension alongside an app_data_dictionary, so one self-update refreshes
    // them and the report clears; it must not stay stale and re-arm forever.
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let build = |storage: SqliteAccountStorage, supported: Vec<AppComponentId>| {
        let mut engine = leaf_builder(b"legacy-leaf", storage, supported)
            .legacy_compatibility_profile()
            .build()
            .unwrap();
        engine.hydrate_all_stored_groups().unwrap();
        engine
    };
    let mut engine = build(storage.clone(), old_components());
    let (gid, created) = engine
        .create_group(group_request("legacy", vec![]))
        .unwrap();
    if let SendResult::GroupCreated { pending, .. } = created {
        engine.confirm_published(pending).unwrap();
    }
    drop(engine);
    let mut engine = build(storage, new_components());
    assert_eq!(
        engine
            .own_leaf_missing_app_components(&gid)
            .unwrap()
            .ids
            .into_iter()
            .collect::<Vec<_>>(),
        vec![NEW]
    );
    publish(
        &mut engine,
        SendIntent::SelfUpdate {
            group_id: gid.clone(),
        },
    );
    assert!(
        engine
            .own_leaf_missing_app_components(&gid)
            .unwrap()
            .is_empty(),
        "one self-update refreshes a legacy leaf"
    );
}
