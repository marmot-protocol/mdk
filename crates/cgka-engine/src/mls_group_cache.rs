//! Loaded [`MlsGroup`]s kept across engine calls.
//!
//! `MlsGroup::load` is 13 storage reads plus a ratchet-tree decode that grows
//! with the member count, and the send, receive, and group-read paths each
//! paid it on every call. An entry is reused only while the storage backend's
//! OpenMLS write generation for that group
//! (`StorageProvider::mls_group_write_generation`) is unchanged since the
//! entry was stored, so a write through a freshly loaded group, a snapshot
//! restore, or a rolled-back transaction invalidates it without any call-site
//! bookkeeping. A write to another group's state leaves the entry alone.
//!
//! Protocol: `take` removes the entry for the duration of an operation and
//! records the generation it saw. `return_unmodified` stores the object back
//! only if that generation is still current, so it is safe on any exit that
//! did not write through the object. `return` stores it back after an
//! operation that wrote through the object, and only if no other connection
//! committed meanwhile. An error path after a write drops the object.
//!
//! The generation is the group's write count on the storage connection
//! (plus every write that moves all groups: rollbacks, restores, wipes) and
//! SQLite's `data_version`, which moves on commits from other connections and
//! processes. What it cannot see is a second writer on the same connection
//! touching this group's state during an operation; the engine is the only
//! writer of group state on its connection and is single-threaded per
//! account, so that case does not arise.

use std::collections::HashMap;
use std::sync::Mutex;

use cgka_traits::error::EngineError;
use cgka_traits::storage::StorageProvider;
use cgka_traits::types::GroupId;
use openmls::group::MlsGroup;

use crate::engine::Engine;

/// Entries kept at once; storing one more evicts the least recently used.
const MAX_CACHED_MLS_GROUPS: usize = 32;

/// The half of a generation that comes from other connections and processes;
/// see `StorageProvider::mls_write_generation`.
fn foreign_half(generation: u64) -> u64 {
    generation >> 32
}

struct CachedMlsGroup {
    generation: u64,
    group: MlsGroup,
    /// When the entry was last stored; the smallest is evicted first.
    last_used: u64,
}

#[derive(Default)]
struct CacheEntries {
    entries: HashMap<GroupId, CachedMlsGroup>,
    /// Source of `last_used` stamps; only grows.
    clock: u64,
}

#[derive(Default)]
pub(crate) struct MlsGroupCache {
    entries: Mutex<CacheEntries>,
    /// Generation observed when each in-flight group was taken.
    taken: Mutex<HashMap<GroupId, u64>>,
}

impl MlsGroupCache {
    pub(crate) fn forget_group(&self, group_id: &GroupId) {
        self.entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entries
            .remove(group_id);
        self.taken
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(group_id);
    }

    #[cfg(test)]
    pub(crate) fn contains_group(&self, group_id: &GroupId) -> bool {
        self.entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entries
            .contains_key(group_id)
            || self
                .taken
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .contains_key(group_id)
    }

    fn store(&self, group_id: &GroupId, generation: u64, group: MlsGroup) {
        let mut cache = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if cache.entries.len() >= MAX_CACHED_MLS_GROUPS
            && !cache.entries.contains_key(group_id)
            && let Some(oldest) = cache
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(id, _)| id.clone())
        {
            cache.entries.remove(&oldest);
        }
        cache.clock += 1;
        let last_used = cache.clock;
        cache.entries.insert(
            group_id.clone(),
            CachedMlsGroup {
                generation,
                group,
                last_used,
            },
        );
    }

    /// Remove and return the entry for `group_id` if it is still current.
    fn take_current(&self, group_id: &GroupId, generation: u64) -> Option<MlsGroup> {
        let cached = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entries
            .remove(group_id)?;
        (cached.generation == generation).then_some(cached.group)
    }

    fn taken_at(&self, group_id: &GroupId) -> Option<u64> {
        self.taken
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(group_id)
    }

    pub(crate) fn peek_taken(&self, group_id: &GroupId) -> Option<u64> {
        self.taken
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(group_id)
            .copied()
    }
}

impl<S: StorageProvider> Engine<S> {
    /// The OpenMLS state of `group_id`, read through `mls` (the engine's
    /// store, or the one a transaction hands its closure), for an engine path
    /// that acts on it. `None` for a group with no OpenMLS state.
    ///
    /// Refused with `UnknownGroup` when the group's interrupted rewind could
    /// not be restored at open (mdk#3272): until the next open its OpenMLS
    /// state is a retained anchor's, not live state. Only that quarantine
    /// reason is refused. Every other one keeps genuine local state, which
    /// its repair (a hydration retry, a re-join) reads, and the data-path
    /// gates refuse those groups where they must (mdk#3280). `clippy.toml`
    /// bans `MlsGroup::load` in this crate, and each raw load allows the lint
    /// with the reason it may skip this check.
    pub(crate) fn load_mls_group_in<
        M: openmls_traits::storage::StorageProvider<{ openmls_traits::storage::CURRENT_VERSION }>,
    >(
        &self,
        mls: &M,
        group_id: &GroupId,
    ) -> Result<Option<MlsGroup>, EngineError> {
        if self.quarantined_reason(group_id)
            == Some(cgka_traits::engine::GroupHydrationQuarantineReason::RewindRestoreFailed)
        {
            return Err(EngineError::UnknownGroup(group_id.clone()));
        }
        #[expect(clippy::disallowed_methods, reason = "the gated load itself")]
        let group = MlsGroup::load(
            mls,
            &openmls::group::GroupId::from_slice(group_id.as_slice()),
        )
        .map_err(|error| EngineError::Backend(format!("load group: {error:?}")))?;
        Ok(group)
    }

    /// [`Self::load_mls_group_in`] through the engine's store, refusing a
    /// group with no OpenMLS state as `UnknownGroup`.
    pub(crate) fn load_mls_group(&self, group_id: &GroupId) -> Result<MlsGroup, EngineError> {
        self.load_mls_group_in(self.storage.mls_storage(), group_id)?
            .ok_or_else(|| EngineError::UnknownGroup(group_id.clone()))
    }

    /// The group's `MlsGroup`: the cached object when nothing has written to
    /// the group's OpenMLS state since it was stored, otherwise a fresh load through
    /// [`Self::load_mls_group_in`]. `None` for an unknown group.
    pub(crate) fn take_mls_group(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MlsGroup>, EngineError> {
        // Sampled before the load so a write that lands during the load still
        // invalidates the object on return.
        let generation = self.storage.mls_group_write_generation(group_id);
        if let Some(generation) = generation {
            self.mls_group_cache
                .taken
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(group_id.clone(), generation);
            if let Some(group) = self.mls_group_cache.take_current(group_id, generation) {
                return Ok(Some(group));
            }
        } else {
            self.mls_group_cache.taken_at(group_id);
        }
        self.load_mls_group_in(self.storage.mls_storage(), group_id)
    }

    /// Store `group` after an operation that wrote through it and succeeded.
    /// Dropped instead when another connection committed since the take, so
    /// an object derived from the earlier state is never tagged as current.
    pub(crate) fn return_mls_group(&self, group_id: &GroupId, group: MlsGroup) {
        let taken = self.mls_group_cache.taken_at(group_id);
        let Some(now) = self.storage.mls_group_write_generation(group_id) else {
            return;
        };
        if taken.is_none_or(|taken| foreign_half(taken) != foreign_half(now)) {
            return;
        }
        self.mls_group_cache.store(group_id, now, group);
    }

    /// Store `group` after an operation that did not write through it. Kept
    /// only if nothing wrote to the group's OpenMLS state (or moved every
    /// group's) since the take, which makes this safe on every early exit
    /// regardless of what else ran.
    pub(crate) fn return_unmodified_mls_group(&self, group_id: &GroupId, group: MlsGroup) {
        let taken = self.mls_group_cache.taken_at(group_id);
        let Some(now) = self.storage.mls_group_write_generation(group_id) else {
            return;
        };
        if taken != Some(now) {
            return;
        }
        self.mls_group_cache.store(group_id, now, group);
    }

    /// Run a read-only `f` against the group's `MlsGroup` and keep the object
    /// cached afterwards. `f` must not write through the group.
    pub(crate) fn with_mls_group<R>(
        &self,
        group_id: &GroupId,
        f: impl FnOnce(&MlsGroup) -> Result<R, EngineError>,
    ) -> Result<R, EngineError> {
        let group = self
            .take_mls_group(group_id)?
            .ok_or_else(|| EngineError::UnknownGroup(group_id.clone()))?;
        let result = f(&group);
        self.return_unmodified_mls_group(group_id, group);
        result
    }
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "tests load OpenMLS state directly to write through it"
)]
mod tests {
    use cgka_traits::engine::{CgkaEngine, CreateGroupRequest, SendResult};
    use cgka_traits::error::EngineError;
    use cgka_traits::storage::StorageProvider;
    use cgka_traits::types::EpochId;
    use openmls::prelude::{LeafNodeParameters, MlsGroup};
    use openmls_traits::storage::StorageProvider as OpenMlsStorageProvider;
    use storage_sqlite::{SqlCipherKey, SqliteAccountStorage};

    use super::{MAX_CACHED_MLS_GROUPS, MlsGroupCache};
    use crate::Engine;
    use crate::distributed_convergence::tests::test_engine_with_storage;
    use crate::provider::EngineOpenMlsProvider;
    use cgka_traits::types::GroupId;

    fn create_confirmed_group(engine: &mut Engine<SqliteAccountStorage>) -> GroupId {
        let (group_id, created) = engine
            .create_group(CreateGroupRequest {
                name: "cache".into(),
                description: String::new(),
                members: vec![],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            })
            .unwrap();
        let SendResult::GroupCreated { pending, .. } = created else {
            panic!("expected a legacy creation");
        };
        engine.confirm_published(pending).unwrap();
        group_id
    }

    /// Whether `group_id`'s cached object would be served by the next take:
    /// stored, and stored at the group's current generation. Puts it back.
    fn serves_cached(engine: &Engine<SqliteAccountStorage>, group_id: &GroupId) -> bool {
        let generation = engine.storage.mls_group_write_generation(group_id).unwrap();
        let Some(group) = engine.mls_group_cache.take_current(group_id, generation) else {
            return false;
        };
        engine.mls_group_cache.store(group_id, generation, group);
        true
    }

    #[test]
    fn reconciliation_after_publication_reuses_only_unchanged_groups() {
        use cgka_traits::app_components::GROUP_PROFILE_COMPONENT_ID;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reconcile.sqlite");
        let key = SqlCipherKey::raw([0x45; 32]);
        let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let foreign = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let mut creator = test_engine_with_storage(storage.clone());
        let id = create_confirmed_group(&mut creator);
        let mls_id = openmls::group::GroupId::from_slice(id.as_slice());
        let ids = [
            GROUP_PROFILE_COMPONENT_ID,
            0xf333,
            GROUP_PROFILE_COMPONENT_ID,
        ];
        let push = creator.group_push_v2_context(&id).unwrap();
        let components = creator.app_components(&id, &ids).unwrap();
        let admins = creator.admin_pubkeys(&id).unwrap();
        drop(creator);
        let reopen = || {
            let mut engine = test_engine_with_storage(storage.clone());
            engine.hydrate_stable_groups_from_storage().unwrap();
            engine.ensure_hydrated_batch(std::slice::from_ref(&id))[0]
                .as_ref()
                .unwrap();
            engine.app_owned_components(&id).unwrap();
            engine.group_ciphersuite(&id).unwrap();
            engine
        };

        let engine = reopen();
        assert_eq!(engine.group_push_v2_context(&id).unwrap(), push);
        assert_eq!(engine.app_components(&id, &ids).unwrap(), components);
        assert_eq!(engine.admin_pubkeys(&id).unwrap(), admins);
        assert!(!serves_cached(&engine, &id), "reconciliation reloaded MLS");
        assert_eq!(engine.group_push_v2_context(&id).unwrap(), push);
        assert!(serves_cached(&engine, &id));

        // A write at the same epoch between cleanup and projection.
        let engine = reopen();
        assert_eq!(engine.group_push_v2_context(&id).unwrap(), push);
        let mut group = MlsGroup::load(storage.mls_storage(), &mls_id)
            .unwrap()
            .unwrap();
        let config = group.configuration().clone();
        group
            .set_configuration(storage.mls_storage(), &config)
            .unwrap();
        assert_eq!(engine.app_components(&id, &ids).unwrap(), components);
        assert!(serves_cached(&engine, &id));

        let before_push = reopen();
        let before_admin = reopen();
        assert_eq!(before_admin.group_push_v2_context(&id).unwrap(), push);
        assert_eq!(before_admin.app_components(&id, &ids).unwrap(), components);
        OpenMlsStorageProvider::delete_group_state(foreign.mls_storage(), &mls_id).unwrap();
        assert!(
            matches!(before_push.group_push_v2_context(&id), Err(EngineError::UnknownGroup(g)) if g == id)
        );
        assert!(
            matches!(before_admin.admin_pubkeys(&id), Err(EngineError::UnknownGroup(g)) if g == id)
        );
    }

    #[test]
    fn batch_hydration_serves_empty_components_once_and_observes_invalidation() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let mut creator = test_engine_with_storage(storage.clone());
        let group_id = create_confirmed_group(&mut creator);
        let suite = creator.group_ciphersuite(&group_id).unwrap();
        drop(creator);
        let mut engine = test_engine_with_storage(storage.clone());
        engine.hydrate_stable_groups_from_storage().unwrap();
        assert!(matches!(
            engine.app_owned_components(&group_id),
            Err(EngineError::GroupNotHydrated(id)) if id == group_id
        ));
        engine.ensure_hydrated_batch(std::slice::from_ref(&group_id))[0]
            .as_ref()
            .unwrap();
        assert!(engine.app_owned_components(&group_id).unwrap().is_empty());
        assert_eq!(engine.group_ciphersuite(&group_id).unwrap(), suite);
        assert!(
            !serves_cached(&engine, &group_id),
            "publication reloaded MLS"
        );
        assert!(engine.app_owned_components(&group_id).unwrap().is_empty());
        assert!(serves_cached(&engine, &group_id));

        let mut reopened = test_engine_with_storage(storage.clone());
        reopened.hydrate_stable_groups_from_storage().unwrap();
        reopened.ensure_hydrated_batch(std::slice::from_ref(&group_id))[0]
            .as_ref()
            .unwrap();
        let mls_id = openmls::group::GroupId::from_slice(group_id.as_slice());
        OpenMlsStorageProvider::delete_group_state(storage.mls_storage(), &mls_id).unwrap();
        assert!(matches!(
            reopened.app_owned_components(&group_id),
            Err(EngineError::UnknownGroup(id)) if id == group_id
        ));
        assert!(matches!(
            reopened.group_ciphersuite(&group_id),
            Err(EngineError::UnknownGroup(id)) if id == group_id
        ));
    }

    /// A write to one group's OpenMLS state makes that group's cached object
    /// stale and leaves every other group's cached object current.
    #[test]
    fn a_write_to_one_group_keeps_other_groups_cached() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let mut engine = test_engine_with_storage(storage.clone());
        let written = create_confirmed_group(&mut engine);
        let untouched = create_confirmed_group(&mut engine);
        for group_id in [&written, &untouched] {
            engine.with_mls_group(group_id, |_| Ok(())).unwrap();
            assert!(serves_cached(&engine, group_id));
        }

        let mut group = MlsGroup::load(
            storage.mls_storage(),
            &openmls::group::GroupId::from_slice(written.as_slice()),
        )
        .unwrap()
        .unwrap();
        let configuration = group.configuration().clone();
        group
            .set_configuration(storage.mls_storage(), &configuration)
            .unwrap();

        assert!(
            !serves_cached(&engine, &written),
            "a write through another object must invalidate the written group's entry"
        );
        assert!(
            serves_cached(&engine, &untouched),
            "a write to another group must not evict this group's entry"
        );
    }

    /// Storing past the cap evicts only the least recently stored entry.
    #[test]
    fn storing_past_the_cap_evicts_only_the_least_recently_used_group() {
        use crate::engine::DEFAULT_CIPHERSUITE;
        use openmls::prelude::{BasicCredential, CredentialWithKey, MlsGroupCreateConfig};
        use openmls_basic_credential::SignatureKeyPair;

        let provider = openmls_rust_crypto::OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(DEFAULT_CIPHERSUITE.signature_algorithm()).unwrap();
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(DEFAULT_CIPHERSUITE)
            .build();
        let new_group = || {
            MlsGroup::new(
                &provider,
                &signer,
                &config,
                CredentialWithKey {
                    credential: BasicCredential::new(b"lru".to_vec()).into(),
                    signature_key: signer.public().into(),
                },
            )
            .unwrap()
        };
        let id = |n: usize| GroupId::new(vec![u8::try_from(n).unwrap(); 16]);
        let cache = MlsGroupCache::default();
        for n in 0..MAX_CACHED_MLS_GROUPS {
            cache.store(&id(n), 7, new_group());
        }
        // Using the oldest entry makes the second-stored one least recent.
        let reused = cache.take_current(&id(0), 7).unwrap();
        cache.store(&id(0), 7, reused);

        cache.store(&id(MAX_CACHED_MLS_GROUPS), 7, new_group());

        let cached = (0..=MAX_CACHED_MLS_GROUPS)
            .filter(|n| cache.contains_group(&id(*n)))
            .collect::<Vec<_>>();
        let expected = (0..=MAX_CACHED_MLS_GROUPS)
            .filter(|n| *n != 1)
            .collect::<Vec<_>>();
        assert_eq!(cached, expected);
    }

    #[test]
    fn group_context_tracks_storage_after_rollback_and_foreign_writes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.sqlite");
        let key = SqlCipherKey::raw([0x43; 32]);
        let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let foreign = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let mut engine = test_engine_with_storage(storage.clone());

        for return_kind in ["cached", "modified", "unmodified"] {
            let group_id = create_confirmed_group(&mut engine);
            assert_eq!(engine.group_context(&group_id).unwrap().epoch(), EpochId(0));
            assert_eq!(engine.group_context(&group_id).unwrap().epoch(), EpochId(0));

            let mls_id = openmls::group::GroupId::from_slice(group_id.as_slice());
            if return_kind == "cached" {
                // A genuine MLS advance is returned while the outer transaction is
                // still open. Its rollback must invalidate that advanced object.
                let aborted = storage.with_transaction(|_| {
                    let provider = EngineOpenMlsProvider::<SqliteAccountStorage>::new(
                        &engine.crypto,
                        storage.mls_storage(),
                    );
                    let mut group = engine.take_mls_group(&group_id)?.unwrap();
                    group
                        .self_update(
                            &provider,
                            engine.identity.signer(),
                            LeafNodeParameters::default(),
                        )
                        .unwrap();
                    group.merge_pending_commit(&provider).unwrap();
                    engine.return_mls_group(&group_id, group);
                    assert_eq!(engine.group_context(&group_id)?.epoch(), EpochId(1));
                    Err::<(), EngineError>(EngineError::Other("rollback cache fixture".into()))
                });
                assert!(matches!(aborted, Err(EngineError::Other(reason))
                    if reason == "rollback cache fixture"));
                assert_eq!(
                    MlsGroup::load(storage.mls_storage(), &mls_id)
                        .unwrap()
                        .unwrap()
                        .epoch()
                        .as_u64(),
                    0
                );
                assert_eq!(engine.group_context(&group_id).unwrap().epoch(), EpochId(0));
            }

            let mut taken = match return_kind {
                "cached" => None,
                _ => Some(engine.take_mls_group(&group_id).unwrap().unwrap()),
            };
            if return_kind == "modified" {
                let group = taken.as_mut().unwrap();
                let configuration = group.configuration().clone();
                group
                    .set_configuration(storage.mls_storage(), &configuration)
                    .unwrap();
            }
            // This is a separate SQLCipher connection, not a clone sharing the
            // writer's generation counter. Its committed write changes data_version.
            OpenMlsStorageProvider::delete_group_state(foreign.mls_storage(), &mls_id).unwrap();
            assert!(
                MlsGroup::load(foreign.mls_storage(), &mls_id)
                    .unwrap()
                    .is_none()
            );
            if let Some(group) = taken {
                match return_kind {
                    "modified" => engine.return_mls_group(&group_id, group),
                    "unmodified" => engine.return_unmodified_mls_group(&group_id, group),
                    _ => unreachable!(),
                }
            }
            assert!(
                matches!(engine.group_context(&group_id), Err(EngineError::UnknownGroup(id)) if id == group_id),
                "{return_kind}: a public context must never expose stale MLS state"
            );
        }
    }
}
