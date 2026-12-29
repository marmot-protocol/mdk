//! Recovery of a group that an older version left on another state.
//!
//! MDK reads past group state on an in-memory copy
//! ([`crate::overlay_storage`]) and applies a convergence result as one storage
//! unit, so a crash leaves live state as it was. Older versions wrote to the
//! stored group itself, step by step, after saving its live state in a
//! snapshot. When the process died in between, that snapshot is the only copy
//! of the live state, and it has to be restored before anything reads the
//! group. Nothing writes such a snapshot any more: one that is found here was
//! left before an upgrade.

use cgka_traits::storage::{StorageError, StorageProvider, StorageResult};
use cgka_traits::types::GroupId;
use std::collections::BTreeMap;

const TRACE_TARGET: &str = "cgka_engine::interrupted_rewinds";

/// What the snapshot of the live state was called while a group was rewound,
/// one prefix for each place that did it. Devices may still hold them, so none
/// may change or go. No prefix is a prefix of another.
const REWIND_PREFIXES: [&str; 10] = [
    "peel-restore-",
    "retention-restore-",
    "encrypted-media-source-restore-",
    "moderation-source-restore-",
    "device-tag-source-restore-",
    "hydrate-selfremove-probe-",
    REPLAY_PREFIX,
    "openmls-retained-probe-",
    "openmls-branch-probe-",
    "history-lineage-proof-",
];

/// The replay of a candidate path, the only rewind that could run inside
/// another one: the convergence pass and the deferred-peel sweep replayed
/// candidates while the group was on a retained anchor.
const REPLAY_PREFIX: &str = "openmls-probe-";

/// What the snapshot of the live state was called while a convergence result
/// was applied.
const APPLY_PREFIX: &str = "openmls-apply-";

/// Restore every group's interrupted rewind, and return the groups where that
/// failed.
///
/// Engine construction runs this before it reads any group, so every reader of
/// a stored record sees live state (mdk#3272). One listing finds the snapshots
/// of all groups; only a group that has one costs more.
pub(crate) fn recover_rewinds_at_open<S: StorageProvider>(
    storage: &S,
) -> StorageResult<Vec<GroupId>> {
    let mut found: BTreeMap<Vec<u8>, Vec<String>> = BTreeMap::new();
    for (group_id, name) in storage.list_snapshots_with_prefixes(&REWIND_PREFIXES)? {
        found
            .entry(group_id.as_slice().to_vec())
            .or_default()
            .push(name);
    }
    let mut failed = Vec::new();
    for (group_id, names) in found {
        let group_id = GroupId::new(group_id);
        if recover_rewind(storage, &group_id, &names).is_err() {
            failed.push(group_id);
        }
    }
    if !failed.is_empty() {
        tracing::warn!(
            target: TRACE_TARGET,
            method = "recover_rewinds_at_open",
            failed = failed.len() as u64,
            "could not restore the live state of an interrupted rewind at open"
        );
    }
    Ok(failed)
}

/// Restore the live state of `group_id` from the rewind snapshots `names`.
///
/// A replay inside a pass or a sweep left two. They are not ambiguous: the
/// inner one was taken of state the outer one had already replaced, so the
/// outer one is restored and the inner one released. A replay also ran on its
/// own, so a lone replay snapshot holds the live state. With two outer ones
/// nothing tells which live state is newer, and the group is refused.
fn recover_rewind<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    names: &[String],
) -> StorageResult<()> {
    let (replays, outer): (Vec<&String>, Vec<&String>) = names
        .iter()
        .partition(|name| name.starts_with(REPLAY_PREFIX));
    let live = match (outer.as_slice(), replays.as_slice()) {
        ([outer], _) => *outer,
        ([], [replay]) => *replay,
        _ => {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "recover_rewind",
                outer = outer.len() as u64,
                replays = replays.len() as u64,
                "refusing to guess which interrupted rewind holds the newer live state"
            );
            return Err(StorageError::Backend("multiple interrupted rewinds".into()));
        }
    };
    // Release the inner ones before restoring, and stop if that fails. One that
    // stayed behind would be found alone at the next open and restored over
    // live state that has moved on by then.
    for name in replays.into_iter().filter(|name| *name != live) {
        storage.release_group_snapshot(group_id, name)?;
    }
    restore_and_release(storage, group_id, live)?;
    tracing::info!(
        target: TRACE_TARGET,
        method = "recover_rewind",
        "restored the live state captured before an interrupted rewind"
    );
    Ok(())
}

/// Restore the live state of a group while a convergence result was being
/// applied to it. Hydration runs this before it reads the group.
///
/// A completed apply released its snapshot together with its changes, so one
/// that is left belongs to an interrupted apply. The messages it applied are
/// still stored, and convergence applies them again.
pub(crate) fn recover_apply<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
) -> StorageResult<()> {
    let mut names = storage.list_group_snapshots(group_id)?;
    names.retain(|name| name.starts_with(APPLY_PREFIX));
    match names.as_slice() {
        [] => Ok(()),
        [name] => restore_and_release(storage, group_id, name),
        _ => Err(StorageError::Backend(
            "multiple interrupted convergence applies".into(),
        )),
    }
}

/// Restores the complete image. A version that also captured messages and
/// queued sends may have replaced them with older ones, and then the snapshot
/// is their only newer copy as well.
fn restore_and_release<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    snapshot: &str,
) -> StorageResult<()> {
    storage.rollback_group_to_snapshot(group_id, snapshot)?;
    storage.release_group_snapshot(group_id, snapshot)
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "tests read stored records directly to assert what recovery restored"
)]
mod tests {
    use super::recover_rewinds_at_open;
    use crate::engine::test_support::legacy_group as group;
    use cgka_traits::storage::{GroupStorage, MessageStorage};
    use cgka_traits::types::GroupId;
    use storage_sqlite::SqliteAccountStorage;

    /// The first open after an upgrade heals a device that died inside a
    /// rewind, so it has to find every name that an older version wrote. They
    /// are spelled out here because they are on devices.
    #[test]
    fn a_rewind_left_under_any_older_name_is_restored_at_open() {
        const ANCHOR: &str = "openmls-retained-anchor-2";
        for left in [
            "peel-restore-a1b2c3d4e5f60718",
            "retention-restore-81-a1b2c3d4e5f60718",
            "encrypted-media-source-restore-a1b2c3d4e5f60718",
            "moderation-source-restore-a1b2c3d4e5f60718",
            "device-tag-source-restore-a1b2c3d4e5f60718",
            "hydrate-selfremove-probe-a1b2c3d4e5f60718",
            "openmls-probe-a1b2c3d4e5f60718",
            "openmls-retained-probe-a1b2c3d4e5f60718",
            "openmls-branch-probe-a1b2c3d4e5f60718",
            "history-lineage-proof-a1b2c3d4e5f60718",
        ] {
            let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
            let group_id = GroupId::new(vec![9; 16]);
            let live = group(&group_id, 4, "live");
            storage.put_group(&group(&group_id, 2, "anchor")).unwrap();
            storage
                .create_group_state_snapshot(&group_id, ANCHOR)
                .unwrap();
            storage.put_group(&live).unwrap();
            storage
                .create_group_state_snapshot(&group_id, left)
                .unwrap();
            storage
                .rollback_group_state_to_snapshot(&group_id, ANCHOR)
                .unwrap();

            assert!(recover_rewinds_at_open(&storage).unwrap().is_empty());
            assert_eq!(storage.get_group(&group_id).unwrap(), live, "{left}");
            assert_eq!(
                storage.list_group_snapshots(&group_id).unwrap(),
                [ANCHOR],
                "{left}"
            );
        }
    }
}
