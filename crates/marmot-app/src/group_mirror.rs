//! The account's in-memory group mirror (`AccountState::groups`), indexed by
//! group id (mdk#3805).
//!
//! The mirror keeps the records in their stored order, as the `Vec` it
//! replaces did, so it serializes the same. A lookup by group id goes through
//! an index instead of a scan that hex-encodes the id and compares it with
//! every record. Records are found by their `group_id_hex`, which no caller
//! changes once a record is in the mirror; `index_holds` checks that in
//! debug builds after every mutable borrow.
//!
//! Every mutable access is logged, by group, as a change: the account's
//! read-state publisher (A, `client/read_state.rs`) rebuilds only the groups
//! the log names since its last publish, with a shared borrow of the client.
//! A mutable borrow counts as a change whether or not the caller changes
//! anything, so the log never misses one.

use std::collections::{HashMap, HashSet};
use std::ops::{Deref, Index, IndexMut};

use cgka_traits::types::GroupId;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::AppGroupRecord;

/// How many changes the log keeps; a reader further behind rebuilds every
/// group.
const CHANGE_LOG_LIMIT: usize = 1024;

/// What a mutable access may have changed.
#[derive(Clone, Debug)]
enum Changed {
    /// One group's record, added or removed with it.
    Group(GroupId),
    /// Any record, or which records the mirror holds.
    Every,
}

/// The groups changed since a [`GroupMirror::revision`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MirrorChanges {
    /// These groups, and no other.
    Groups(HashSet<GroupId>),
    /// Any group: the log no longer reaches that revision, or a change
    /// touched every record.
    Every,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct GroupMirror {
    records: Vec<AppGroupRecord>,
    /// Each record's position, by group id. A record whose id is not hex is
    /// in no index and is found by a scan.
    index: HashMap<GroupId, usize>,
    /// Moves with every mutable access.
    revision: u64,
    /// The changes since `log_start`, in order, the last one at `revision`.
    log: std::collections::VecDeque<Changed>,
}

fn group_id(record: &AppGroupRecord) -> Option<GroupId> {
    hex::decode(&record.group_id_hex).ok().map(GroupId::new)
}

impl GroupMirror {
    /// Index each group id at its first record, as the scan the index
    /// replaced found it: a duplicate a legacy or damaged row left keeps the
    /// earlier record.
    fn reindex(&mut self) {
        let mut index = HashMap::with_capacity(self.records.len());
        for (position, record) in self.records.iter().enumerate() {
            if let Some(id) = group_id(record) {
                index.entry(id).or_insert(position);
            }
        }
        self.index = index;
    }

    fn note(&mut self, changed: Changed) {
        // Checks what the previous mutable borrow left.
        #[cfg(debug_assertions)]
        debug_assert!(self.index_holds(), "a mirrored record's group id changed");
        self.revision = self.revision.wrapping_add(1);
        self.log.push_back(changed);
        while self.log.len() > CHANGE_LOG_LIMIT {
            self.log.pop_front();
        }
    }

    /// Whether every indexed id still names its first record.
    #[cfg(debug_assertions)]
    fn index_holds(&self) -> bool {
        self.records.iter().enumerate().all(|(position, record)| {
            group_id(record).is_none_or(|id| {
                self.index.get(&id).is_some_and(|first| {
                    *first <= position && group_id(&self.records[*first]).as_ref() == Some(&id)
                })
            })
        })
    }

    /// Moves with every mutable access to the mirror.
    pub(crate) fn revision(&self) -> u64 {
        self.revision
    }

    /// The groups changed since `revision`, an earlier [`Self::revision`].
    pub(crate) fn changes_since(&self, revision: u64) -> MirrorChanges {
        let behind = self.revision.wrapping_sub(revision);
        let Ok(behind) = usize::try_from(behind) else {
            return MirrorChanges::Every;
        };
        if behind > self.log.len() {
            return MirrorChanges::Every;
        }
        let mut groups = HashSet::new();
        for changed in self.log.iter().skip(self.log.len() - behind) {
            match changed {
                Changed::Group(group_id) => {
                    groups.insert(group_id.clone());
                }
                Changed::Every => return MirrorChanges::Every,
            }
        }
        MirrorChanges::Groups(groups)
    }

    fn position(&self, group_id: &GroupId) -> Option<usize> {
        self.index.get(group_id).copied()
    }

    fn position_hex(&self, group_id_hex: &str) -> Option<usize> {
        match hex::decode(group_id_hex) {
            Ok(bytes) => self.position(&GroupId::new(bytes)),
            Err(_) => self
                .records
                .iter()
                .position(|record| record.group_id_hex == group_id_hex),
        }
    }

    pub(crate) fn contains(&self, group_id: &GroupId) -> bool {
        self.index.contains_key(group_id)
    }

    pub(crate) fn get(&self, group_id: &GroupId) -> Option<&AppGroupRecord> {
        self.position(group_id)
            .map(|position| &self.records[position])
    }

    pub(crate) fn get_hex(&self, group_id_hex: &str) -> Option<&AppGroupRecord> {
        self.position_hex(group_id_hex)
            .map(|position| &self.records[position])
    }

    /// The record of `group_id`, to change: logged as a change of it.
    pub(crate) fn get_mut(&mut self, group_id: &GroupId) -> Option<&mut AppGroupRecord> {
        let position = self.position(group_id)?;
        self.note(Changed::Group(group_id.clone()));
        Some(&mut self.records[position])
    }

    /// [`Self::get_mut`] by hex id.
    pub(crate) fn get_hex_mut(&mut self, group_id_hex: &str) -> Option<&mut AppGroupRecord> {
        let position = self.position_hex(group_id_hex)?;
        self.note(match group_id(&self.records[position]) {
            Some(group_id) => Changed::Group(group_id),
            None => Changed::Every,
        });
        Some(&mut self.records[position])
    }

    /// Append `record`; the caller has checked its group is not mirrored.
    pub(crate) fn push(&mut self, record: AppGroupRecord) {
        let changed = match group_id(&record) {
            Some(group_id) => {
                // A duplicate keeps the first record indexed, as a scan would.
                self.index
                    .entry(group_id.clone())
                    .or_insert(self.records.len());
                Changed::Group(group_id)
            }
            None => Changed::Every,
        };
        self.records.push(record);
        self.note(changed);
    }

    /// Keep only the records `keep` accepts.
    pub(crate) fn retain(&mut self, keep: impl FnMut(&AppGroupRecord) -> bool) {
        let before = self.records.len();
        self.records.retain(keep);
        if self.records.len() != before {
            self.reindex();
            self.note(Changed::Every);
        }
    }

    /// Drop every record.
    #[cfg(test)]
    pub(crate) fn clear(&mut self) {
        self.retain(|_| false);
    }

    /// Every record, to change: logged as a change of every group.
    pub(crate) fn iter_mut(&mut self) -> std::slice::IterMut<'_, AppGroupRecord> {
        self.note(Changed::Every);
        self.records.iter_mut()
    }

    /// Put back `earlier`'s records, a copy taken before a change that
    /// failed: logged as a change of every group, so the revision keeps
    /// moving forward.
    pub(crate) fn restore(&mut self, earlier: GroupMirror) {
        self.records = earlier.records;
        self.reindex();
        self.note(Changed::Every);
    }

    pub(crate) fn into_vec(self) -> Vec<AppGroupRecord> {
        self.records
    }
}

impl From<Vec<AppGroupRecord>> for GroupMirror {
    fn from(records: Vec<AppGroupRecord>) -> Self {
        let mut mirror = Self {
            records,
            index: HashMap::new(),
            revision: 0,
            log: std::collections::VecDeque::new(),
        };
        mirror.reindex();
        mirror
    }
}

impl FromIterator<AppGroupRecord> for GroupMirror {
    fn from_iter<I: IntoIterator<Item = AppGroupRecord>>(records: I) -> Self {
        Self::from(records.into_iter().collect::<Vec<_>>())
    }
}

impl IntoIterator for GroupMirror {
    type Item = AppGroupRecord;
    type IntoIter = std::vec::IntoIter<AppGroupRecord>;

    fn into_iter(self) -> Self::IntoIter {
        self.records.into_iter()
    }
}

impl Deref for GroupMirror {
    type Target = [AppGroupRecord];

    fn deref(&self) -> &[AppGroupRecord] {
        &self.records
    }
}

impl Index<usize> for GroupMirror {
    type Output = AppGroupRecord;

    fn index(&self, position: usize) -> &AppGroupRecord {
        &self.records[position]
    }
}

impl IndexMut<usize> for GroupMirror {
    fn index_mut(&mut self, position: usize) -> &mut AppGroupRecord {
        self.note(Changed::Every);
        &mut self.records[position]
    }
}

impl<'a> IntoIterator for &'a GroupMirror {
    type Item = &'a AppGroupRecord;
    type IntoIter = std::slice::Iter<'a, AppGroupRecord>;

    fn into_iter(self) -> Self::IntoIter {
        self.records.iter()
    }
}

impl<'a> IntoIterator for &'a mut GroupMirror {
    type Item = &'a mut AppGroupRecord;
    type IntoIter = std::slice::IterMut<'a, AppGroupRecord>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter_mut()
    }
}

impl Serialize for GroupMirror {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.records.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for GroupMirror {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Vec::<AppGroupRecord>::deserialize(deserializer).map(Self::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(byte: u8) -> AppGroupRecord {
        let routing = crate::AppGroupNostrRoutingComponent::new(
            cgka_traits::app_components::NostrRoutingV1 {
                nostr_group_id: [byte; 32],
                relays: vec!["wss://relay.example.com".to_owned()],
            },
        )
        .expect("routing component");
        AppGroupRecord::new(
            hex::encode([byte; 16]),
            routing,
            "group".to_owned(),
            String::new(),
            Default::default(),
            crate::AppGroupAdminPolicyComponent::new(Vec::new()),
            crate::AppGroupMessageRetentionComponent::disabled(),
        )
    }

    /// A duplicate id (a legacy or damaged row) finds the first record, as
    /// the scan the index replaced did, without failing a debug check.
    #[test]
    fn a_duplicate_group_id_finds_its_first_record() {
        let group = GroupId::new(vec![1; 16]);
        let mut second = record(1);
        second.profile.name = "second".into();
        let mut mirror = GroupMirror::from(vec![record(1), second.clone(), record(2)]);
        assert_eq!(mirror.get(&group).unwrap().profile.name, "group");
        mirror.push(second);
        mirror.get_mut(&group).unwrap().profile.name = "first".into();
        assert_eq!(mirror[0].profile.name, "first");
        assert_eq!(mirror.len(), 4);
        mirror.retain(|record| record.profile.name != "first");
        assert_eq!(mirror.get(&group).unwrap().profile.name, "second");
    }

    /// A reader learns exactly the groups changed since its revision, and
    /// every group once a change touched every record or the log no longer
    /// reaches it; lookups by id follow removals.
    #[test]
    fn the_change_log_names_each_changed_group_until_it_overflows() {
        let (a, b, c) = (
            GroupId::new(vec![1; 16]),
            GroupId::new(vec![2; 16]),
            GroupId::new(vec![3; 16]),
        );
        let mut mirror = GroupMirror::from(vec![record(1), record(2)]);
        let start = mirror.revision();
        assert_eq!(
            mirror.changes_since(start),
            MirrorChanges::Groups(HashSet::new())
        );
        mirror.get_mut(&a).unwrap();
        mirror.push(record(3));
        assert_eq!(
            mirror.changes_since(start),
            MirrorChanges::Groups([a.clone(), c.clone()].into())
        );
        let after_push = mirror.revision();
        mirror.retain(|record| record.group_id_hex != hex::encode([1; 16]));
        assert_eq!(mirror.changes_since(after_push), MirrorChanges::Every);
        assert!(!mirror.contains(&a));
        assert_eq!(
            mirror.get(&c).map(|record| &record.group_id_hex),
            Some(&hex::encode([3; 16]))
        );
        let after_retain = mirror.revision();
        for _ in 0..=CHANGE_LOG_LIMIT {
            mirror.get_mut(&b).unwrap();
        }
        assert_eq!(mirror.changes_since(after_retain), MirrorChanges::Every);
        let recent = mirror.revision();
        mirror.get_hex_mut(&hex::encode([2; 16])).unwrap();
        assert_eq!(
            mirror.changes_since(recent),
            MirrorChanges::Groups([b].into())
        );
    }
}
