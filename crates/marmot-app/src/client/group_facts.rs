//! The facts account-wide passes take from each group's engine record, kept
//! while the group is unchanged so that a message in one group reads no other
//! group's record (mdk#4833).
//!
//! A fact holds while the group's committed writes and availability are the
//! ones read before the record was ([`ChangeStamp`]). The stamp counts this
//! process's writes; the root runtime lease keeps other processes off the
//! store while a client lives. A store that counts none is always reread.

use std::collections::HashMap;

use cgka_traits::types::GroupId;
use marmot_session::{AccountResult, ChangeStamp};

use super::{AppClient, AppRuntime};

/// What one group's engine record says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RecordFacts {
    pub(crate) epoch: u64,
    /// This device's copy is removed, disbanded or replaced.
    pub(crate) ended: bool,
    pub(crate) media_component_id: u16,
}

struct KeptFacts {
    read_at: ChangeStamp,
    facts: RecordFacts,
    /// The warm pass has nothing left to do for this group.
    media_settled: bool,
}

/// Holds no secret, only facts about where each group stands.
#[derive(Default)]
pub(crate) struct GroupFactsCache {
    groups: HashMap<GroupId, KeptFacts>,
}

impl GroupFactsCache {
    /// `group_id`'s facts, reading its record only if the group may have
    /// changed since the last read. A failed read keeps nothing.
    pub(crate) fn read(
        &mut self,
        runtime: &AppRuntime,
        group_id: &GroupId,
    ) -> AccountResult<RecordFacts> {
        // Taken before the record is read: a write in between costs a reread.
        let now = runtime
            .group_change_generations([group_id])
            .into_iter()
            .next()
            .expect("one generation per group asked for")
            .hydrated;
        if let Some(kept) = self.groups.get(group_id)
            && now.unchanged_since(&kept.read_at)
        {
            return Ok(kept.facts);
        }
        self.groups.remove(group_id);
        let record = runtime.group_record(group_id)?;
        let facts = RecordFacts {
            epoch: record.epoch.0,
            ended: record.is_terminal(),
            media_component_id: AppClient::encrypted_media_component_id(record.protocol_profile),
        };
        self.groups.insert(
            group_id.clone(),
            KeptFacts {
                read_at: now,
                facts,
                media_settled: false,
            },
        );
        Ok(facts)
    }

    /// Whether the warm pass settled the group's media secret since its facts
    /// were last read.
    pub(crate) fn media_settled(&self, group_id: &GroupId) -> bool {
        self.groups
            .get(group_id)
            .is_some_and(|kept| kept.media_settled)
    }

    pub(crate) fn settle_media(&mut self, group_id: &GroupId) {
        if let Some(kept) = self.groups.get_mut(group_id) {
            kept.media_settled = true;
        }
    }

    /// Have the next warm pass look at the group's secret again. A message
    /// that refers to a retired epoch lets its secret be stored once more, and
    /// that write is not one the group's stamp counts.
    pub(crate) fn unsettle_media(&mut self, group_id: &GroupId) {
        if let Some(kept) = self.groups.get_mut(group_id) {
            kept.media_settled = false;
        }
    }

    pub(crate) fn retain(&mut self, keep: impl Fn(&GroupId) -> bool) {
        self.groups.retain(|group_id, _| keep(group_id));
    }
}
