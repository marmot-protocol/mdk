//! Repair replies to kind 447 announces and requests (mdk#2611;
//! push-notifications spec: "Repair"). A member that receives an announce
//! works out what the announcer lacks, and if its leaf ranks in the top three
//! for that announce, it sends those records and tombstones in kind 448 and
//! 449 lists after waiting its rank's slots, unless entries other members
//! carried meanwhile already cover them. A request counts as an announce
//! whose `have` is empty.
//!
//! Pending responder asks and 24 h rate-limit timestamps are persisted in
//! SQLite (`group_push_repair_asks`, `group_push_repair_replies`) so short-lived
//! mobile sessions and `Frozen` (NSE) wakes do not lose repair obligations
//! across restarts (#4666).
//!
//! Crash-safety note: each repair intent commits its pre-send SQLite claim
//! before touching the network so termination after publication or outbox
//! acceptance never replays already-sent lists or bypasses the 24-hour rate
//! limit. A crash in the narrow window between committing that claim and
//! transmitting the event drops this responder's attempt; recovery is handled
//! by the other two ranked responders or the announcer's bounded retry.
//!
//! Multi-process note: a `Frozen` notification-extension wake may upsert a newer
//! ask while an `Advance` process already holds an older in-memory copy of the
//! same `(group, announcer_leaf, version)` key. If the `Advance` process clears
//! its older ask concurrently, that rare overwrite is accepted and recoverable
//! through the announcer's bounded retry or next announce. Once an ask holds an
//! active multi-list claim (`claimed_at_ms.is_some()`), subsequent announces
//! from the same peer leave that claimed ask intact so its remaining unsent
//! lists still finish; a claimed ask still ends on max age, member departure,
//! or group forget.

use std::collections::{HashMap, HashSet};

use cgka_traits::GroupId;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use storage_sqlite::{PushRepairClaimOutcome, SqliteAppStorage, StoredPushRepairAsk};

use super::PushGossipGate;
use crate::AppError;
use crate::client::AppClient;
use crate::notifications::{self, PushGossipVersion, PushHave, PushPlatform};

/// How many ranked leaves reply to one announce.
const PUSH_REPAIR_RESPONDERS: usize = 3;

/// The least time between two repair replies this device sends to one
/// announcer's leaf in one group.
const PUSH_REPAIR_RATE_LIMIT_MS: i64 = 24 * 60 * 60 * 1_000;

/// Maximum age of an unsent repair ask before a restarted device discards it
/// rather than answering an ancient announce.
const PUSH_REPAIR_ASK_MAX_AGE_MS: i64 = 24 * 60 * 60 * 1_000;

/// A record key: 4-tuple for `marmot-push-v1` or 6-tuple for `marmot-push-v2`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
enum PushRecordKey {
    V1(String, u32, PushPlatform, String),
    V2(String, u32, String, String, PushPlatform, String),
}

/// An ordering stamp: `owner_ts`, then the record digest as lowercase hex.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum PushStamp {
    V1(i64, String),
    V2(u64, String),
}

fn push_gossip_version_to_u8(version: PushGossipVersion) -> u8 {
    match version {
        PushGossipVersion::V1 => 1,
        PushGossipVersion::V2 => 2,
    }
}

fn push_gossip_version_from_u8(version: u8) -> Option<PushGossipVersion> {
    match version {
        1 => Some(PushGossipVersion::V1),
        2 => Some(PushGossipVersion::V2),
        _ => None,
    }
}

fn encode_have_prefixes(have: &PushHave) -> Vec<u8> {
    let mut prefixes = have.iter().copied().collect::<Vec<_>>();
    prefixes.sort_unstable();
    let mut bytes = Vec::with_capacity(prefixes.len().saturating_mul(8));
    for prefix in prefixes {
        bytes.extend_from_slice(&prefix);
    }
    bytes
}

fn decode_have_prefixes(bytes: &[u8]) -> Option<PushHave> {
    let (chunks, remainder) = bytes.as_chunks::<8>();
    if !remainder.is_empty() {
        return None;
    }
    Some(chunks.iter().copied().collect())
}

fn encode_entries_json(
    entries: &HashMap<PushRecordKey, PushStamp>,
) -> Result<String, serde_json::Error> {
    let pairs: Vec<(&PushRecordKey, &PushStamp)> = entries.iter().collect();
    serde_json::to_string(&pairs)
}

fn decode_entries_json(json: &str) -> Result<HashMap<PushRecordKey, PushStamp>, serde_json::Error> {
    let pairs: Vec<(PushRecordKey, PushStamp)> = serde_json::from_str(json)?;
    Ok(pairs.into_iter().collect())
}

impl PushStamp {
    fn digest(&self) -> &str {
        match self {
            Self::V1(_, digest) | Self::V2(_, digest) => digest,
        }
    }
}

/// One announcer's leaf and payload version in one group.
type PushRepairPeer = (GroupId, u32, PushGossipVersion);

/// The repair work this device has with each announcer's leaf, and when it
/// last replied to each.
#[derive(Debug, Default)]
pub(crate) struct PushRepairs {
    asks: HashMap<PushRepairPeer, PushRepairAsk>,
    replied_at_ms: HashMap<PushRepairPeer, i64>,
}

impl PushRepairs {
    /// Load persisted repair asks and rate-limit timestamps from SQLite without
    /// mutating the database, so `Frozen` opens remain read-only.
    pub(crate) fn load(storage: &SqliteAppStorage) -> Self {
        let mut repairs = Self::default();
        match storage.push_repair_asks() {
            Ok(rows) => {
                for row in rows {
                    let Some(version) = push_gossip_version_from_u8(row.gossip_version) else {
                        continue;
                    };
                    let Ok(group_bytes) = hex::decode(&row.group_id_hex) else {
                        continue;
                    };
                    let Ok(rank) = usize::try_from(row.rank) else {
                        continue;
                    };
                    if rank >= PUSH_REPAIR_RESPONDERS {
                        continue;
                    }
                    let Some(have) = decode_have_prefixes(&row.have_prefixes) else {
                        continue;
                    };
                    let Ok(covered) = decode_entries_json(&row.covered_json) else {
                        continue;
                    };
                    let reply = match (row.decided_due_at_ms, row.decided_lacking_json.as_deref()) {
                        (Some(due_at_ms), Some(lacking_json)) => {
                            let Ok(lacking) = decode_entries_json(lacking_json) else {
                                continue;
                            };
                            Some(PushRepairReply { due_at_ms, lacking })
                        }
                        (None, None) => None,
                        _ => continue,
                    };
                    if row.claimed_at_ms.is_some() && reply.is_none() {
                        continue;
                    }
                    repairs.asks.insert(
                        (GroupId::new(group_bytes), row.announcer_leaf_index, version),
                        PushRepairAsk {
                            rank,
                            epoch: row.source_epoch,
                            created_at_ms: row.created_at_ms,
                            have,
                            covered,
                            reply,
                            claimed_at_ms: row.claimed_at_ms,
                        },
                    );
                }
            }
            Err(error) => {
                tracing::warn!(
                    target: "marmot_app::notifications",
                    method = "push_repairs_load",
                    error_kind = AppError::from(error).privacy_safe_kind(),
                    "persisted push repair asks could not be loaded",
                );
            }
        }
        match storage.push_repair_replies() {
            Ok(rows) => {
                for row in rows {
                    let Some(version) = push_gossip_version_from_u8(row.gossip_version) else {
                        continue;
                    };
                    let Ok(group_bytes) = hex::decode(&row.group_id_hex) else {
                        continue;
                    };
                    repairs.replied_at_ms.insert(
                        (GroupId::new(group_bytes), row.announcer_leaf_index, version),
                        row.replied_at_ms,
                    );
                }
            }
            Err(error) => {
                tracing::warn!(
                    target: "marmot_app::notifications",
                    method = "push_repairs_load",
                    error_kind = AppError::from(error).privacy_safe_kind(),
                    "persisted push repair replies could not be loaded",
                );
            }
        }
        repairs
    }

    /// Whether an ask is held, to decide or reply to (mdk#2923).
    pub(crate) fn holds_asks(&self) -> bool {
        !self.asks.is_empty()
    }

    /// Distinct groups currently holding at least one repair ask.
    pub(super) fn group_ids(&self) -> HashSet<GroupId> {
        self.asks
            .keys()
            .map(|(group_id, _, _)| group_id.clone())
            .collect()
    }

    /// Groups with an undecided ask or a decided ask whose reply deadline has
    /// already arrived (so catch-up settle is what gates them).
    pub(super) fn groups_awaiting_settle(&self, now_ms: i64) -> HashSet<GroupId> {
        self.asks
            .iter()
            .filter_map(|((group_id, _, _), ask)| {
                let needs_settle = ask
                    .reply
                    .as_ref()
                    .is_none_or(|reply| reply.due_at_ms <= now_ms);
                needs_settle.then(|| group_id.clone())
            })
            .collect()
    }
}

/// The latest announce or request one leaf sent in a group, for which this
/// device's leaf ranks in the top three, from receipt until this device
/// replies to it or finds it owes none.
#[derive(Debug)]
struct PushRepairAsk {
    /// This device's leaf's rank for the announce.
    rank: usize,
    /// The epoch of the group message that carried it.
    epoch: u64,
    /// When this device recorded the ask (Unix ms), used to expire ancient asks.
    created_at_ms: i64,
    have: PushHave,
    /// For each record key, the highest stamp among the kind 448 and 449
    /// entries this device processed since, carried in `epoch` or later.
    covered: HashMap<PushRecordKey, PushStamp>,
    /// Set once this device decided to reply.
    reply: Option<PushRepairReply>,
    /// Set once the first intent of a multi-list reply has claimed the 24 h
    /// rate-limit slot in SQLite (and while any repair send step is in flight);
    /// preserves the active reply across subsequent announces from the same
    /// peer so remaining unsent lists resume across transient errors or
    /// restarts without replaying sent lists. A claimed ask still ends on
    /// `PUSH_REPAIR_ASK_MAX_AGE_MS`, member departure, or group forget.
    claimed_at_ms: Option<i64>,
}

/// A reply waiting for its rank's slots: when it is due, and what the
/// announcer lacked when this device decided.
#[derive(Debug)]
struct PushRepairReply {
    due_at_ms: i64,
    lacking: HashMap<PushRecordKey, PushStamp>,
}

impl PushRepairAsk {
    /// Whether an entry this device processed since the announce covers the
    /// item `key` at `stamp`.
    fn covers(&self, key: &PushRecordKey, stamp: &PushStamp) -> bool {
        self.covered
            .get(key)
            .is_some_and(|covered| covered >= stamp)
    }

    fn lacks(&self, digest_hex: &str) -> bool {
        notifications::push_have_prefix(digest_hex)
            .is_some_and(|prefix| !self.have.contains(&prefix))
    }
}

impl PushRepairs {
    /// Forget the repair work and rate limits of `group_id`.
    pub(crate) fn forget_group(&mut self, group_id: &GroupId) {
        self.asks.retain(|(group, _, _), _| group != group_id);
        self.replied_at_ms
            .retain(|(group, _, _), _| group != group_id);
    }

    /// Forget the repair work and rate limit of each of `leaves`, which left
    /// `group_id`: a member that later takes the same leaf is another
    /// announcer.
    pub(crate) fn forget_leaves(&mut self, group_id: &GroupId, leaves: &[u32]) {
        self.asks
            .retain(|(group, leaf, _), _| !(group == group_id && leaves.contains(leaf)));
        self.replied_at_ms
            .retain(|(group, leaf, _), _| !(group == group_id && leaves.contains(leaf)));
    }

    fn rate_limited(&self, peer: &PushRepairPeer, now_ms: i64) -> bool {
        self.replied_at_ms
            .get(peer)
            .is_some_and(|replied| now_ms.saturating_sub(*replied) < PUSH_REPAIR_RATE_LIMIT_MS)
    }

    fn record_replied_at(&mut self, peer: &PushRepairPeer, replied_at_ms: i64) {
        self.replied_at_ms
            .entry(peer.clone())
            .and_modify(|existing| *existing = (*existing).max(replied_at_ms))
            .or_insert(replied_at_ms);
    }
}

fn merge_covered_entries(
    covered: &mut HashMap<PushRecordKey, PushStamp>,
    entries: &[PushEntry],
) -> bool {
    let mut changed = false;
    for (key, stamp) in entries {
        match covered.get_mut(key) {
            Some(existing) => {
                if *existing < *stamp {
                    *existing = stamp.clone();
                    changed = true;
                }
            }
            None => {
                covered.insert(key.clone(), stamp.clone());
                changed = true;
            }
        }
    }
    changed
}

#[cfg(all(test, feature = "test-policy-overrides"))]
impl PushRepairs {
    /// Every reply this device decided on is due now.
    pub(crate) fn test_make_replies_due(&mut self) {
        for reply in self.asks.values_mut().filter_map(|ask| ask.reply.as_mut()) {
            reply.due_at_ms = i64::MIN;
        }
    }

    /// Every reply this device sent was sent a rate limit earlier.
    pub(crate) fn test_age_replies_past_rate_limit(&mut self) {
        for replied_at_ms in self.replied_at_ms.values_mut() {
            *replied_at_ms = replied_at_ms.saturating_sub(PUSH_REPAIR_RATE_LIMIT_MS);
        }
    }

    /// Drop the in-memory rate-limit cache without touching SQLite, simulating
    /// a `PushRepairs::load()` read failure on `group_push_repair_replies`.
    pub(crate) fn test_clear_in_memory_replied_at(&mut self) {
        self.replied_at_ms.clear();
    }

    /// Whether any in-memory repair ask currently carries `claimed_at_ms`.
    pub(crate) fn test_any_ask_claimed(&self) -> bool {
        self.asks.values().any(|ask| ask.claimed_at_ms.is_some())
    }
}

type PushEntry = (PushRecordKey, PushStamp);

fn token_entry(record: &notifications::GroupPushTokenRecord, digest: String) -> PushEntry {
    (
        PushRecordKey::V1(
            record.member_id_hex.clone(),
            record.leaf_index,
            record.platform,
            record.server_pubkey_hex.clone(),
        ),
        PushStamp::V1(record.owner_ts, digest),
    )
}

fn removal_entry(removal: &notifications::PushTokenRemovalRecord, digest: String) -> PushEntry {
    (
        PushRecordKey::V1(
            removal.member_id_hex.clone(),
            removal.leaf_index,
            removal.platform,
            removal.server_pubkey_hex.clone(),
        ),
        PushStamp::V1(removal.owner_ts, digest),
    )
}

fn token_entry_v2(stored: &notifications::StoredGroupPushTokenV2) -> PushEntry {
    let record = &stored.record;
    (
        PushRecordKey::V2(
            record.member_id_hex.clone(),
            record.leaf_index,
            record.leaf_instance_id_hex.clone(),
            stored.leaf_sig_key_hash_hex.clone(),
            record.platform,
            record.server_pubkey_hex.clone(),
        ),
        PushStamp::V2(record.owner_ts, stored.record_digest.clone()),
    )
}

fn removal_entry_v2(tombstone: &notifications::StoredPushTokenTombstoneV2) -> PushEntry {
    let removal = &tombstone.removal;
    (
        PushRecordKey::V2(
            removal.member_id_hex.clone(),
            removal.leaf_index,
            removal.leaf_instance_id_hex.clone(),
            tombstone.leaf_sig_key_hash_hex.clone(),
            removal.platform,
            removal.server_pubkey_hex.clone(),
        ),
        PushStamp::V2(removal.owner_ts, tombstone.record_digest.clone()),
    )
}

/// Prepared kind 448 and 449 intents for one repair reply paired with the
/// exact entries each intent carries, so each step can advance durable cover
/// atomically before emitting on the network.
struct PreparedPushRepairLists {
    token_lists: usize,
    removal_lists: usize,
    steps: Vec<(crate::messages::AppMessageIntent, Vec<PushEntry>)>,
}

/// The relayable entries `group_id_hex` holds for one wire version: each record
/// matching its eligibility/digest invariants and each relayable tombstone.
enum PushRelayable {
    V1 {
        records: Vec<(PushEntry, notifications::StoredGroupPushToken)>,
        tombstones: Vec<(PushEntry, notifications::StoredPushTokenTombstone)>,
    },
    V2 {
        records: Vec<(PushEntry, notifications::StoredGroupPushTokenV2)>,
        tombstones: Vec<(PushEntry, notifications::StoredPushTokenTombstoneV2)>,
    },
}

impl PushRelayable {
    fn lacking(self, ask: &PushRepairAsk) -> HashMap<PushRecordKey, PushStamp> {
        fn missing<T, U>(
            records: Vec<(PushEntry, T)>,
            tombstones: Vec<(PushEntry, U)>,
            ask: &PushRepairAsk,
        ) -> HashMap<PushRecordKey, PushStamp> {
            records
                .into_iter()
                .map(|(entry, _)| entry)
                .chain(tombstones.into_iter().map(|(entry, _)| entry))
                .filter(|(key, stamp)| ask.lacks(stamp.digest()) && !ask.covers(key, stamp))
                .collect()
        }
        match self {
            Self::V1 {
                records,
                tombstones,
            } => missing(records, tombstones, ask),
            Self::V2 {
                records,
                tombstones,
            } => missing(records, tombstones, ask),
        }
    }
}

/// The rank of `own_leaf` among `leaves` for the announce `announce_id`:
/// every leaf but `announcer_leaf` sorted by
/// `SHA-256(announce_id || leaf_index as a big-endian u32)`. `None` when
/// `own_leaf` is not among them.
fn push_repair_rank(
    announce_id: &[u8; 32],
    leaves: impl IntoIterator<Item = u32>,
    announcer_leaf: u32,
    own_leaf: u32,
) -> Option<usize> {
    let mut ranked = leaves
        .into_iter()
        .filter(|leaf| *leaf != announcer_leaf)
        .collect::<HashSet<_>>()
        .into_iter()
        .map(|leaf| {
            let mut hasher = Sha256::new();
            hasher.update(announce_id);
            hasher.update(leaf.to_be_bytes());
            (<[u8; 32]>::from(hasher.finalize()), leaf)
        })
        .collect::<Vec<_>>();
    ranked.sort_unstable();
    ranked.iter().position(|(_, leaf)| *leaf == own_leaf)
}

impl AppClient {
    /// Note what `message`, if it is a kind 447 announce or request whose
    /// entries this device applied against the group's `leaves`, asks of this
    /// device. `sender_leaf` is the MLS leaf that sent it: without it this
    /// device cannot rank, so it does not reply.
    pub(crate) fn note_received_push_repair_ask(
        &mut self,
        message: &crate::ReceivedMessage,
        sender_leaf: Option<u32>,
        version: PushGossipVersion,
        leaves: &[cgka_traits::engine::GroupMemberLeaf],
    ) {
        if message.kind != notifications::MARMOT_APP_EVENT_KIND_PUSH_TOKEN_UPDATE {
            return;
        }
        let have = match version {
            PushGossipVersion::V1 => notifications::parse_push_repair_ask(&message.plaintext),
            PushGossipVersion::V2 => {
                notifications::push_v2::parse_push_repair_ask_v2(&message.plaintext)
            }
        };
        let Some(have) = have else {
            return;
        };
        let Some(announcer_leaf) = sender_leaf else {
            tracing::debug!(
                target: "marmot_app::notifications",
                method = "note_received_push_repair_ask",
                "push repair ask has no sender leaf; no reply",
            );
            return;
        };
        self.note_push_repair_ask(
            (message.group_id.clone(), announcer_leaf, version),
            &message.message_id_hex,
            message.source_epoch,
            leaves.iter().map(|leaf| leaf.leaf_index),
            have,
        );
    }

    fn note_push_repair_ask(
        &mut self,
        peer: PushRepairPeer,
        announce_id_hex: &str,
        epoch: u64,
        leaves: impl IntoIterator<Item = u32>,
        have: PushHave,
    ) {
        if self
            .push_repairs
            .asks
            .get(&peer)
            .is_some_and(|ask| ask.claimed_at_ms.is_some())
        {
            return;
        }
        let (group_id, announcer_leaf, version) = &peer;
        let group_id = group_id.clone();
        let group_id_hex = hex::encode(group_id.as_slice());
        // A device whose user has not accepted the group answers nobody there
        // (mdk#4672); the other ranked members reply.
        if self.invitation_unanswered(&group_id_hex) {
            return;
        }
        let announcer_leaf = *announcer_leaf;
        let version_u8 = push_gossip_version_to_u8(*version);
        if self.push_repairs.asks.remove(&peer).is_some()
            && let Err(error) = self.app.delete_push_repair_ask(
                &self.state.label,
                &group_id_hex,
                announcer_leaf,
                version_u8,
            )
        {
            super::push_warning(
                "note_push_repair_ask",
                &error,
                "superseded push repair ask was not deleted",
            );
        }
        let Some(announce_id) = hex::decode(announce_id_hex)
            .ok()
            .and_then(|id| <[u8; 32]>::try_from(id).ok())
        else {
            return;
        };
        let own_leaf = match self.runtime.own_leaf_index(&group_id) {
            Ok(own_leaf) => own_leaf,
            Err(error) => {
                tracing::debug!(
                    target: "marmot_app::notifications",
                    method = "note_push_repair_ask",
                    error_kind = AppError::from(error).privacy_safe_kind(),
                    "own leaf unavailable; no push repair reply",
                );
                return;
            }
        };
        let Some(rank) = push_repair_rank(&announce_id, leaves, announcer_leaf, own_leaf)
            .filter(|rank| *rank < PUSH_REPAIR_RESPONDERS)
        else {
            return;
        };
        let created_at_ms = self.push_now_ms();
        let stored = StoredPushRepairAsk {
            group_id_hex,
            announcer_leaf_index: announcer_leaf,
            gossip_version: version_u8,
            rank: u32::try_from(rank).unwrap_or(u32::MAX),
            source_epoch: epoch,
            have_prefixes: encode_have_prefixes(&have),
            covered_json: "[]".to_owned(),
            decided_due_at_ms: None,
            decided_lacking_json: None,
            created_at_ms,
            claimed_at_ms: None,
        };
        if let Err(error) = self.app.upsert_push_repair_ask(&self.state.label, &stored) {
            super::push_warning(
                "note_push_repair_ask",
                &error,
                "push repair ask was not persisted",
            );
        }
        self.push_repairs.asks.insert(
            peer,
            PushRepairAsk {
                rank,
                epoch,
                created_at_ms,
                have,
                covered: HashMap::new(),
                reply: None,
                claimed_at_ms: None,
            },
        );
        if self.app.cursor_persistence() != crate::CursorPersistence::Frozen {
            self.push_registration_share_queued = true;
        }
    }

    /// Note the verified v1 entries of a kind 448 or 449 carried in `group_id`
    /// at `epoch`.
    pub(crate) fn note_push_repair_cover(
        &mut self,
        group_id: &GroupId,
        epoch: u64,
        action: &notifications::PushGossipAction,
    ) {
        if !self.has_matching_push_repair_ask(group_id, epoch, PushGossipVersion::V1) {
            return;
        }
        let group_id_hex = hex::encode(group_id.as_slice());
        let entries = match action {
            notifications::PushGossipAction::Upsert(records) => records
                .iter()
                .filter_map(|record| Some(token_entry(record, record.record_digest().ok()?)))
                .collect::<Vec<_>>(),
            notifications::PushGossipAction::Remove(removals) => removals
                .iter()
                .filter_map(|removal| {
                    Some(removal_entry(
                        removal,
                        removal.record_digest(&group_id_hex).ok()?,
                    ))
                })
                .collect(),
        };
        self.apply_push_repair_cover(group_id, epoch, PushGossipVersion::V1, &entries);
    }

    /// Note the verified `marmot-push-v2` entries of a kind 448 or 449 carried
    /// in `group_id` at `epoch`.
    pub(crate) fn note_push_repair_cover_v2(
        &mut self,
        group_id: &GroupId,
        epoch: u64,
        tokens: &[notifications::StoredGroupPushTokenV2],
        tombstones: &[notifications::StoredPushTokenTombstoneV2],
    ) {
        if !self.has_matching_push_repair_ask(group_id, epoch, PushGossipVersion::V2) {
            return;
        }
        let entries = tokens
            .iter()
            .map(token_entry_v2)
            .chain(tombstones.iter().map(removal_entry_v2))
            .collect::<Vec<_>>();
        self.apply_push_repair_cover(group_id, epoch, PushGossipVersion::V2, &entries);
    }

    fn has_matching_push_repair_ask(
        &self,
        group_id: &GroupId,
        epoch: u64,
        version: PushGossipVersion,
    ) -> bool {
        self.push_repairs
            .asks
            .iter()
            .any(|((group, _, ask_version), ask)| {
                group == group_id && *ask_version == version && ask.epoch <= epoch
            })
    }

    fn apply_push_repair_cover(
        &mut self,
        group_id: &GroupId,
        epoch: u64,
        version: PushGossipVersion,
        entries: &[PushEntry],
    ) {
        let mut updated_covers = Vec::new();
        for ((group, announcer_leaf, ask_version), ask) in &mut self.push_repairs.asks {
            if group != group_id || *ask_version != version || ask.epoch > epoch {
                continue;
            }
            let changed = merge_covered_entries(&mut ask.covered, entries);
            if changed && let Ok(covered_json) = encode_entries_json(&ask.covered) {
                updated_covers.push((*announcer_leaf, covered_json));
            }
        }
        if !updated_covers.is_empty() {
            let group_id_hex = hex::encode(group_id.as_slice());
            let version_u8 = push_gossip_version_to_u8(version);
            for (announcer_leaf, covered_json) in updated_covers {
                if let Err(error) = self.app.update_push_repair_ask_cover(
                    &self.state.label,
                    &group_id_hex,
                    announcer_leaf,
                    version_u8,
                    &covered_json,
                ) {
                    super::push_warning(
                        "apply_push_repair_cover",
                        &error,
                        "push repair ask cover was not persisted",
                    );
                }
            }
        }
    }

    fn delete_persisted_push_repair_ask(&self, peer: &PushRepairPeer) {
        let group_id_hex = hex::encode(peer.0.as_slice());
        let version_u8 = push_gossip_version_to_u8(peer.2);
        if let Err(error) =
            self.app
                .delete_push_repair_ask(&self.state.label, &group_id_hex, peer.1, version_u8)
        {
            super::push_warning(
                "delete_persisted_push_repair_ask",
                &error,
                "push repair ask was not deleted",
            );
        }
    }

    /// `leaves` left `group_id`.
    pub(crate) fn forget_push_repair_leaves(&mut self, group_id: &GroupId, leaves: &[u32]) {
        self.push_repairs.forget_leaves(group_id, leaves);
        if !leaves.is_empty()
            && let Err(error) = self.app.delete_push_repair_state_for_leaves(
                &self.state.label,
                &hex::encode(group_id.as_slice()),
                leaves,
            )
        {
            super::push_warning(
                "forget_push_repair_leaves",
                &error,
                "departed leaves push repair state was not deleted",
            );
        }
    }

    #[cfg(all(test, feature = "test-policy-overrides"))]
    pub(crate) fn clear_push_repairs(&mut self) {
        *self.push_repairs = PushRepairs::default();
        let _ = self.app.clear_all_push_repair_state(&self.state.label);
    }

    #[cfg(all(test, feature = "test-policy-overrides"))]
    pub(crate) fn test_age_push_repair_replies_past_rate_limit(&mut self) {
        self.push_repairs.test_age_replies_past_rate_limit();
        let _ = self
            .app
            .age_push_repair_replies_by(&self.state.label, PUSH_REPAIR_RATE_LIMIT_MS);
    }

    /// Earliest strictly future reply deadline across decided repair asks whose
    /// group can take push gossip now, in Unix ms. Overdue replies and held
    /// (`NotYet`) groups return `None` so `Job::Push` never busy-loops on a
    /// zero-duration wait.
    pub(super) fn next_future_push_repair_due_at_ms(&self, now_ms: i64) -> Option<i64> {
        if self.app.cursor_persistence() == crate::CursorPersistence::Frozen {
            return None;
        }
        self.push_repairs
            .asks
            .iter()
            .filter_map(|((group_id, _, _), ask)| {
                let due_at = ask.reply.as_ref()?.due_at_ms;
                if due_at <= now_ms {
                    return None;
                }
                let group_id_hex = hex::encode(group_id.as_slice());
                matches!(
                    self.push_gossip_gate(&group_id_hex, None),
                    PushGossipGate::Due
                )
                .then_some(due_at)
            })
            .min()
    }

    /// Whether repair work is due in a group whose state does not hold it
    /// back: an ask to decide once this device has processed what it was
    /// catching up on, or a reply whose slots have passed and whose group has
    /// settled after any restart catch-up.
    pub(crate) fn has_due_push_repair(&self) -> bool {
        if self.app.cursor_persistence() == crate::CursorPersistence::Frozen {
            return false;
        }
        let now_ms = self.push_now_ms();
        let settle = self.push_announce_timing.catch_up_settle;
        self.push_repairs
            .asks
            .iter()
            .any(|((group_id, _, _), ask)| {
                let settled = self.push_fetch_clock.settled_for(group_id, settle, now_ms);
                let due = settled
                    && match &ask.reply {
                        None => true,
                        Some(reply) => reply.due_at_ms <= now_ms,
                    };
                due && !matches!(
                    self.push_gossip_gate(&hex::encode(group_id.as_slice()), None),
                    PushGossipGate::NotYet
                )
            })
    }

    /// Decide every settled undecided repair ask and prune expired repair
    /// state. Called from `Job::Push` right after advancing the fetch clock so
    /// jittered reply deadlines are armed directly without an extra retry hop.
    pub(crate) fn decide_due_push_repairs(&mut self) {
        if self.app.cursor_persistence() == crate::CursorPersistence::Frozen
            || (self.push_repairs.asks.is_empty() && self.push_repairs.replied_at_ms.is_empty())
        {
            return;
        }
        let now_ms = self.push_now_ms();
        self.prune_expired_push_repair_state(now_ms);
        self.decide_push_repairs(now_ms);
    }

    fn prune_expired_push_repair_state(&mut self, now_ms: i64) {
        let expired_asks = self
            .push_repairs
            .asks
            .iter()
            .filter(|(_, ask)| {
                now_ms.saturating_sub(ask.created_at_ms) >= PUSH_REPAIR_ASK_MAX_AGE_MS
            })
            .map(|(peer, _)| peer.clone())
            .collect::<Vec<_>>();
        for peer in expired_asks {
            self.push_repairs.asks.remove(&peer);
            self.delete_persisted_push_repair_ask(&peer);
        }

        let cutoff_ms = now_ms.saturating_sub(PUSH_REPAIR_RATE_LIMIT_MS);
        let had_expired_replies = self
            .push_repairs
            .replied_at_ms
            .values()
            .any(|replied_at_ms| *replied_at_ms <= cutoff_ms);
        if had_expired_replies {
            self.push_repairs
                .replied_at_ms
                .retain(|_, replied_at_ms| *replied_at_ms > cutoff_ms);
            if let Err(error) = self
                .app
                .prune_push_repair_replies_before(&self.state.label, cutoff_ms)
            {
                super::push_warning(
                    "prune_expired_push_repair_state",
                    &error,
                    "expired push repair rate-limit entries were not pruned",
                );
            }
        }
    }

    /// Decide every ask received since this device last could, then send
    /// every reply whose slots have passed once its group's catch-up settled.
    /// Returns whether a reply that could be sent failed and remains owed.
    ///
    /// Asks wait until this client has watched the group able to fetch for
    /// the settle time, so a device catching up decides (and after a restart,
    /// sends an already-decided reply) only once it has processed the backlog,
    /// and replies others already sent can cancel its own.
    pub(crate) async fn send_due_push_repairs(&mut self) -> bool {
        if self.app.cursor_persistence() == crate::CursorPersistence::Frozen
            || self.push_repairs.asks.is_empty()
        {
            return false;
        }
        let now_ms = self.push_now_ms();
        self.prune_expired_push_repair_state(now_ms);
        self.decide_push_repairs(now_ms);
        let settle = self.push_announce_timing.catch_up_settle;
        let due = self
            .push_repairs
            .asks
            .iter()
            .filter(|((group_id, _, _), ask)| {
                self.push_fetch_clock.settled_for(group_id, settle, now_ms)
                    && ask
                        .reply
                        .as_ref()
                        .is_some_and(|reply| reply.due_at_ms <= now_ms)
            })
            .map(|(peer, _)| peer.clone())
            .collect::<Vec<_>>();
        let mut pending = false;
        for peer in due {
            pending |= self.send_push_repair(&peer).await;
        }
        pending
    }

    /// Decide whether to reply to each undecided ask whose group has settled
    /// and can take gossip now; drop it when not.
    fn decide_push_repairs(&mut self, now_ms: i64) {
        let settle = self.push_announce_timing.catch_up_settle;
        let undecided = self
            .push_repairs
            .asks
            .iter()
            .filter(|((group_id, _, _), ask)| {
                ask.reply.is_none() && self.push_fetch_clock.settled_for(group_id, settle, now_ms)
            })
            .map(|(peer, _)| peer.clone())
            .collect::<Vec<_>>();
        let mut replies = 0_u64;
        let mut dropped = 0_u64;
        for peer in undecided {
            let group_id_hex = hex::encode(peer.0.as_slice());
            match self.push_gossip_gate(&group_id_hex, None) {
                PushGossipGate::NotYet => continue,
                PushGossipGate::Void => {
                    self.push_repairs.asks.remove(&peer);
                    self.delete_persisted_push_repair_ask(&peer);
                    dropped += 1;
                    continue;
                }
                PushGossipGate::Due => {}
            }
            match self.push_repair_decision(&peer, now_ms) {
                Ok(Some(reply)) => {
                    let due_at_ms = reply.due_at_ms;
                    let lacking_json = encode_entries_json(&reply.lacking);
                    if let Some(ask) = self.push_repairs.asks.get_mut(&peer) {
                        ask.reply = Some(reply);
                        replies += 1;
                    }
                    match lacking_json {
                        Ok(lacking_json) => {
                            if let Err(error) = self.app.update_push_repair_ask_decision(
                                &self.state.label,
                                &group_id_hex,
                                peer.1,
                                push_gossip_version_to_u8(peer.2),
                                due_at_ms,
                                &lacking_json,
                            ) {
                                super::push_warning(
                                    "decide_push_repairs",
                                    &error,
                                    "push repair decision was not persisted",
                                );
                            }
                        }
                        Err(error) => {
                            tracing::warn!(
                                target: "marmot_app::notifications",
                                method = "decide_push_repairs",
                                error_kind = AppError::from(error).privacy_safe_kind(),
                                "push repair decision serialization failed",
                            );
                        }
                    }
                }
                Ok(None) => {
                    self.push_repairs.asks.remove(&peer);
                    self.delete_persisted_push_repair_ask(&peer);
                    dropped += 1;
                }
                Err(error) => {
                    // The next announce of that leaf draws a new ranking.
                    super::push_warning(
                        "decide_push_repairs",
                        &error,
                        "push repair decision failed",
                    );
                    self.push_repairs.asks.remove(&peer);
                    self.delete_persisted_push_repair_ask(&peer);
                    dropped += 1;
                }
            }
        }
        if replies + dropped > 0 {
            tracing::debug!(
                target: "marmot_app::notifications",
                method = "decide_push_repairs",
                replies,
                dropped,
                "push repair asks decided",
            );
        }
    }

    /// The reply this device owes `peer`'s ask, or `None`: the announcer's
    /// leaf has left, this device replied to it within the rate limit, or the
    /// announcer lacks nothing it can relay.
    fn push_repair_decision(
        &self,
        peer: &PushRepairPeer,
        now_ms: i64,
    ) -> Result<Option<PushRepairReply>, AppError> {
        let (group_id, announcer_leaf, version) = peer;
        let Some(ask) = self.push_repairs.asks.get(peer) else {
            return Ok(None);
        };
        if self.push_repairs.rate_limited(peer, now_ms) {
            return Ok(None);
        }
        let ctx = self.runtime.group_push_v2_context(group_id)?;
        if *version == PushGossipVersion::V1
            && self.push_group_policy(&ctx) == super::PushGroupPolicy::V2Only
        {
            return Ok(None);
        }
        if !ctx
            .leaves
            .iter()
            .any(|leaf| leaf.leaf_index == *announcer_leaf)
        {
            return Ok(None);
        }
        let relayable = self.relayable_push_entries(group_id, *version, &ctx)?;
        let lacking = relayable.lacking(ask);
        if lacking.is_empty() {
            return Ok(None);
        }
        let slot =
            i64::try_from(self.push_announce_timing.repair_slot.as_millis()).unwrap_or(i64::MAX);
        let rank = i64::try_from(ask.rank).unwrap_or(i64::MAX);
        let jitter_ms = if self.push_announce_timing.repair_slot.is_zero()
            || self.push_announce_timing.repair_jitter_max.is_zero()
        {
            0
        } else {
            let half_slot = self.push_announce_timing.repair_slot / 2;
            let max_ms = u64::try_from(
                self.push_announce_timing
                    .repair_jitter_max
                    .min(half_slot)
                    .as_millis(),
            )
            .unwrap_or(u64::MAX);
            let min_ms = u64::try_from(self.push_announce_timing.repair_jitter_min.as_millis())
                .unwrap_or(u64::MAX)
                .min(max_ms);
            let sampled = cgka_traits::EntropySource::sample_inclusive(
                &cgka_traits::OsEntropy,
                min_ms,
                max_ms,
            );
            i64::try_from(sampled).unwrap_or(i64::MAX)
        };
        Ok(Some(PushRepairReply {
            due_at_ms: now_ms
                .saturating_add(slot.saturating_mul(rank))
                .saturating_add(jitter_ms),
            lacking,
        }))
    }

    fn snapshot_push_repair_ask(&self, peer: &PushRepairPeer) -> Option<StoredPushRepairAsk> {
        let ask = self.push_repairs.asks.get(peer)?;
        let covered_json = encode_entries_json(&ask.covered).ok()?;
        let (decided_due_at_ms, decided_lacking_json) = match &ask.reply {
            Some(reply) => (
                Some(reply.due_at_ms),
                Some(encode_entries_json(&reply.lacking).ok()?),
            ),
            None => (None, None),
        };
        Some(StoredPushRepairAsk {
            group_id_hex: hex::encode(peer.0.as_slice()),
            announcer_leaf_index: peer.1,
            gossip_version: push_gossip_version_to_u8(peer.2),
            rank: u32::try_from(ask.rank).unwrap_or(u32::MAX),
            source_epoch: ask.epoch,
            have_prefixes: encode_have_prefixes(&ask.have),
            covered_json,
            decided_due_at_ms,
            decided_lacking_json,
            created_at_ms: ask.created_at_ms,
            claimed_at_ms: ask.claimed_at_ms,
        })
    }

    fn snapshot_remaining_push_repair_ask(
        &self,
        peer: &PushRepairPeer,
        step_entries: &[PushEntry],
        claim_at_ms: i64,
    ) -> Option<StoredPushRepairAsk> {
        let ask = self.push_repairs.asks.get(peer)?;
        let mut next_covered = ask.covered.clone();
        merge_covered_entries(&mut next_covered, step_entries);
        let covered_json = encode_entries_json(&next_covered).ok()?;
        let reply = ask.reply.as_ref()?;
        let decided_lacking_json = encode_entries_json(&reply.lacking).ok()?;
        Some(StoredPushRepairAsk {
            group_id_hex: hex::encode(peer.0.as_slice()),
            announcer_leaf_index: peer.1,
            gossip_version: push_gossip_version_to_u8(peer.2),
            rank: u32::try_from(ask.rank).unwrap_or(u32::MAX),
            source_epoch: ask.epoch,
            have_prefixes: encode_have_prefixes(&ask.have),
            covered_json,
            decided_due_at_ms: Some(reply.due_at_ms),
            decided_lacking_json: Some(decided_lacking_json),
            created_at_ms: ask.created_at_ms,
            claimed_at_ms: Some(claim_at_ms),
        })
    }

    /// Send `peer` the reply this device decided on, less what entries
    /// processed since cover: for each item, what this device now holds for
    /// its record key, when that is as new as the item and the announcer
    /// lacks it. Returns whether a remaining reply list failed and stays owed.
    ///
    /// Commits a per-intent pre-send SQLite claim (`claim_push_repair_send_step`)
    /// before emitting each list on the network so termination or a post-publish
    /// checkpoint error never replays already-sent lists or bypasses the 24-hour
    /// rate limit, while a confirmed pre-admission failure on a later list
    /// preserves the unsent suffix for retry or reopen.
    async fn send_push_repair(&mut self, peer: &PushRepairPeer) -> bool {
        let group_id = &peer.0;
        let version = peer.2;
        let version_u8 = push_gossip_version_to_u8(version);
        let group_id_hex = hex::encode(group_id.as_slice());
        match self.push_gossip_gate(&group_id_hex, None) {
            PushGossipGate::NotYet => return false,
            PushGossipGate::Void => {
                self.push_repairs.asks.remove(peer);
                self.delete_persisted_push_repair_ask(peer);
                return false;
            }
            PushGossipGate::Due => {}
        }
        let Some((ask_epoch, ask_created_at_ms, mut active_claim_at_ms)) = self
            .push_repairs
            .asks
            .get(peer)
            .map(|ask| (ask.epoch, ask.created_at_ms, ask.claimed_at_ms))
        else {
            return false;
        };
        let now_ms = self.push_now_ms();
        // Only enforce the in-memory 24 h rate limit before the first list of
        // this reply claims its slot; continuing an already-claimed multi-list
        // reply must finish its remaining unsent lists.
        if active_claim_at_ms.is_none() && self.push_repairs.rate_limited(peer, now_ms) {
            self.push_repairs.asks.remove(peer);
            self.delete_persisted_push_repair_ask(peer);
            return false;
        }
        let prepared = match self.push_repair_lists(peer) {
            Ok(Some(prepared)) => prepared,
            Ok(None) => {
                self.push_repairs.asks.remove(peer);
                self.delete_persisted_push_repair_ask(peer);
                tracing::debug!(
                    target: "marmot_app::notifications",
                    method = "send_push_repair",
                    "push repair reply cancelled: entries others sent cover it",
                );
                return false;
            }
            Err(error) => {
                super::push_warning(
                    "send_push_repair",
                    &error,
                    "push repair reply preparation failed",
                );
                self.push_repairs.asks.remove(peer);
                self.delete_persisted_push_repair_ask(peer);
                return false;
            }
        };
        let token_lists = prepared.token_lists;
        let removal_lists = prepared.removal_lists;
        let total_steps = prepared.steps.len();

        for (idx, (intent, step_entries)) in prepared.steps.into_iter().enumerate() {
            let is_last = idx + 1 == total_steps;
            let is_same_ask = self.push_repairs.asks.get(peer).is_some_and(|ask| {
                ask.epoch == ask_epoch
                    && ask.created_at_ms == ask_created_at_ms
                    && ask.reply.is_some()
            });
            if !is_same_ask {
                // Superseded by a newer announce or cleared by leaf departure
                // while an earlier list was sending.
                return false;
            }
            let Some(pre_step_ask) = self.snapshot_push_repair_ask(peer) else {
                self.push_repairs.asks.remove(peer);
                self.delete_persisted_push_repair_ask(peer);
                return false;
            };
            let step_claim_at_ms = active_claim_at_ms.unwrap_or_else(|| self.push_now_ms());
            let rate_limit_cutoff_ms = step_claim_at_ms.saturating_sub(PUSH_REPAIR_RATE_LIMIT_MS);
            let remaining_ask = if is_last {
                None
            } else {
                let Some(next_ask) =
                    self.snapshot_remaining_push_repair_ask(peer, &step_entries, step_claim_at_ms)
                else {
                    self.push_repairs.asks.remove(peer);
                    self.delete_persisted_push_repair_ask(peer);
                    return false;
                };
                Some(next_ask)
            };
            // Atomically enforce membership + 24 h rate limit and persist this
            // list's claim before touching the network.
            let previous_replied_at_ms = match self.app.claim_push_repair_send_step(
                &self.state.label,
                &group_id_hex,
                peer.1,
                version_u8,
                step_claim_at_ms,
                rate_limit_cutoff_ms,
                active_claim_at_ms,
                remaining_ask.as_ref(),
            ) {
                Ok(PushRepairClaimOutcome::Claimed {
                    previous_replied_at_ms,
                }) => previous_replied_at_ms,
                Ok(PushRepairClaimOutcome::RateLimited { replied_at_ms }) => {
                    self.push_repairs.asks.remove(peer);
                    self.push_repairs.record_replied_at(peer, replied_at_ms);
                    return false;
                }
                Ok(PushRepairClaimOutcome::GroupNotMember) => {
                    self.push_repairs.asks.remove(peer);
                    return false;
                }
                Err(error) => {
                    super::push_warning(
                        "send_push_repair",
                        &error,
                        "push repair reply intent was not persisted; send deferred",
                    );
                    return true;
                }
            };

            // Mark the in-memory ask claimed before awaiting the network send
            // so a kind 447 arriving mid-send (processed during
            // `sync_runtime_groups_for_send`) cannot clobber the active claim.
            if let Some(ask) = self.push_repairs.asks.get_mut(peer) {
                ask.claimed_at_ms = Some(step_claim_at_ms);
            }

            let mut intent_admitted_or_unknown = false;
            match self
                .send_app_event_tracking_admission(
                    group_id,
                    intent,
                    &mut intent_admitted_or_unknown,
                )
                .await
            {
                Ok(_) => {
                    active_claim_at_ms = Some(step_claim_at_ms);
                    self.push_repairs.record_replied_at(peer, step_claim_at_ms);
                    let same_ask = self.push_repairs.asks.get(peer).is_some_and(|ask| {
                        ask.epoch == ask_epoch
                            && ask.created_at_ms == ask_created_at_ms
                            && ask.reply.is_some()
                    });
                    if same_ask {
                        if is_last {
                            self.push_repairs.asks.remove(peer);
                        } else if let Some(ask) = self.push_repairs.asks.get_mut(peer) {
                            merge_covered_entries(&mut ask.covered, &step_entries);
                            ask.claimed_at_ms = Some(step_claim_at_ms);
                        }
                    }
                }
                Err(error) if intent_admitted_or_unknown => {
                    // The intent was already published, durably queued, or left
                    // with ambiguous wire exposure before this error (e.g., a
                    // post-publish checkpoint failure). Keep the committed
                    // SQLite claim rather than rolling it back and replaying.
                    self.push_repairs.record_replied_at(peer, step_claim_at_ms);
                    let same_ask = self.push_repairs.asks.get(peer).is_some_and(|ask| {
                        ask.epoch == ask_epoch
                            && ask.created_at_ms == ask_created_at_ms
                            && ask.reply.is_some()
                    });
                    if same_ask {
                        if is_last {
                            self.push_repairs.asks.remove(peer);
                        } else if let Some(ask) = self.push_repairs.asks.get_mut(peer) {
                            merge_covered_entries(&mut ask.covered, &step_entries);
                            ask.claimed_at_ms = Some(step_claim_at_ms);
                        }
                    }
                    super::push_warning(
                        "send_push_repair",
                        &error,
                        if is_last {
                            "push repair reply post-send checkpoint failed"
                        } else {
                            "push repair reply post-send checkpoint failed; remaining lists stay owed"
                        },
                    );
                    return !is_last;
                }
                // Confirmed pre-admission terminal group state; drop the ask
                // and roll back the rate-limit row only if no earlier list of
                // this reply was sent.
                Err(
                    AppError::GroupRemoved(_)
                    | AppError::GroupDisbanding(_)
                    | AppError::UserBlocked,
                ) => {
                    self.push_repairs.asks.remove(peer);
                    let restore_reply = active_claim_at_ms
                        .is_none()
                        .then_some(previous_replied_at_ms);
                    if let Err(comp_err) = self.app.restore_push_repair_after_send_failure(
                        &self.state.label,
                        &group_id_hex,
                        peer.1,
                        version_u8,
                        None,
                        restore_reply,
                    ) {
                        super::push_warning(
                            "send_push_repair",
                            &comp_err,
                            "push repair rate-limit compensation failed",
                        );
                    }
                    return false;
                }
                // Confirmed pre-admission transient error: restore only this
                // step's SQLite claim and in-memory `claimed_at_ms` so
                // retry/reopen resends only unsent lists (and a retried first
                // list still writes `group_push_repair_replies`).
                Err(error) => {
                    let restore_reply = active_claim_at_ms
                        .is_none()
                        .then_some(previous_replied_at_ms);
                    let same_ask = self.push_repairs.asks.get(peer).is_some_and(|ask| {
                        ask.epoch == ask_epoch
                            && ask.created_at_ms == ask_created_at_ms
                            && ask.reply.is_some()
                    });
                    if same_ask {
                        if let Some(ask) = self.push_repairs.asks.get_mut(peer) {
                            ask.claimed_at_ms = active_claim_at_ms;
                        }
                        if let Err(comp_err) = self.app.restore_push_repair_after_send_failure(
                            &self.state.label,
                            &group_id_hex,
                            peer.1,
                            version_u8,
                            Some(&pre_step_ask),
                            restore_reply,
                        ) {
                            super::push_warning(
                                "send_push_repair",
                                &comp_err,
                                "push repair ask rollback failed after pre-send error",
                            );
                        }
                    }
                    super::push_warning(
                        "send_push_repair",
                        &error,
                        "push repair reply remains owed",
                    );
                    return same_ask;
                }
            }
        }
        tracing::debug!(
            target: "marmot_app::notifications",
            method = "send_push_repair",
            token_lists,
            removal_lists,
            "push repair reply sent",
        );
        false
    }

    /// The lists of `peer`'s reply paired with the exact entries each intent
    /// carries, or `None` when nothing is left to send.
    fn push_repair_lists(
        &self,
        peer: &PushRepairPeer,
    ) -> Result<Option<PreparedPushRepairLists>, AppError> {
        let Some(ask) = self.push_repairs.asks.get(peer) else {
            return Ok(None);
        };
        let Some(reply) = &ask.reply else {
            return Ok(None);
        };
        let version = peer.2;
        let ctx = self.runtime.group_push_v2_context(&peer.0)?;
        if version == PushGossipVersion::V1
            && self.push_group_policy(&ctx) == super::PushGroupPolicy::V2Only
        {
            return Ok(None);
        }
        // Each item is sent as this device now holds it, unless entries
        // others sent (or earlier lists of this same reply) cover what it
        // holds: a cover of the item as decided does not cover a newer entry
        // for its key.
        fn selected<T>(
            entries: Vec<(PushEntry, T)>,
            wanted: impl Fn(&PushRecordKey, &PushStamp) -> bool,
        ) -> (Vec<PushEntry>, Vec<T>) {
            let mut keys = Vec::new();
            let mut items = Vec::new();
            for (entry, item) in entries {
                if wanted(&entry.0, &entry.1) {
                    keys.push(entry);
                    items.push(item);
                }
            }
            (keys, items)
        }
        let wanted = |key: &PushRecordKey, stamp: &PushStamp| {
            reply.lacking.get(key).is_some_and(|item| {
                stamp >= item && !ask.covers(key, stamp) && ask.lacks(stamp.digest())
            })
        };
        let relayable = self.relayable_push_entries(&peer.0, version, &ctx)?;
        let sender_hex = self
            .app
            .account_home()
            .account(&self.state.label)?
            .account_id_hex;
        let (lists, token_entries, tombstone_entries) = match relayable {
            PushRelayable::V1 {
                records,
                tombstones,
            } => {
                let (token_entries, tokens) = selected(records, wanted);
                let (tombstone_entries, tombstones) = selected(tombstones, wanted);
                if tokens.is_empty() && tombstones.is_empty() {
                    return Ok(None);
                }
                let lists = notifications::push_gossip_lists(
                    &tokens,
                    &tombstones,
                    &sender_hex,
                    peer.0.as_slice().len(),
                )?;
                (lists, token_entries, tombstone_entries)
            }
            PushRelayable::V2 {
                records,
                tombstones,
            } => {
                let (token_entries, tokens) = selected(records, wanted);
                let (tombstone_entries, tombstones) = selected(tombstones, wanted);
                if tokens.is_empty() && tombstones.is_empty() {
                    return Ok(None);
                }
                let lists = notifications::push_gossip_lists_v2(
                    &tokens,
                    &tombstones,
                    &sender_hex,
                    ctx.ciphersuite_id,
                    peer.0.as_slice().len(),
                )?;
                (lists, token_entries, tombstone_entries)
            }
        };
        if lists.token_lists.is_empty() && lists.removal_lists.is_empty() {
            return Ok(None);
        }
        let token_lists = lists.token_lists.len();
        let removal_lists = lists.removal_lists.len();
        let mut steps = Vec::with_capacity(token_lists + removal_lists);
        for (content, indices) in lists.token_lists.into_iter().zip(lists.token_list_indices) {
            let carried = indices
                .into_iter()
                .filter_map(|idx| token_entries.get(idx).cloned())
                .collect();
            steps.push((
                crate::messages::AppMessageIntent::PushTokenList { version, content },
                carried,
            ));
        }
        for (content, indices) in lists
            .removal_lists
            .into_iter()
            .zip(lists.removal_list_indices)
        {
            let carried = indices
                .into_iter()
                .filter_map(|idx| tombstone_entries.get(idx).cloned())
                .collect();
            steps.push((
                crate::messages::AppMessageIntent::PushTokenRemoval { version, content },
                carried,
            ));
        }
        Ok(Some(PreparedPushRepairLists {
            token_lists,
            removal_lists,
            steps,
        }))
    }

    /// Every entry this device holds in `group_id` for `version` and can relay
    /// under `ctx`'s current canonical ratchet tree.
    fn relayable_push_entries(
        &self,
        group_id: &GroupId,
        version: PushGossipVersion,
        ctx: &marmot_session::GroupPushV2Context,
    ) -> Result<PushRelayable, AppError> {
        let group_id_hex = hex::encode(group_id.as_slice());
        match version {
            PushGossipVersion::V1 => {
                let records = self
                    .app
                    .stored_group_push_tokens(&self.state.label, &group_id_hex)?
                    .into_iter()
                    .filter_map(|stored| {
                        let entry = token_entry(&stored.record, stored.record_digest.clone()?);
                        Some((entry, stored))
                    })
                    .collect();
                let tombstones = self
                    .app
                    .group_push_token_tombstones(&self.state.label, &group_id_hex)?
                    .into_iter()
                    .filter_map(|tombstone| {
                        let entry = removal_entry(
                            tombstone.removal.as_ref()?,
                            tombstone.record_digest.clone(),
                        );
                        Some((entry, tombstone))
                    })
                    .collect();
                Ok(PushRelayable::V1 {
                    records,
                    tombstones,
                })
            }
            PushGossipVersion::V2 => {
                let canonical = super::canonical_push_binding_set(ctx);
                let records = self
                    .app
                    .active_group_push_tokens_v2(&self.state.label, &group_id_hex)?
                    .into_iter()
                    .filter(|stored| super::push_v2_token_matches_canonical(stored, &canonical))
                    .map(|stored| (token_entry_v2(&stored), stored))
                    .collect();
                let tombstones = self
                    .app
                    .active_group_push_token_tombstones_v2(&self.state.label, &group_id_hex)?
                    .into_iter()
                    .filter(|tombstone| {
                        super::push_v2_tombstone_matches_canonical(tombstone, &canonical)
                    })
                    .map(|tombstone| (removal_entry_v2(&tombstone), tombstone))
                    .collect();
                Ok(PushRelayable::V2 {
                    records,
                    tombstones,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ranks follow the rank key, skip the announcer's leaf, and belong to
    /// leaves, not to their order in the roster.
    #[test]
    fn repair_ranks_follow_the_rank_key_and_skip_the_announcer() {
        let announce_id = [7_u8; 32];
        let key = |leaf: u32| {
            let mut hasher = Sha256::new();
            hasher.update(announce_id);
            hasher.update(leaf.to_be_bytes());
            <[u8; 32]>::from(hasher.finalize())
        };
        let leaves = [0_u32, 1, 2, 3, 5, 8];
        let mut expected = leaves
            .iter()
            .filter(|leaf| **leaf != 2)
            .map(|leaf| (key(*leaf), *leaf))
            .collect::<Vec<_>>();
        expected.sort();
        for (rank, (_, leaf)) in expected.iter().enumerate() {
            assert_eq!(push_repair_rank(&announce_id, leaves, 2, *leaf), Some(rank));
            let mut reversed = leaves;
            reversed.reverse();
            assert_eq!(
                push_repair_rank(&announce_id, reversed, 2, *leaf),
                Some(rank),
                "roster order does not matter"
            );
        }
        assert_eq!(push_repair_rank(&announce_id, leaves, 2, 2), None);
        assert_eq!(push_repair_rank(&announce_id, leaves, 2, 4), None);
    }
}
