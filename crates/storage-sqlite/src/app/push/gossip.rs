//! This device's part in each chat's push gossip: its join window, the announces
//! and snapshots it owes, and the repairs it was asked for or has sent.
use super::i64_to_u32;
use crate::app::query_rows;
use crate::base::connection::{CachedSql, canonical_group_id_hex};
use crate::{SqliteAppStorage, SqliteResultExt, u64_to_i64};
use cgka_traits::storage::StorageResult;
use rusqlite::{Connection, OptionalExtension, params, types::Type};

/// Shared `SELECT` prefix for `group_push_gossip_state` queries decoded by
/// [`group_push_gossip_state_from_row`].
macro_rules! group_push_gossip_select {
    ($tail:literal) => {
        concat!(
            "SELECT group_id_hex, joined_at_ms, last_announced_at_ms, snapshot_owed_after_epoch, \
                    joining_since_ms, join_window_counted_ms, announce_owed_at_ms, \
                    join_window_jitter_draw, announce_retry_count, announce_retry_after_ms \
             FROM group_push_gossip_state ",
            $tail
        )
    };
}

/// This device's push-token gossip state in one group, for its current
/// membership. The row goes when the device leaves or is removed, and with the
/// group's projection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountGroupPushGossipState {
    pub group_id_hex: String,
    /// When a Welcome installed this device's copy of the group, which opened
    /// its join window there. Set from then until the device announces once
    /// the window ends. `None` for a group this device created, for one
    /// joined before migration 0122, and once the window has closed.
    pub joining_since_ms: Option<i64>,
    /// When this device's join became final. `None` until recorded, and for a
    /// group joined before migration 0118.
    pub joined_at_ms: Option<i64>,
    /// Time counted toward the join window since the join completed: time
    /// during which this device could fetch the group's messages. Zero until
    /// the join completes and for a group with no window.
    pub join_window_counted_ms: i64,
    /// When this device last came to owe the group an announce besides the
    /// one that ends its join window: a send found the periodic one due, or
    /// it shared a new or changed record of its own. Each new debt raises it
    /// past the previous value, even if the clock went back. `None` when none
    /// is owed.
    pub announce_owed_at_ms: Option<i64>,
    /// When this device last announced in the group. `None` if it never has.
    pub last_announced_at_ms: Option<i64>,
    /// The device owes the group a push snapshot once its merged epoch passes
    /// this one: a Commit it published from this epoch adds leaves. `None`
    /// when nothing is owed.
    pub snapshot_owed_after_epoch: Option<u64>,
    /// Persisted random jitter draw for the current open join window so short
    /// mobile sessions do not re-roll their join window across restarts.
    pub join_window_jitter_draw: Option<u64>,
    /// Number of unresponded-announce retries sent since the last initial or
    /// non-retry announce.
    pub announce_retry_count: u32,
    /// When the next bounded retry for an unresponded announce is due (Unix ms),
    /// or `None` when no retry is pending.
    pub announce_retry_after_ms: Option<i64>,
}

/// Optional retry schedule update applied atomically when recording a published
/// push announce.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PushAnnounceRetryPlan {
    pub retry_count: u32,
    pub retry_after_ms: Option<i64>,
    /// When `Some(expected)`, apply the retry update only if the stored
    /// `announce_retry_after_ms` still matches `expected` so an outbox-delayed
    /// retry cannot re-arm a retry that an inbound repair reply already cleared.
    pub expected_retry_after_ms: Option<i64>,
}

/// Persisted top-3 responder repair ask waiting for catch-up, decision, or its
/// ranked reply slot across restarts and `Frozen` (NSE) wakes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredPushRepairAsk {
    pub group_id_hex: String,
    pub announcer_leaf_index: u32,
    pub gossip_version: u8,
    pub rank: u32,
    pub source_epoch: u64,
    pub have_prefixes: Vec<u8>,
    pub covered_json: String,
    pub decided_due_at_ms: Option<i64>,
    pub decided_lacking_json: Option<String>,
    pub created_at_ms: i64,
    pub claimed_at_ms: Option<i64>,
}

/// Atomic outcome of claiming one send step of a push repair reply before
/// emitting its intent on the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PushRepairClaimOutcome {
    /// Claim succeeded. `previous_replied_at_ms` holds the prior rate-limit
    /// timestamp when this call was the first claim for the reply, or `None`
    /// when continuing an already-claimed multi-list reply.
    Claimed { previous_replied_at_ms: Option<i64> },
    /// Rejected atomically in SQLite because a reply was already sent to this
    /// peer after `rate_limit_cutoff_ms`. Any pending ask for the peer was
    /// removed; callers should sync their in-memory cache to `replied_at_ms`.
    RateLimited { replied_at_ms: i64 },
    /// Rejected because the local device is no longer an active,
    /// non-reinitialized member of the group. Any pending ask was removed.
    GroupNotMember,
}

/// Persisted per-peer push repair reply timestamp enforcing the 24-hour repair
/// rate limit across restarts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredPushRepairReply {
    pub group_id_hex: String,
    pub announcer_leaf_index: u32,
    pub gossip_version: u8,
    pub replied_at_ms: i64,
}

impl SqliteAppStorage {
    /// This device's push gossip state in `group_id_hex`, if any is recorded.
    pub fn group_push_gossip_state(
        &self,
        group_id_hex: &str,
    ) -> StorageResult<Option<AccountGroupPushGossipState>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.lock()?
            .query_row_cached(
                group_push_gossip_select!("WHERE group_id_hex = ?1"),
                params![group_id_hex.as_ref()],
                group_push_gossip_state_from_row,
            )
            .optional()
            .storage()
    }

    /// Every group this device owes a push snapshot, in group id order.
    pub fn owed_group_push_snapshots(&self) -> StorageResult<Vec<AccountGroupPushGossipState>> {
        let conn = self.lock()?;
        query_rows(
            &conn,
            group_push_gossip_select!(
                "WHERE snapshot_owed_after_epoch IS NOT NULL ORDER BY group_id_hex"
            ),
            [],
            group_push_gossip_state_from_row,
        )
    }

    /// Every group whose push join window this device has open, or whose
    /// window ended without an announce yet, in group id order.
    pub fn joining_group_push_gossip_states(
        &self,
    ) -> StorageResult<Vec<AccountGroupPushGossipState>> {
        let conn = self.lock()?;
        query_rows(
            &conn,
            group_push_gossip_select!("WHERE joining_since_ms IS NOT NULL ORDER BY group_id_hex"),
            [],
            group_push_gossip_state_from_row,
        )
    }

    /// Every group where this device owes an announce besides the one that
    /// ends its join window, in group id order.
    pub fn owed_group_push_announce_states(
        &self,
    ) -> StorageResult<Vec<AccountGroupPushGossipState>> {
        let conn = self.lock()?;
        query_rows(
            &conn,
            group_push_gossip_select!(
                "WHERE announce_owed_at_ms IS NOT NULL ORDER BY group_id_hex"
            ),
            [],
            group_push_gossip_state_from_row,
        )
    }

    /// Every group whose bounded unresponded-announce retry is due at or before
    /// `now_ms`, in group id order.
    pub fn due_group_push_announce_retry_states(
        &self,
        now_ms: i64,
    ) -> StorageResult<Vec<AccountGroupPushGossipState>> {
        let conn = self.lock()?;
        query_rows(
            &conn,
            group_push_gossip_select!(
                "WHERE announce_retry_after_ms IS NOT NULL \
                   AND announce_retry_after_ms <= ?1 \
                 ORDER BY group_id_hex"
            ),
            params![now_ms],
            group_push_gossip_state_from_row,
        )
    }

    /// Persist `jitter_draw` once for the open join window identified by
    /// `(group_id_hex, joining_since_ms)`. No-op once already persisted or
    /// after a newer Welcome replaced the window.
    pub fn record_group_push_join_window_jitter_draw(
        &self,
        group_id_hex: &str,
        joining_since_ms: i64,
        jitter_draw: u64,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        Ok(self
            .lock()?
            .execute_cached(
                "UPDATE group_push_gossip_state
                 SET join_window_jitter_draw = ?3
                 WHERE group_id_hex = ?1
                   AND joining_since_ms = ?2
                   AND join_window_jitter_draw IS NULL",
                params![
                    group_id_hex.as_ref(),
                    joining_since_ms,
                    jitter_draw.cast_signed()
                ],
            )
            .storage()?
            > 0)
    }

    /// Record that this device owes `group_id_hex` an announce as of
    /// `owed_at_ms`, raising the stored value past any earlier one so that
    /// an announce built before this debt cannot settle it. Returns the value
    /// stored, or `None`, recording nothing, unless this device is a member of
    /// a projected group.
    pub fn record_group_push_announce_owed(
        &self,
        group_id_hex: &str,
        owed_at_ms: i64,
    ) -> StorageResult<Option<i64>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.lock()?
            .query_row_cached(
                "INSERT INTO group_push_gossip_state (group_id_hex, announce_owed_at_ms)
                 SELECT group_id_hex, ?2 FROM account_groups
                 WHERE group_id_hex = ?1 AND self_membership = 'member' AND reinitialized = 0
                 ON CONFLICT(group_id_hex) DO UPDATE SET
                    announce_owed_at_ms = CASE
                        WHEN group_push_gossip_state.announce_owed_at_ms IS NULL
                            THEN excluded.announce_owed_at_ms
                        WHEN group_push_gossip_state.announce_owed_at_ms >= ?3
                            THEN ?3
                        ELSE MAX(
                            group_push_gossip_state.announce_owed_at_ms + 1,
                            excluded.announce_owed_at_ms
                        )
                    END
                 RETURNING announce_owed_at_ms",
                params![group_id_hex.as_ref(), owed_at_ms, i64::MAX],
                |row| row.get(0),
            )
            .optional()
            .storage()
    }

    /// Record that this device owes `group_id_hex` a push snapshot once its
    /// merged epoch passes `after_epoch`, the epoch a leaf-adding Commit it is
    /// about to publish starts from. A later epoch replaces an earlier one,
    /// since one snapshot after the last add covers both. Returns false,
    /// recording nothing, unless this device is a member of a projected group.
    pub fn record_group_push_snapshot_owed(
        &self,
        group_id_hex: &str,
        after_epoch: u64,
    ) -> StorageResult<bool> {
        self.upsert_group_push_gossip_state(
            "INSERT INTO group_push_gossip_state (group_id_hex, snapshot_owed_after_epoch)
             SELECT group_id_hex, ?2 FROM account_groups
             WHERE group_id_hex = ?1 AND self_membership = 'member' AND reinitialized = 0
             ON CONFLICT(group_id_hex) DO UPDATE SET
                snapshot_owed_after_epoch = MAX(
                    COALESCE(group_push_gossip_state.snapshot_owed_after_epoch, excluded.snapshot_owed_after_epoch),
                    excluded.snapshot_owed_after_epoch
                )",
            group_id_hex,
            u64_to_i64(after_epoch)?,
        )
    }

    /// Replace the owed snapshot epoch of `group_id_hex` with `replacement`
    /// (`None` settles it) only while it is still `expected`, so settling one
    /// snapshot cannot drop an owed epoch recorded meanwhile. Returns whether
    /// it was replaced.
    pub fn replace_group_push_snapshot_owed(
        &self,
        group_id_hex: &str,
        expected: u64,
        replacement: Option<u64>,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let replacement = replacement.map(u64_to_i64).transpose()?;
        Ok(self
            .lock()?
            .execute_cached(
                "UPDATE group_push_gossip_state SET snapshot_owed_after_epoch = ?3
                 WHERE group_id_hex = ?1 AND snapshot_owed_after_epoch = ?2",
                params![group_id_hex.as_ref(), u64_to_i64(expected)?, replacement],
            )
            .storage()?
            > 0)
    }

    /// Record when this device's join to `group_id_hex` became final. The
    /// first recorded time stands until a later Welcome installs the group
    /// again. Returns false, recording nothing, unless this device is a member
    /// of a projected group.
    pub fn record_group_push_gossip_join(
        &self,
        group_id_hex: &str,
        joined_at_ms: i64,
    ) -> StorageResult<bool> {
        self.upsert_group_push_gossip_state(
            "INSERT INTO group_push_gossip_state (group_id_hex, joined_at_ms)
             SELECT group_id_hex, ?2 FROM account_groups
             WHERE group_id_hex = ?1 AND self_membership = 'member' AND reinitialized = 0
             ON CONFLICT(group_id_hex) DO UPDATE SET
                joined_at_ms = COALESCE(group_push_gossip_state.joined_at_ms, excluded.joined_at_ms)",
            group_id_hex,
            joined_at_ms,
        )
    }

    /// Count `counted_ms` toward every open join window whose join has
    /// completed: time during which this device could fetch its groups'
    /// messages. Returns how many windows it counted toward.
    pub fn count_push_join_window_time(&self, counted_ms: i64) -> StorageResult<usize> {
        let conn = self.lock()?;
        // Most ticks find no open window: skip the write statement then
        // (mdk#2923).
        let open: bool = conn
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM group_push_gossip_state
                 WHERE joining_since_ms IS NOT NULL AND joined_at_ms IS NOT NULL)",
                [],
                |row| row.get(0),
            )
            .storage()?;
        if !open {
            return Ok(0);
        }
        conn.execute_cached(
            "UPDATE group_push_gossip_state
                 SET join_window_counted_ms = CASE
                     WHEN ?1 > 0 AND join_window_counted_ms > ?2 - ?1 THEN ?2
                     WHEN ?1 < 0 AND join_window_counted_ms < ?3 - ?1 THEN ?3
                     ELSE join_window_counted_ms + ?1
                 END
                 WHERE joining_since_ms IS NOT NULL AND joined_at_ms IS NOT NULL",
            params![counted_ms, i64::MAX, i64::MIN],
        )
        .storage()
    }

    /// Count per-group fetch time deltas toward open join windows whose join
    /// has completed in one transaction, so a group with healthy relays makes
    /// progress without crediting an offline group whose relays never answered.
    pub fn count_push_join_window_time_for_groups(
        &self,
        deltas: &[(&str, i64)],
    ) -> StorageResult<usize> {
        if deltas.iter().all(|(_, ms)| *ms <= 0) {
            return Ok(0);
        }
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let mut updated = 0usize;
            for (group_id_hex, counted_ms) in deltas {
                if *counted_ms <= 0 {
                    continue;
                }
                let group_id_hex = canonical_group_id_hex(group_id_hex);
                updated += conn
                    .execute_cached(
                        "UPDATE group_push_gossip_state
                         SET join_window_counted_ms = CASE
                             WHEN join_window_counted_ms > ?2 - ?1 THEN ?2
                             ELSE join_window_counted_ms + ?1
                         END
                         WHERE group_id_hex = ?3
                           AND joining_since_ms IS NOT NULL
                           AND joined_at_ms IS NOT NULL",
                        params![*counted_ms, i64::MAX, group_id_hex.as_ref()],
                    )
                    .storage()?;
            }
            Ok(updated)
        })
    }

    /// Record that this device published, at `announced_at_ms`, an announce
    /// in `group_id_hex` built while the owed announce stood at
    /// `settles_owed`, settling it if it still does and clearing any retry
    /// schedule. Returns false, recording nothing, unless this device is a
    /// member of a projected group.
    pub fn record_group_push_gossip_announce(
        &self,
        group_id_hex: &str,
        announced_at_ms: i64,
        settles_owed: Option<i64>,
    ) -> StorageResult<bool> {
        self.record_group_push_gossip_announce_with_retry(
            group_id_hex,
            announced_at_ms,
            settles_owed,
            PushAnnounceRetryPlan::default(),
        )
    }

    /// Record that this device published a push announce in `group_id_hex` and
    /// atomically update its bounded unresponded-announce retry schedule.
    pub fn record_group_push_gossip_announce_with_retry(
        &self,
        group_id_hex: &str,
        announced_at_ms: i64,
        settles_owed: Option<i64>,
        retry: PushAnnounceRetryPlan,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        Ok(self
            .lock()?
            .execute_cached(
                "INSERT INTO group_push_gossip_state (
                    group_id_hex, last_announced_at_ms, announce_retry_count, announce_retry_after_ms
                 )
                 SELECT group_id_hex, ?2, ?4, ?5 FROM account_groups
                 WHERE group_id_hex = ?1 AND self_membership = 'member' AND reinitialized = 0
                 ON CONFLICT(group_id_hex) DO UPDATE SET
                    last_announced_at_ms = MAX(
                        COALESCE(group_push_gossip_state.last_announced_at_ms, excluded.last_announced_at_ms),
                        excluded.last_announced_at_ms
                    ),
                    joining_since_ms = NULL,
                    join_window_jitter_draw = NULL,
                    announce_owed_at_ms = CASE
                        WHEN group_push_gossip_state.announce_owed_at_ms IS ?3 THEN NULL
                        ELSE group_push_gossip_state.announce_owed_at_ms
                    END,
                    announce_retry_count = CASE
                        WHEN ?6 IS NULL OR group_push_gossip_state.announce_retry_after_ms IS ?6
                            THEN excluded.announce_retry_count
                        ELSE group_push_gossip_state.announce_retry_count
                    END,
                    announce_retry_after_ms = CASE
                        WHEN ?6 IS NULL OR group_push_gossip_state.announce_retry_after_ms IS ?6
                            THEN excluded.announce_retry_after_ms
                        ELSE group_push_gossip_state.announce_retry_after_ms
                    END",
                params![
                    group_id_hex.as_ref(),
                    announced_at_ms,
                    settles_owed,
                    i64::from(retry.retry_count),
                    retry.retry_after_ms,
                    retry.expected_retry_after_ms,
                ],
            )
            .storage()?
            > 0)
    }

    /// Clear any pending unresponded-announce retry for `group_id_hex` (e.g.
    /// once a verified peer kind 448/449 repair reply arrived or all peer
    /// leaves are covered). Returns whether a row changed.
    pub fn clear_group_push_announce_retry(&self, group_id_hex: &str) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        Ok(self
            .lock()?
            .execute_cached(
                "UPDATE group_push_gossip_state
                 SET announce_retry_count = 0,
                     announce_retry_after_ms = NULL
                 WHERE group_id_hex = ?1
                   AND (announce_retry_count != 0 OR announce_retry_after_ms IS NOT NULL)",
                params![group_id_hex.as_ref()],
            )
            .storage()?
            > 0)
    }

    /// Load every persisted push repair ask for this account.
    pub fn push_repair_asks(&self) -> StorageResult<Vec<StoredPushRepairAsk>> {
        let conn = self.lock()?;
        query_rows(
            &conn,
            "SELECT group_id_hex, announcer_leaf_index, gossip_version, rank, source_epoch,
                    have_prefixes, covered_json, decided_due_at_ms, decided_lacking_json,
                    created_at_ms, claimed_at_ms
             FROM group_push_repair_asks
             ORDER BY group_id_hex, announcer_leaf_index, gossip_version",
            [],
            push_repair_ask_from_row,
        )
    }

    /// Load every persisted push repair rate-limit timestamp for this account.
    pub fn push_repair_replies(&self) -> StorageResult<Vec<StoredPushRepairReply>> {
        let conn = self.lock()?;
        query_rows(
            &conn,
            "SELECT group_id_hex, announcer_leaf_index, gossip_version, replied_at_ms
             FROM group_push_repair_replies
             ORDER BY group_id_hex, announcer_leaf_index, gossip_version",
            [],
            push_repair_reply_from_row,
        )
    }

    /// Persist or replace a pending push repair ask if this device is an active
    /// member of `ask.group_id_hex`.
    pub fn upsert_push_repair_ask(&self, ask: &StoredPushRepairAsk) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(&ask.group_id_hex);
        let source_epoch = u64_to_i64(ask.source_epoch)?;
        let conn = self.lock()?;
        Ok(upsert_push_repair_ask_tx(
            &conn,
            group_id_hex.as_ref(),
            ask.announcer_leaf_index,
            ask.gossip_version,
            ask,
            source_epoch,
        )? > 0)
    }

    /// Update the covered entries of a persisted push repair ask.
    pub fn update_push_repair_ask_cover(
        &self,
        group_id_hex: &str,
        announcer_leaf_index: u32,
        gossip_version: u8,
        covered_json: &str,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        Ok(self
            .lock()?
            .execute_cached(
                "UPDATE group_push_repair_asks
                 SET covered_json = ?4
                 WHERE group_id_hex = ?1
                   AND announcer_leaf_index = ?2
                   AND gossip_version = ?3",
                params![
                    group_id_hex.as_ref(),
                    i64::from(announcer_leaf_index),
                    i64::from(gossip_version),
                    covered_json,
                ],
            )
            .storage()?
            > 0)
    }

    /// Persist a repair ask's decided deadline and lacking items.
    pub fn update_push_repair_ask_decision(
        &self,
        group_id_hex: &str,
        announcer_leaf_index: u32,
        gossip_version: u8,
        due_at_ms: i64,
        lacking_json: &str,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        Ok(self
            .lock()?
            .execute_cached(
                "UPDATE group_push_repair_asks
                 SET decided_due_at_ms = ?4,
                     decided_lacking_json = ?5
                 WHERE group_id_hex = ?1
                   AND announcer_leaf_index = ?2
                   AND gossip_version = ?3",
                params![
                    group_id_hex.as_ref(),
                    i64::from(announcer_leaf_index),
                    i64::from(gossip_version),
                    due_at_ms,
                    lacking_json,
                ],
            )
            .storage()?
            > 0)
    }

    /// Delete one persisted push repair ask.
    pub fn delete_push_repair_ask(
        &self,
        group_id_hex: &str,
        announcer_leaf_index: u32,
        gossip_version: u8,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let conn = self.lock()?;
        Ok(delete_push_repair_ask_tx(
            &conn,
            group_id_hex.as_ref(),
            announcer_leaf_index,
            gossip_version,
        )? > 0)
    }

    /// Atomically enforce active group membership and (on the first send step)
    /// the 24-hour per-peer repair rate limit, then persist the pre-send claim
    /// for one intent of a repair reply:
    ///
    /// - When `existing_claim_at_ms` is `None`, reads `group_push_repair_replies`:
    ///   if a reply was already recorded strictly after `rate_limit_cutoff_ms`,
    ///   deletes the pending ask and returns
    ///   [`PushRepairClaimOutcome::RateLimited`]; otherwise records
    ///   `MAX(existing, claim_at_ms)`.
    /// - When `existing_claim_at_ms` is `Some(_)`, this is a continuation intent
    ///   of an already-claimed multi-list reply, so the rate-limit check is
    ///   skipped and `group_push_repair_replies` is left unchanged.
    /// - When `remaining_ask` is `Some(ask)` (more intents remain after this
    ///   one), upserts `group_push_repair_asks` with the updated `covered_json`
    ///   and `claimed_at_ms` so a crash or restart resumes only unsent lists.
    /// - When `remaining_ask` is `None` (the final intent), deletes the row
    ///   from `group_push_repair_asks`.
    #[expect(
        clippy::too_many_arguments,
        reason = "atomic pre-send claim bundles the peer key, timestamps, continuation marker, and optional remaining ask"
    )]
    pub fn claim_push_repair_send_step(
        &self,
        group_id_hex: &str,
        announcer_leaf_index: u32,
        gossip_version: u8,
        claim_at_ms: i64,
        rate_limit_cutoff_ms: i64,
        existing_claim_at_ms: Option<i64>,
        remaining_ask: Option<&StoredPushRepairAsk>,
    ) -> StorageResult<PushRepairClaimOutcome> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let remaining_source_epoch = match remaining_ask {
            Some(ask) => Some(u64_to_i64(ask.source_epoch)?),
            None => None,
        };
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let active_member: Option<i64> = conn
                .query_row_cached(
                    "SELECT 1
                     FROM account_groups
                     WHERE group_id_hex = ?1
                       AND self_membership = 'member'
                       AND reinitialized = 0",
                    params![group_id_hex.as_ref()],
                    |row| row.get(0),
                )
                .optional()
                .storage()?;
            if active_member.is_none() {
                delete_push_repair_ask_tx(
                    &conn,
                    group_id_hex.as_ref(),
                    announcer_leaf_index,
                    gossip_version,
                )?;
                return Ok(PushRepairClaimOutcome::GroupNotMember);
            }

            let previous_replied_at_ms = if existing_claim_at_ms.is_none() {
                let existing_replied_at_ms: Option<i64> = conn
                    .query_row_cached(
                        "SELECT replied_at_ms
                         FROM group_push_repair_replies
                         WHERE group_id_hex = ?1
                           AND announcer_leaf_index = ?2
                           AND gossip_version = ?3",
                        params![
                            group_id_hex.as_ref(),
                            i64::from(announcer_leaf_index),
                            i64::from(gossip_version),
                        ],
                        |row| row.get(0),
                    )
                    .optional()
                    .storage()?;
                if let Some(replied_at_ms) = existing_replied_at_ms
                    && replied_at_ms > rate_limit_cutoff_ms
                {
                    delete_push_repair_ask_tx(
                        &conn,
                        group_id_hex.as_ref(),
                        announcer_leaf_index,
                        gossip_version,
                    )?;
                    return Ok(PushRepairClaimOutcome::RateLimited { replied_at_ms });
                }
                conn.execute_cached(
                    "INSERT INTO group_push_repair_replies (
                        group_id_hex, announcer_leaf_index, gossip_version, replied_at_ms
                     )
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(group_id_hex, announcer_leaf_index, gossip_version) DO UPDATE SET
                        replied_at_ms = MAX(group_push_repair_replies.replied_at_ms, excluded.replied_at_ms)",
                    params![
                        group_id_hex.as_ref(),
                        i64::from(announcer_leaf_index),
                        i64::from(gossip_version),
                        claim_at_ms,
                    ],
                )
                .storage()?;
                existing_replied_at_ms
            } else {
                None
            };

            if let (Some(ask), Some(source_epoch)) = (remaining_ask, remaining_source_epoch) {
                upsert_push_repair_ask_tx(
                    &conn,
                    group_id_hex.as_ref(),
                    announcer_leaf_index,
                    gossip_version,
                    ask,
                    source_epoch,
                )?;
            } else {
                delete_push_repair_ask_tx(
                    &conn,
                    group_id_hex.as_ref(),
                    announcer_leaf_index,
                    gossip_version,
                )?;
            }

            Ok(PushRepairClaimOutcome::Claimed {
                previous_replied_at_ms,
            })
        })
    }

    /// Compensate a pre-send [`Self::claim_push_repair_send_step`] claim when
    /// the claimed intent is confirmed not to have been published or accepted.
    ///
    /// - `restore_ask = Some(ask)` restores the ask to its pre-step state;
    ///   `None` deletes any remaining ask row (used on terminal group errors).
    /// - `restore_reply = Some(previous_ms)` restores the rate-limit row to
    ///   `previous_ms` (deleting it when `None`) when rolling back the first
    ///   step of a reply; `restore_reply = None` leaves
    ///   `group_push_repair_replies` untouched when rolling back a later step
    ///   of a multi-list reply after an earlier list already succeeded.
    pub fn restore_push_repair_after_send_failure(
        &self,
        group_id_hex: &str,
        announcer_leaf_index: u32,
        gossip_version: u8,
        restore_ask: Option<&StoredPushRepairAsk>,
        restore_reply: Option<Option<i64>>,
    ) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let restored_source_epoch = match restore_ask {
            Some(ask) => Some(u64_to_i64(ask.source_epoch)?),
            None => None,
        };
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            match restore_reply {
                Some(Some(previous_ms)) => {
                    conn.execute_cached(
                        "UPDATE group_push_repair_replies
                         SET replied_at_ms = ?4
                         WHERE group_id_hex = ?1
                           AND announcer_leaf_index = ?2
                           AND gossip_version = ?3",
                        params![
                            group_id_hex.as_ref(),
                            i64::from(announcer_leaf_index),
                            i64::from(gossip_version),
                            previous_ms,
                        ],
                    )
                    .storage()?;
                }
                Some(None) => {
                    conn.execute_cached(
                        "DELETE FROM group_push_repair_replies
                         WHERE group_id_hex = ?1
                           AND announcer_leaf_index = ?2
                           AND gossip_version = ?3",
                        params![
                            group_id_hex.as_ref(),
                            i64::from(announcer_leaf_index),
                            i64::from(gossip_version),
                        ],
                    )
                    .storage()?;
                }
                None => {}
            }
            if let (Some(ask), Some(source_epoch)) = (restore_ask, restored_source_epoch) {
                upsert_push_repair_ask_tx(
                    &conn,
                    group_id_hex.as_ref(),
                    ask.announcer_leaf_index,
                    ask.gossip_version,
                    ask,
                    source_epoch,
                )?;
            } else {
                delete_push_repair_ask_tx(
                    &conn,
                    group_id_hex.as_ref(),
                    announcer_leaf_index,
                    gossip_version,
                )?;
            }
            Ok(())
        })
    }

    /// Delete persisted push repair asks and reply timestamps for departed
    /// leaves in `group_id_hex`.
    pub fn delete_push_repair_state_for_leaves(
        &self,
        group_id_hex: &str,
        leaves: &[u32],
    ) -> StorageResult<()> {
        if leaves.is_empty() {
            return Ok(());
        }
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            for leaf in leaves {
                conn.execute_cached(
                    "DELETE FROM group_push_repair_asks
                     WHERE group_id_hex = ?1 AND announcer_leaf_index = ?2",
                    params![group_id_hex.as_ref(), i64::from(*leaf)],
                )
                .storage()?;
                conn.execute_cached(
                    "DELETE FROM group_push_repair_replies
                     WHERE group_id_hex = ?1 AND announcer_leaf_index = ?2",
                    params![group_id_hex.as_ref(), i64::from(*leaf)],
                )
                .storage()?;
            }
            Ok(())
        })
    }

    /// Delete expired push repair rate-limit timestamps strictly older than
    /// `cutoff_ms`.
    pub fn prune_push_repair_replies_before(&self, cutoff_ms: i64) -> StorageResult<usize> {
        self.lock()?
            .execute_cached(
                "DELETE FROM group_push_repair_replies WHERE replied_at_ms <= ?1",
                params![cutoff_ms],
            )
            .storage()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn clear_all_push_repair_state(&self) -> StorageResult<()> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            conn.execute_cached("DELETE FROM group_push_repair_asks", [])
                .storage()?;
            conn.execute_cached("DELETE FROM group_push_repair_replies", [])
                .storage()?;
            Ok(())
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn age_push_repair_replies_by(&self, delta_ms: i64) -> StorageResult<()> {
        self.lock()?
            .execute_cached(
                "UPDATE group_push_repair_replies
                 SET replied_at_ms = CASE
                     WHEN replied_at_ms < ?2 + ?1 THEN ?2
                     ELSE replied_at_ms - ?1
                 END",
                params![delta_ms, i64::MIN],
            )
            .storage()?;
        Ok(())
    }

    fn upsert_group_push_gossip_state(
        &self,
        sql: &str,
        group_id_hex: &str,
        value: i64,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        Ok(self
            .lock()?
            .execute_cached(sql, params![group_id_hex.as_ref(), value])
            .storage()?
            > 0)
    }
}

fn group_push_gossip_state_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<AccountGroupPushGossipState> {
    let snapshot_owed_after_epoch: Option<i64> = row.get(3)?;
    let join_window_jitter_draw: Option<i64> = row.get(7)?;
    let announce_retry_count: i64 = row.get(8)?;
    Ok(AccountGroupPushGossipState {
        group_id_hex: row.get(0)?,
        joining_since_ms: row.get(4)?,
        joined_at_ms: row.get(1)?,
        join_window_counted_ms: row.get(5)?,
        announce_owed_at_ms: row.get(6)?,
        last_announced_at_ms: row.get(2)?,
        snapshot_owed_after_epoch: snapshot_owed_after_epoch
            .map(|epoch| {
                u64::try_from(epoch).map_err(|err| {
                    rusqlite::Error::FromSqlConversionFailure(3, Type::Integer, Box::new(err))
                })
            })
            .transpose()?,
        join_window_jitter_draw: join_window_jitter_draw.map(i64::cast_unsigned),
        announce_retry_count: i64_to_u32(announce_retry_count, 8)?,
        announce_retry_after_ms: row.get(9)?,
    })
}

fn upsert_push_repair_ask_tx(
    conn: &Connection,
    group_id_hex: &str,
    announcer_leaf_index: u32,
    gossip_version: u8,
    ask: &StoredPushRepairAsk,
    source_epoch: i64,
) -> StorageResult<usize> {
    conn.execute_cached(
        "INSERT INTO group_push_repair_asks (
            group_id_hex, announcer_leaf_index, gossip_version, rank, source_epoch,
            have_prefixes, covered_json, decided_due_at_ms, decided_lacking_json,
            created_at_ms, claimed_at_ms
         )
         SELECT group_id_hex, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11
         FROM account_groups
         WHERE group_id_hex = ?1 AND self_membership = 'member' AND reinitialized = 0
         ON CONFLICT(group_id_hex, announcer_leaf_index, gossip_version) DO UPDATE SET
            rank = excluded.rank,
            source_epoch = excluded.source_epoch,
            have_prefixes = excluded.have_prefixes,
            covered_json = excluded.covered_json,
            decided_due_at_ms = excluded.decided_due_at_ms,
            decided_lacking_json = excluded.decided_lacking_json,
            created_at_ms = excluded.created_at_ms,
            claimed_at_ms = excluded.claimed_at_ms",
        params![
            group_id_hex,
            i64::from(announcer_leaf_index),
            i64::from(gossip_version),
            i64::from(ask.rank),
            source_epoch,
            ask.have_prefixes.as_slice(),
            ask.covered_json.as_str(),
            ask.decided_due_at_ms,
            ask.decided_lacking_json.as_deref(),
            ask.created_at_ms,
            ask.claimed_at_ms,
        ],
    )
    .storage()
}

fn delete_push_repair_ask_tx(
    conn: &Connection,
    group_id_hex: &str,
    announcer_leaf_index: u32,
    gossip_version: u8,
) -> StorageResult<usize> {
    conn.execute_cached(
        "DELETE FROM group_push_repair_asks
         WHERE group_id_hex = ?1
           AND announcer_leaf_index = ?2
           AND gossip_version = ?3",
        params![
            group_id_hex,
            i64::from(announcer_leaf_index),
            i64::from(gossip_version),
        ],
    )
    .storage()
}

fn push_repair_ask_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredPushRepairAsk> {
    let announcer_leaf_index: i64 = row.get(1)?;
    let gossip_version: i64 = row.get(2)?;
    let rank: i64 = row.get(3)?;
    let source_epoch: i64 = row.get(4)?;
    Ok(StoredPushRepairAsk {
        group_id_hex: row.get(0)?,
        announcer_leaf_index: i64_to_u32(announcer_leaf_index, 1)?,
        gossip_version: u8::try_from(gossip_version).map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(2, Type::Integer, Box::new(err))
        })?,
        rank: i64_to_u32(rank, 3)?,
        source_epoch: u64::try_from(source_epoch).map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(4, Type::Integer, Box::new(err))
        })?,
        have_prefixes: row.get(5)?,
        covered_json: row.get(6)?,
        decided_due_at_ms: row.get(7)?,
        decided_lacking_json: row.get(8)?,
        created_at_ms: row.get(9)?,
        claimed_at_ms: row.get(10)?,
    })
}

fn push_repair_reply_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredPushRepairReply> {
    let announcer_leaf_index: i64 = row.get(1)?;
    let gossip_version: i64 = row.get(2)?;
    Ok(StoredPushRepairReply {
        group_id_hex: row.get(0)?,
        announcer_leaf_index: i64_to_u32(announcer_leaf_index, 1)?,
        gossip_version: u8::try_from(gossip_version).map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(2, Type::Integer, Box::new(err))
        })?,
        replied_at_ms: row.get(3)?,
    })
}
