//! Per-member last-writer-wins state (mdk#3892). Each member owns the
//! `(key -> value)` slots under its own account id, written through internal
//! app-message kind 491. The caller supplies the authenticated sender; nothing
//! here trusts message content for identity.
use crate::base::connection::canonical_group_id_hex;
use crate::{SqliteAppStorage, SqliteResultExt, i64_to_u64, u64_to_i64};
use cgka_traits::storage::StorageResult;
use rusqlite::{OptionalExtension, params};

/// SQL that is true when the member `$member` may show a title in the chat
/// whose lineage head is `$group` (both SQL hex expressions): the head has no
/// committed roster yet, so its membership is unknown, or the roster holds
/// the member. A known empty roster admits no one.
macro_rules! on_committed_roster_sql {
    ($group:literal, $member:literal) => {
        concat!(
            "(NOT EXISTS (SELECT 1 FROM cgka_committed_rosters AS known
                           WHERE known.group_id = unhex(",
            $group,
            "))
              OR EXISTS (SELECT 1 FROM cgka_committed_roster_members AS roster
                          WHERE roster.group_id = unhex(",
            $group,
            ")
                            AND roster.member_id = unhex(",
            $member,
            ")))"
        )
    };
}
pub(crate) use on_committed_roster_sql;

/// SQL for the most recently changed non-null `session_title` among a group's
/// members as a `json_array(title, member_id_hex)`, walking the group's index
/// newest first. Members are ranked by when this device applied their write
/// (`changed_at`), so a sender's own `updated_at` orders only its own slot and
/// a far-future stamp cannot keep one member's title on top. Blocked members
/// are skipped, and so are members outside the group's committed roster when
/// it has one: a departed member's title is hidden at once but kept, since
/// a removal that loses convergence restores the member. `$group` is the SQL
/// expression for the group id.
macro_rules! session_title_sql {
    ($group:literal) => {
        concat!(
            "(SELECT json_array(state.value, state.member_id_hex)
               FROM group_member_state AS state
              WHERE state.group_id_hex = ",
            $group,
            "
                AND state.key = 'session_title'
                AND state.value IS NOT NULL
                AND NOT EXISTS (SELECT 1 FROM user_blocks AS blocked
                                 WHERE blocked.public_key = state.member_id_hex)
                AND ",
            $crate::app::member_state::on_committed_roster_sql!($group, "state.member_id_hex"),
            "
              ORDER BY state.changed_at DESC, state.member_id_hex
              LIMIT 1)"
        )
    };
}
pub(crate) use session_title_sql;

/// The session title of a ReInit lineage: `chain` lists the group first, then
/// its predecessors, nearest first. A group shows its own title; one without
/// takes the nearest predecessor's. A member's slot in a nearer group, a
/// cleared one included, shadows that member's slot in a farther one. The
/// ranking inside a group is [`session_title_sql`]'s, and only members of the
/// group's own committed roster count, in every predecessor too.
pub(crate) fn lineage_session_title_tx(
    conn: &rusqlite::Connection,
    chain: &[String],
) -> StorageResult<Option<crate::ChatSessionTitle>> {
    let Some(head) = chain.first() else {
        return Ok(None);
    };
    let mut shadowed = std::collections::HashSet::new();
    for group in chain {
        let slots = conn
            .prepare_cached(concat!(
                "SELECT state.member_id_hex, state.value,
                        EXISTS (SELECT 1 FROM user_blocks AS blocked
                                 WHERE blocked.public_key = state.member_id_hex)
                   FROM group_member_state AS state
                  WHERE state.group_id_hex = ?1 AND state.key = 'session_title'
                    AND ",
                on_committed_roster_sql!("?2", "state.member_id_hex"),
                "
                  ORDER BY state.changed_at DESC, state.member_id_hex",
            ))
            .storage()?
            .query_map(params![group, head], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, bool>(2)?,
                ))
            })
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        if let Some((member_id_hex, Some(title), _)) = slots
            .iter()
            .find(|(member, value, blocked)| {
                !shadowed.contains(member) && value.is_some() && !blocked
            })
            .cloned()
        {
            return Ok(Some(crate::ChatSessionTitle {
                title,
                member_id_hex,
            }));
        }
        shadowed.extend(slots.into_iter().map(|(member, ..)| member));
    }
    Ok(None)
}

/// One stored slot. `value: None` is a tombstone left by a clear.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberStateEntry {
    pub member_id_hex: String,
    pub key: String,
    pub value: Option<String>,
    pub updated_at: u64,
}

/// What [`SqliteAppStorage::apply_member_state`] did with a write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberStateApply {
    /// The slot changed.
    Applied,
    /// The slot already holds a newer write, or an equal one that wins the tie.
    Superseded,
}

/// Applied writes kept per `(group, member, key)` beyond the one that wins.
/// The engine can withdraw a delivered write when its branch loses; the
/// survivors kept here let the slot fall back to the best remaining write.
/// A write older than this window cannot be restored.
const HISTORY_KEPT: i64 = 8;
/// Own writes awaiting publication held per group: the engine's bound on a
/// group's queued sends. A hold past it is refused, never made room for, as
/// any held write's send may still publish and need its payload to settle.
const PENDING_KEPT: i64 = 256;

/// The best surviving write of a slot: newest stamp, then a value over a
/// clear, then the larger value, then the one applied first.
const BEST_WRITE_ORDER: &str = "updated_at DESC, value DESC, changed_at ASC";

/// Recompute a slot from its retained writes. Returns whether the slot's
/// visible content (value, stamp or ordinal) changed.
fn refresh_slot(
    conn: &rusqlite::Connection,
    group: &str,
    member: &str,
    key: &str,
) -> StorageResult<bool> {
    let best = conn
        .query_row(
            &format!(
                "SELECT value, updated_at, changed_at FROM group_member_state_writes
                  WHERE group_id_hex = ?1 AND member_id_hex = ?2 AND key = ?3
                  ORDER BY {BEST_WRITE_ORDER} LIMIT 1"
            ),
            params![group, member, key],
            |row| {
                Ok((
                    row.get::<_, Option<String>>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()
        .storage()?;
    let Some((value, updated_at, changed_at)) = best else {
        return Ok(conn
            .execute(
                "DELETE FROM group_member_state
                  WHERE group_id_hex = ?1 AND member_id_hex = ?2 AND key = ?3",
                params![group, member, key],
            )
            .storage()?
            > 0);
    };
    Ok(conn
        .execute(
            "INSERT INTO group_member_state(
                group_id_hex, member_id_hex, key, value, updated_at, changed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(group_id_hex, member_id_hex, key) DO UPDATE SET
                value = excluded.value,
                updated_at = excluded.updated_at,
                changed_at = excluded.changed_at
             WHERE value IS NOT excluded.value
                OR updated_at != excluded.updated_at
                OR changed_at != excluded.changed_at",
            params![group, member, key, value, updated_at, changed_at],
        )
        .storage()?
        > 0)
}

/// Record one write under its source message and refresh the slot.
fn apply_write(
    conn: &rusqlite::Connection,
    group: &str,
    member: &str,
    key: &str,
    source_message_id_hex: &str,
    value: Option<&str>,
    updated_at: i64,
) -> StorageResult<MemberStateApply> {
    let recorded = conn
        .execute(
            "INSERT OR IGNORE INTO group_member_state_writes(
                group_id_hex, source_message_id_hex, member_id_hex, key, value,
                updated_at, changed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6,
                    (SELECT COALESCE(MAX(changed_at), 0) + 1 FROM group_member_state_writes
                      WHERE group_id_hex = ?1 AND key = ?4))",
            params![group, source_message_id_hex, member, key, value, updated_at],
        )
        .storage()?;
    if recorded == 0 {
        return Ok(MemberStateApply::Superseded);
    }
    let applied = refresh_slot(conn, group, member, key)?;
    conn.execute(
        "DELETE FROM group_member_state_writes
          WHERE group_id_hex = ?1 AND member_id_hex = ?2 AND key = ?3
            AND changed_at NOT IN (
                SELECT changed_at FROM group_member_state_writes
                 WHERE group_id_hex = ?1 AND member_id_hex = ?2 AND key = ?3
                 ORDER BY changed_at DESC LIMIT ?4)
            AND changed_at != (SELECT changed_at FROM group_member_state
                                WHERE group_id_hex = ?1 AND member_id_hex = ?2 AND key = ?3)",
        params![group, member, key, HISTORY_KEPT],
    )
    .storage()?;
    Ok(if applied {
        MemberStateApply::Applied
    } else {
        MemberStateApply::Superseded
    })
}

impl SqliteAppStorage {
    /// Apply one member's write, delivered as `source_message_id_hex`, to its
    /// own slot. Newer `updated_at` wins; on equal times a value beats a clear
    /// and the larger value bytes win, so every device converges whatever the
    /// arrival order or its own clock. The write is retained under its source
    /// so [`Self::retract_member_state_source`] can withdraw it. An applied
    /// write takes the next `changed_at` ordinal for its group and key, which
    /// ranks members' titles by application order on this device independent
    /// of any clock; it never decides whether a write applies. A source seen
    /// before changes nothing.
    /// The group need not be stored yet: a write can share a batch with the
    /// Welcome that adds this device.
    pub fn apply_member_state(
        &self,
        group: &str,
        member_id_hex: &str,
        key: &str,
        source_message_id_hex: &str,
        value: Option<&str>,
        updated_at: u64,
    ) -> StorageResult<MemberStateApply> {
        let group = canonical_group_id_hex(group);
        let updated_at = u64_to_i64(updated_at)?;
        let mut conn = self.lock()?;
        let tx = conn.savepoint().storage()?;
        let applied = apply_write(
            &tx,
            group.as_ref(),
            member_id_hex,
            key,
            source_message_id_hex,
            value,
            updated_at,
        )?;
        tx.commit().storage()?;
        Ok(applied)
    }

    /// Withdraw the write delivered as `source_message_id_hex` (its branch
    /// lost) and restore the member's best surviving write. Returns whether
    /// the slot changed.
    pub fn retract_member_state_source(
        &self,
        group: &str,
        source_message_id_hex: &str,
    ) -> StorageResult<bool> {
        let group = canonical_group_id_hex(group);
        let mut conn = self.lock()?;
        let tx = conn.savepoint().storage()?;
        let slot = tx
            .query_row(
                "SELECT member_id_hex, key FROM group_member_state_writes
                  WHERE group_id_hex = ?1 AND source_message_id_hex = ?2",
                params![group.as_ref(), source_message_id_hex],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()
            .storage()?;
        let Some((member, key)) = slot else {
            return Ok(false);
        };
        tx.execute(
            "DELETE FROM group_member_state_writes
              WHERE group_id_hex = ?1 AND source_message_id_hex = ?2",
            params![group.as_ref(), source_message_id_hex],
        )
        .storage()?;
        let changed = refresh_slot(&tx, group.as_ref(), &member, &key)?;
        tx.commit().storage()?;
        Ok(changed)
    }

    /// Applied writes whose delivered message the engine has durably
    /// invalidated (its branch lost, or it fell out of the retained window),
    /// as `(group, source message)`. The engine announces each invalidation
    /// once, from memory, so a stop between its commit and
    /// [`Self::retract_member_state_source`] leaves the write standing; this
    /// finds it again.
    pub fn member_state_invalidated_sources(&self) -> StorageResult<Vec<(String, String)>> {
        let invalidated = crate::base::codec::message_state_to_i64(
            cgka_traits::message::MessageState::EpochInvalidated,
        );
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT writes.group_id_hex, writes.source_message_id_hex
                   FROM group_member_state_writes AS writes
                   JOIN cgka_messages
                     ON cgka_messages.id = unhex(writes.source_message_id_hex)
                  WHERE cgka_messages.state = ?1
                  ORDER BY writes.group_id_hex, writes.source_message_id_hex",
            )
            .storage()?;
        stmt.query_map(params![invalidated], |row| Ok((row.get(0)?, row.get(1)?)))
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()
    }

    /// Hold this account's own write until its publication settles. The slot
    /// is untouched; [`Self::settle_member_state_pending`] applies it. False,
    /// holding nothing, when the group already holds as many writes as it
    /// can queue sends.
    pub fn queue_member_state(
        &self,
        group: &str,
        app_event_id: &str,
        member_id_hex: &str,
        key: &str,
        value: Option<&str>,
        updated_at: u64,
    ) -> StorageResult<bool> {
        let group = canonical_group_id_hex(group);
        let updated_at = u64_to_i64(updated_at)?;
        let mut conn = self.lock()?;
        let tx = conn.savepoint().storage()?;
        let held: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM group_member_state_pending
                  WHERE group_id_hex = ?1 AND app_event_id <> ?2",
                params![group.as_ref(), app_event_id],
                |row| row.get(0),
            )
            .storage()?;
        if held >= PENDING_KEPT {
            return Ok(false);
        }
        tx.execute(
            "INSERT OR IGNORE INTO group_member_state_pending(
                group_id_hex, app_event_id, member_id_hex, key, value, updated_at, queued_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6,
                    (SELECT COALESCE(MAX(queued_at), 0) + 1 FROM group_member_state_pending
                      WHERE group_id_hex = ?1))",
            params![
                group.as_ref(),
                app_event_id,
                member_id_hex,
                key,
                value,
                updated_at
            ],
        )
        .storage()?;
        tx.commit().storage()?;
        Ok(true)
    }

    /// Drop every write the group holds. Only for a caller that knows none of
    /// their sends can still publish. Returns how many were held.
    pub fn retire_member_state_pending(&self, group: &str) -> StorageResult<usize> {
        let group = canonical_group_id_hex(group);
        self.lock()?
            .execute(
                "DELETE FROM group_member_state_pending WHERE group_id_hex = ?1",
                params![group.as_ref()],
            )
            .storage()
    }

    /// Drop a pending write that will never publish. Returns whether one was
    /// held.
    pub fn discard_member_state_pending(
        &self,
        group: &str,
        app_event_id: &str,
    ) -> StorageResult<bool> {
        let group = canonical_group_id_hex(group);
        Ok(self
            .lock()?
            .execute(
                "DELETE FROM group_member_state_pending
                  WHERE group_id_hex = ?1 AND app_event_id = ?2",
                params![group.as_ref(), app_event_id],
            )
            .storage()?
            > 0)
    }

    /// Apply the pending write `app_event_id` now that it published as
    /// `source_message_id_hex`, and drop it. `None` when no write is pending
    /// under that id, as for every ordinary send.
    pub fn settle_member_state_pending(
        &self,
        group: &str,
        app_event_id: &str,
        source_message_id_hex: &str,
    ) -> StorageResult<Option<MemberStateApply>> {
        let group = canonical_group_id_hex(group);
        let mut conn = self.lock()?;
        let tx = conn.savepoint().storage()?;
        let pending = tx
            .query_row(
                "SELECT member_id_hex, key, value, updated_at
                   FROM group_member_state_pending
                  WHERE group_id_hex = ?1 AND app_event_id = ?2",
                params![group.as_ref(), app_event_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()
            .storage()?;
        let Some((member, key, value, updated_at)) = pending else {
            return Ok(None);
        };
        let applied = apply_write(
            &tx,
            group.as_ref(),
            &member,
            &key,
            source_message_id_hex,
            value.as_deref(),
            updated_at,
        )?;
        tx.execute(
            "DELETE FROM group_member_state_pending
              WHERE group_id_hex = ?1 AND app_event_id = ?2",
            params![group.as_ref(), app_event_id],
        )
        .storage()?;
        tx.commit().storage()?;
        Ok(Some(applied))
    }

    /// The timestamp for this member's next write to a slot: the clock, but
    /// always past what the slot and the member's pending writes hold so its
    /// own write supersedes them.
    pub fn next_member_state_updated_at(
        &self,
        group: &str,
        member_id_hex: &str,
        key: &str,
        now_secs: u64,
    ) -> StorageResult<u64> {
        let stored = self
            .member_state(group, member_id_hex, key)?
            .map_or(0, |entry| entry.updated_at.saturating_add(1));
        let group = canonical_group_id_hex(group);
        let pending = self
            .connection
            .with_read_only(|conn| {
                conn.query_row(
                    "SELECT MAX(updated_at) FROM group_member_state_pending
                      WHERE group_id_hex = ?1 AND member_id_hex = ?2 AND key = ?3",
                    params![group.as_ref(), member_id_hex, key],
                    |row| row.get::<_, Option<i64>>(0),
                )
                .storage()
            })?
            .map_or(Ok(0), |stamp| {
                i64_to_u64(stamp).map(|s| s.saturating_add(1))
            })?;
        Ok(now_secs.max(stored).max(pending))
    }

    /// One slot, read on the WAL read connection. A cleared slot reads as a
    /// tombstone entry with `value: None`.
    pub fn member_state(
        &self,
        group: &str,
        member_id_hex: &str,
        key: &str,
    ) -> StorageResult<Option<MemberStateEntry>> {
        let group = canonical_group_id_hex(group);
        self.connection
            .with_read_only(|conn| {
                conn.query_row(
                    "SELECT value, updated_at FROM group_member_state
                 WHERE group_id_hex = ?1 AND member_id_hex = ?2 AND key = ?3",
                    params![group.as_ref(), member_id_hex, key],
                    |row| Ok((row.get::<_, Option<String>>(0)?, row.get::<_, i64>(1)?)),
                )
                .optional()
                .storage()
            })?
            .map(|(value, updated_at)| {
                Ok(MemberStateEntry {
                    member_id_hex: member_id_hex.to_owned(),
                    key: key.to_owned(),
                    value,
                    updated_at: i64_to_u64(updated_at)?,
                })
            })
            .transpose()
    }

    /// The session title `member_id_hex` shows in the chat `group` belongs
    /// to, the way a title write to `group` lands: resolved to its ReInit
    /// lineage head, then the member's nearest slot from the head back. A
    /// cleared slot stops the walk, so a clear sent through an old chat id
    /// reads back as cleared through that id too. A member outside the head's
    /// committed roster shows none, as in the chat list, though its slots are
    /// kept.
    pub fn member_session_title(
        &self,
        group: &str,
        member_id_hex: &str,
    ) -> StorageResult<Option<String>> {
        let group = canonical_group_id_hex(group);
        self.connection.with_deferred_read_only(|conn| {
            let head =
                crate::app::reinit_lineage::resolve_reinit_head_hex_tx(conn, group.as_ref())?;
            let on_roster = conn
                .prepare_cached(concat!("SELECT ", on_committed_roster_sql!("?1", "?2")))
                .storage()?
                .query_row(params![head, member_id_hex], |row| row.get::<_, bool>(0))
                .storage()?;
            if !on_roster {
                return Ok(None);
            }
            let mut chain =
                crate::app::reinit_lineage::reinit_predecessors_up_to_hex_tx(conn, &head)?;
            chain.reverse();
            for group in &chain {
                let slot = conn
                    .prepare_cached(
                        "SELECT value FROM group_member_state
                          WHERE group_id_hex = ?1 AND member_id_hex = ?2
                            AND key = 'session_title'",
                    )
                    .storage()?
                    .query_row(params![group, member_id_hex], |row| {
                        row.get::<_, Option<String>>(0)
                    })
                    .optional()
                    .storage()?;
                if let Some(value) = slot {
                    return Ok(value);
                }
            }
            Ok(None)
        })
    }

    /// The group's session title: the most recently applied non-null
    /// `session_title` among its members' slots, falling back along ReInit
    /// continuity to the nearest predecessor that has one.
    pub fn session_title(&self, group: &str) -> StorageResult<Option<crate::ChatSessionTitle>> {
        let group = canonical_group_id_hex(group);
        self.connection.with_read_only(|conn| {
            let mut chain =
                crate::app::reinit_lineage::reinit_predecessors_up_to_hex_tx(conn, group.as_ref())?;
            chain.reverse();
            lineage_session_title_tx(conn, &chain)
        })
    }

    /// Drop the slots, retained writes and pending writes of groups this
    /// account does not store, written by a Welcome batch whose group was never
    /// checkpointed.
    pub fn delete_member_state_for_unstored_groups(&self) -> StorageResult<usize> {
        let conn = self.lock()?;
        let mut deleted = 0;
        for table in MEMBER_STATE_TABLES {
            let count = conn
                .execute(
                    &format!(
                        "DELETE FROM {table} WHERE group_id_hex NOT IN
                            (SELECT group_id_hex FROM account_groups)"
                    ),
                    [],
                )
                .storage()?;
            if table == "group_member_state" {
                deleted += count;
            }
        }
        Ok(deleted)
    }
}

const MEMBER_STATE_TABLES: [&str; 3] = [
    "group_member_state",
    "group_member_state_writes",
    "group_member_state_pending",
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqliteAccountStorage;

    const NOW: u64 = 1_000;

    fn store() -> SqliteAppStorage {
        let account = SqliteAccountStorage::in_memory().unwrap();
        let store = account.app_storage();
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO account_groups(group_id_hex, endpoint, updated_at) VALUES ('aa', '', 0)",
                [],
            )
            .unwrap();
        store
    }

    fn source() -> String {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        format!(
            "src{}",
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        )
    }

    fn put(
        store: &SqliteAppStorage,
        member: &str,
        value: Option<&str>,
        at: u64,
    ) -> MemberStateApply {
        put_from(store, member, value, at, &source())
    }

    fn put_from(
        store: &SqliteAppStorage,
        member: &str,
        value: Option<&str>,
        at: u64,
        source: &str,
    ) -> MemberStateApply {
        store
            .apply_member_state("aa", member, "session_title", source, value, at)
            .unwrap()
    }

    /// Record `members` as the group's committed roster, as the engine does
    /// when it merges membership.
    fn seat(store: &SqliteAppStorage, group: &str, members: &[&str]) {
        let conn = store.lock().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO cgka_groups(id, epoch, record) VALUES (unhex(?1), 0, x'')",
            [group],
        )
        .unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO cgka_committed_rosters(group_id, revision)
             VALUES (unhex(?1), 1)",
            [group],
        )
        .unwrap();
        conn.execute(
            "DELETE FROM cgka_committed_roster_members WHERE group_id = unhex(?1)",
            [group],
        )
        .unwrap();
        for member in members {
            conn.execute(
                "INSERT INTO cgka_committed_roster_members(group_id, member_id)
                 VALUES (unhex(?1), unhex(?2))",
                [group, member],
            )
            .unwrap();
        }
    }

    fn value(store: &SqliteAppStorage, member: &str) -> Option<String> {
        store
            .member_state("aa", member, "session_title")
            .unwrap()
            .and_then(|entry| entry.value)
    }

    #[test]
    fn newer_write_wins_and_older_is_superseded() {
        let store = store();
        assert_eq!(put(&store, "m1", Some("a"), 10), MemberStateApply::Applied);
        assert_eq!(put(&store, "m1", Some("b"), 20), MemberStateApply::Applied);
        assert_eq!(
            put(&store, "m1", Some("c"), 15),
            MemberStateApply::Superseded
        );
        assert_eq!(value(&store, "m1").as_deref(), Some("b"));
    }

    #[test]
    fn equal_times_converge_in_either_order() {
        for order in [["a", "b"], ["b", "a"]] {
            let store = store();
            for v in order {
                put(&store, "m1", Some(v), 10);
            }
            assert_eq!(value(&store, "m1").as_deref(), Some("b"));
        }
        // A value beats a clear at the same time, whichever arrives first.
        for clear_first in [true, false] {
            let store = store();
            if clear_first {
                put(&store, "m1", None, 10);
                put(&store, "m1", Some("a"), 10);
            } else {
                put(&store, "m1", Some("a"), 10);
                put(&store, "m1", None, 10);
            }
            assert_eq!(value(&store, "m1").as_deref(), Some("a"));
        }
    }

    #[test]
    fn clear_is_a_tombstone_an_older_write_cannot_undo() {
        let store = store();
        put(&store, "m1", Some("a"), 10);
        assert_eq!(put(&store, "m1", None, 20), MemberStateApply::Applied);
        assert_eq!(
            put(&store, "m1", Some("late"), 15),
            MemberStateApply::Superseded
        );
        assert_eq!(value(&store, "m1"), None);
        assert_eq!(
            store
                .member_state("aa", "m1", "session_title")
                .unwrap()
                .unwrap()
                .updated_at,
            20
        );
    }

    #[test]
    fn a_far_future_write_applies_and_the_writers_next_write_passes_it() {
        // Admission never depends on the receiver's clock, so every device
        // keeps the same write; the writer's own next stamp supersedes it.
        let store = store();
        let far = NOW + 1_000_000;
        assert_eq!(
            put(&store, "m1", Some("skewed"), far),
            MemberStateApply::Applied
        );
        let next = store
            .next_member_state_updated_at("aa", "m1", "session_title", NOW)
            .unwrap();
        assert_eq!(next, far + 1);
        assert_eq!(put(&store, "m1", None, next), MemberStateApply::Applied);
        assert_eq!(value(&store, "m1"), None);
    }

    #[test]
    fn the_title_shown_is_the_one_applied_last_not_the_one_stamped_latest() {
        let store = store();
        let title = |store: &SqliteAppStorage| {
            store
                .session_title("aa")
                .unwrap()
                .map(|t| (t.title, t.member_id_hex))
        };
        store
            .apply_member_state(
                "aa",
                "m1",
                "session_title",
                "s1",
                Some("far"),
                NOW + 1_000_000,
            )
            .unwrap();
        store
            .apply_member_state("aa", "m2", "session_title", "s2", Some("later"), NOW)
            .unwrap();
        assert_eq!(title(&store), Some(("later".into(), "m2".into())));
        store
            .apply_member_state("aa", "m2", "session_title", "s3", None, NOW + 1)
            .unwrap();
        assert_eq!(title(&store), Some(("far".into(), "m1".into())));
    }

    #[test]
    fn titles_rank_by_application_order_even_with_equal_stamps() {
        // No clock is involved: the later application wins even when both
        // writes carry the same stamp and the earlier member id sorts first,
        // and a superseded write does not move a member up.
        let store = store();
        let shown = |store: &SqliteAppStorage| store.session_title("aa").unwrap().map(|t| t.title);
        put(&store, "m1", Some("first"), NOW);
        put(&store, "m2", Some("second"), NOW);
        assert_eq!(shown(&store).as_deref(), Some("second"));
        assert_eq!(
            put(&store, "m1", Some("old"), NOW - 1),
            MemberStateApply::Superseded
        );
        assert_eq!(shown(&store).as_deref(), Some("second"));
        put(&store, "m1", Some("third"), NOW + 1);
        assert_eq!(shown(&store).as_deref(), Some("third"));
    }

    #[test]
    fn next_timestamp_passes_the_stored_slot() {
        let store = store();
        assert_eq!(
            store
                .next_member_state_updated_at("aa", "m1", "session_title", 50)
                .unwrap(),
            50
        );
        put(&store, "m1", Some("a"), 60);
        assert_eq!(
            store
                .next_member_state_updated_at("aa", "m1", "session_title", 50)
                .unwrap(),
            61
        );
    }

    #[test]
    fn a_departed_members_title_is_hidden_but_kept_until_it_returns() {
        let store = store();
        let shown = |store: &SqliteAppStorage| {
            store
                .session_title("aa")
                .unwrap()
                .map(|t| (t.title, t.member_id_hex))
        };
        put(&store, "b1", Some("first"), 10);
        put(&store, "b2", Some("second"), 10);
        // Without a known roster every member counts.
        assert_eq!(shown(&store), Some(("second".into(), "b2".into())));
        seat(&store, "aa", &["b1"]);
        assert_eq!(shown(&store), Some(("first".into(), "b1".into())));
        assert_eq!(value(&store, "b2").as_deref(), Some("second"));
        assert_eq!(store.member_session_title("aa", "b2").unwrap(), None);
        // A removal that lost convergence restores the member, and its title.
        seat(&store, "aa", &["b1", "b2"]);
        assert_eq!(shown(&store), Some(("second".into(), "b2".into())));
        assert_eq!(
            store.member_session_title("aa", "b2").unwrap().as_deref(),
            Some("second")
        );
        // A known empty roster is not an unknown one: it admits no one.
        seat(&store, "aa", &[]);
        assert_eq!(shown(&store), None);
        assert_eq!(store.member_session_title("aa", "b1").unwrap(), None);
    }

    #[test]
    fn a_write_before_the_group_is_stored_is_kept_until_the_sweep() {
        // A Welcome batch can carry a write before its group is checkpointed.
        let store = store();
        assert_eq!(
            store
                .apply_member_state("bb", "m1", "session_title", "sb", Some("v"), 10)
                .unwrap(),
            MemberStateApply::Applied
        );
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO account_groups(group_id_hex, endpoint, updated_at) VALUES ('bb', '', 0)",
                [],
            )
            .unwrap();
        put(&store, "m1", Some("a"), 10);
        assert_eq!(store.delete_member_state_for_unstored_groups().unwrap(), 0);
        store
            .apply_member_state("cc", "m1", "session_title", "sc", Some("v"), 10)
            .unwrap();
        assert_eq!(store.delete_member_state_for_unstored_groups().unwrap(), 1);
        assert!(
            store
                .member_state("bb", "m1", "session_title")
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn the_next_ordinal_is_an_index_lookup() {
        let store = store();
        let conn = store.lock().unwrap();
        let plan = conn
            .prepare(
                "EXPLAIN QUERY PLAN SELECT COALESCE(MAX(changed_at), 0) + 1
                   FROM group_member_state_writes WHERE group_id_hex = ?1 AND key = ?2",
            )
            .unwrap()
            .query_map(["aa", "session_title"], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
            .join("\n");
        assert!(
            plan.contains("group_member_state_writes_ordinal_idx"),
            "plan: {plan}"
        );
    }

    #[test]
    fn deleting_the_group_row_drops_its_slots() {
        let store = store();
        put(&store, "m1", Some("a"), 10);
        store
            .queue_member_state("aa", "evt", "m1", "session_title", Some("b"), 20)
            .unwrap();
        store
            .lock()
            .unwrap()
            .execute("DELETE FROM account_groups WHERE group_id_hex = 'aa'", [])
            .unwrap();
        assert_eq!(value(&store, "m1"), None);
        for table in MEMBER_STATE_TABLES {
            let rows: i64 = store
                .lock()
                .unwrap()
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(rows, 0, "{table}");
        }
    }

    fn shown(store: &SqliteAppStorage) -> Option<(String, String)> {
        store
            .session_title("aa")
            .unwrap()
            .map(|t| (t.title, t.member_id_hex))
    }

    #[test]
    fn a_withdrawn_write_restores_the_members_best_surviving_write() {
        let store = store();
        put_from(&store, "m1", Some("valid"), 10, "s-valid");
        // A newer write from a branch that later loses displaces it.
        assert_eq!(
            put_from(&store, "m1", Some("losing"), 20, "s-losing"),
            MemberStateApply::Applied
        );
        assert_eq!(value(&store, "m1").as_deref(), Some("losing"));
        assert!(store.retract_member_state_source("aa", "s-losing").unwrap());
        assert_eq!(value(&store, "m1").as_deref(), Some("valid"));
        // Withdrawing a write the slot never showed changes nothing, and a
        // source nobody wrote is not an error.
        put_from(&store, "m1", Some("older"), 5, "s-older");
        assert!(!store.retract_member_state_source("aa", "s-older").unwrap());
        assert!(!store.retract_member_state_source("aa", "unknown").unwrap());
        assert_eq!(value(&store, "m1").as_deref(), Some("valid"));
    }

    #[test]
    fn a_withdrawn_clear_restores_the_title_it_cleared() {
        let store = store();
        put_from(&store, "m1", Some("valid"), 10, "s-valid");
        put_from(&store, "m1", None, 20, "s-clear");
        assert_eq!(value(&store, "m1"), None);
        assert!(store.retract_member_state_source("aa", "s-clear").unwrap());
        assert_eq!(value(&store, "m1").as_deref(), Some("valid"));
    }

    #[test]
    fn a_withdrawn_first_write_leaves_no_slot() {
        let store = store();
        put_from(&store, "m1", Some("only"), 10, "s1");
        assert!(store.retract_member_state_source("aa", "s1").unwrap());
        assert!(
            store
                .member_state("aa", "m1", "session_title")
                .unwrap()
                .is_none()
        );
        let rows: i64 = store
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM group_member_state", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(rows, 0);
    }

    #[test]
    fn a_withdrawn_title_gives_the_chat_back_to_the_title_it_displaced() {
        let store = store();
        put_from(&store, "m1", Some("valid"), 10, "s-valid");
        put_from(&store, "m2", Some("losing"), 10, "s-losing");
        assert_eq!(shown(&store), Some(("losing".into(), "m2".into())));
        assert!(store.retract_member_state_source("aa", "s-losing").unwrap());
        assert_eq!(shown(&store), Some(("valid".into(), "m1".into())));
    }

    #[test]
    fn a_restored_write_keeps_its_place_in_the_application_order() {
        let store = store();
        put_from(&store, "m2", Some("early"), 10, "s-early");
        put_from(&store, "m1", Some("mid"), 10, "s-mid");
        put_from(&store, "m2", Some("late"), 20, "s-late");
        assert_eq!(shown(&store), Some(("late".into(), "m2".into())));
        // m2 falls back to the write it applied before m1's, so m1 stays on top.
        assert!(store.retract_member_state_source("aa", "s-late").unwrap());
        assert_eq!(shown(&store), Some(("mid".into(), "m1".into())));
    }

    #[test]
    fn retained_writes_are_bounded_per_member() {
        let store = store();
        for at in 1..=40 {
            put(&store, "m1", Some("v"), at);
        }
        let kept: i64 = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM group_member_state_writes",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(kept, HISTORY_KEPT);
        // The slot still holds the newest write.
        assert_eq!(
            store
                .member_state("aa", "m1", "session_title")
                .unwrap()
                .unwrap()
                .updated_at,
            40
        );
    }

    #[test]
    fn the_winner_is_kept_even_when_older_than_the_window() {
        let store = store();
        put_from(&store, "m1", Some("winner"), 1_000, "s-win");
        for at in 1..=20 {
            put(&store, "m1", Some("v"), at);
        }
        assert_eq!(value(&store, "m1").as_deref(), Some("winner"));
        assert!(store.retract_member_state_source("aa", "s-win").unwrap());
        assert_eq!(
            store
                .member_state("aa", "m1", "session_title")
                .unwrap()
                .unwrap()
                .updated_at,
            20
        );
    }

    #[test]
    fn a_redelivered_source_changes_nothing() {
        let store = store();
        put_from(&store, "m1", Some("a"), 10, "s1");
        assert_eq!(
            put_from(&store, "m1", Some("a"), 10, "s1"),
            MemberStateApply::Superseded
        );
    }

    #[test]
    fn only_the_session_title_key_is_stored() {
        let store = store();
        for table in MEMBER_STATE_TABLES {
            let sql = match table {
                "group_member_state" => {
                    "INSERT INTO group_member_state VALUES ('aa', 'm1', 'mood', 'v', 1, 1)"
                }
                "group_member_state_writes" => {
                    "INSERT INTO group_member_state_writes VALUES ('aa', 's', 'm1', 'mood', 'v', 1, 1)"
                }
                _ => {
                    "INSERT INTO group_member_state_pending VALUES ('aa', 'e', 'm1', 'mood', 'v', 1, 1)"
                }
            };
            assert!(store.lock().unwrap().execute(sql, []).is_err(), "{table}");
        }
    }

    #[test]
    fn a_pending_write_leaves_the_slot_until_it_settles() {
        let store = store();
        put_from(&store, "m1", Some("old"), 10, "s-old");
        store
            .queue_member_state("aa", "evt", "m1", "session_title", None, 20)
            .unwrap();
        assert_eq!(value(&store, "m1").as_deref(), Some("old"));
        assert_eq!(
            store
                .next_member_state_updated_at("aa", "m1", "session_title", 5)
                .unwrap(),
            21
        );
        assert_eq!(
            store
                .settle_member_state_pending("aa", "evt", "s-clear")
                .unwrap(),
            Some(MemberStateApply::Applied)
        );
        assert_eq!(value(&store, "m1"), None);
        // Settling twice, or an id nothing is pending under, does nothing.
        assert_eq!(
            store
                .settle_member_state_pending("aa", "evt", "s-clear")
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .settle_member_state_pending("aa", "ordinary", "s-x")
                .unwrap(),
            None
        );
        // The settled write is withdrawable like any other.
        assert!(store.retract_member_state_source("aa", "s-clear").unwrap());
        assert_eq!(value(&store, "m1").as_deref(), Some("old"));
    }

    #[test]
    fn a_discarded_pending_write_never_applies() {
        let store = store();
        put_from(&store, "m1", Some("old"), 10, "s-old");
        store
            .queue_member_state("aa", "evt", "m1", "session_title", None, 20)
            .unwrap();
        assert!(store.discard_member_state_pending("aa", "evt").unwrap());
        assert!(!store.discard_member_state_pending("aa", "evt").unwrap());
        assert_eq!(
            store.settle_member_state_pending("aa", "evt", "s").unwrap(),
            None
        );
        assert_eq!(value(&store, "m1").as_deref(), Some("old"));
    }

    #[test]
    fn writes_whose_message_the_engine_invalidated_are_found_again() {
        use cgka_traits::message::MessageState;
        use cgka_traits::storage::MessageStorage as _;
        let account = SqliteAccountStorage::in_memory().unwrap();
        let store = account.app_storage();
        let group_id = crate::base::test_support::gid(1);
        account
            .put_group(&crate::base::test_support::sample_group(
                group_id.clone(),
                1,
                1,
            ))
            .unwrap();
        let group = hex::encode(group_id.as_slice());
        for (member, source, state) in [
            ("m1", "aa11", MessageState::Processed),
            ("m2", "bb22", MessageState::EpochInvalidated),
            ("m3", "cc33", MessageState::ConvergenceDeferred),
        ] {
            let id = cgka_traits::types::MessageId::new(hex::decode(source).unwrap());
            let mut record = crate::base::test_support::sample_message(id, group_id.clone(), 1);
            record.state = state;
            account.put_message(&record).unwrap();
            store
                .apply_member_state(&group, member, "session_title", source, Some(member), NOW)
                .unwrap();
        }
        // A write with no engine message, as for a source this device never
        // stored, is not reported.
        store
            .apply_member_state(&group, "m4", "session_title", "dd44", Some("m4"), NOW)
            .unwrap();
        assert_eq!(
            store.member_state_invalidated_sources().unwrap(),
            vec![(group.clone(), "bb22".to_owned())]
        );
        assert!(store.retract_member_state_source(&group, "bb22").unwrap());
        assert!(store.member_state_invalidated_sources().unwrap().is_empty());
    }

    #[test]
    fn a_full_group_refuses_a_hold_and_keeps_every_held_payload() {
        let store = store();
        let queue = |id: &str, at: u64| {
            store
                .queue_member_state("aa", id, "m1", "session_title", Some(id), at)
                .unwrap()
        };
        for n in 0..PENDING_KEPT as u64 {
            assert!(queue(&format!("evt{n}"), n + 1));
        }
        assert!(!queue("over", 1_000));
        // A repeated hold of a write already held is not a new one.
        assert!(queue("evt0", 1));
        // The oldest send can still publish, and still finds its payload.
        assert!(
            store
                .settle_member_state_pending("aa", "evt0", &"ab".repeat(32))
                .unwrap()
                .is_some()
        );
        assert!(queue("over", 1_000));
        assert_eq!(
            store.retire_member_state_pending("aa").unwrap(),
            PENDING_KEPT as usize
        );
        assert!(queue("after", 1_001));
    }

    #[test]
    fn a_long_pending_write_survives_churn_below_the_cap() {
        let store = store();
        let queue = |id: &str, at: u64| {
            store
                .queue_member_state("aa", id, "m1", "session_title", Some(id), at)
                .unwrap();
        };
        queue("oldest", 1);
        // Only three writes are ever pending at once: each new one is queued
        // before its predecessor is discarded, so the ordinal climbs past the
        // cap while the row count stays far below it.
        queue("churn0", 2);
        for n in 1..(2 * PENDING_KEPT as u64) {
            queue(&format!("churn{n}"), 2 + n);
            assert!(
                store
                    .discard_member_state_pending("aa", &format!("churn{}", n - 1))
                    .unwrap()
            );
        }
        let applied = store
            .settle_member_state_pending("aa", "oldest", &"ab".repeat(32))
            .unwrap();
        assert!(applied.is_some());
        assert_eq!(value(&store, "m1").as_deref(), Some("oldest"));
    }

    #[test]
    fn the_title_follows_a_reinit_back_to_its_predecessors() {
        let store = store();
        let shown = |store: &SqliteAppStorage, group: &str| {
            store
                .session_title(group)
                .unwrap()
                .map(|t| (t.title, t.member_id_hex))
        };
        let write = |group: &str, member: &str, value: Option<&str>, at: u64| {
            store
                .apply_member_state(group, member, "session_title", &source(), value, at)
                .unwrap();
        };
        write("aa", "m1", Some("old"), NOW);
        {
            let conn = store.lock().unwrap();
            conn.execute(
                "INSERT INTO account_groups(group_id_hex, endpoint, updated_at) VALUES ('bb', '', 0)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO app_group_reinit_continuity
                 (predecessor_group_id_hex, successor_group_id_hex, old_group_epoch, new_ciphersuite, stitched_at)
                 VALUES ('aa', 'bb', 3, 32, 100)",
                [],
            )
            .unwrap();
        }
        // The successor has no write of its own, so the predecessor's shows;
        // the predecessor itself never shows a successor's.
        assert_eq!(shown(&store, "bb"), Some(("old".into(), "m1".into())));
        write("bb", "m2", Some("new"), NOW);
        assert_eq!(shown(&store, "bb"), Some(("new".into(), "m2".into())));
        assert_eq!(shown(&store, "aa"), Some(("old".into(), "m1".into())));
        // A member's own title reads through either chat id, from the
        // nearest group where the member wrote one.
        let mine = |store: &SqliteAppStorage, group: &str, member: &str| {
            store.member_session_title(group, member).unwrap()
        };
        for group in ["aa", "bb"] {
            assert_eq!(mine(&store, group, "m1").as_deref(), Some("old"));
            assert_eq!(mine(&store, group, "m2").as_deref(), Some("new"));
            assert_eq!(mine(&store, group, "m3"), None);
        }
        // A member's clear in the successor is not undone by their older title.
        write("bb", "m1", None, NOW + 1);
        write("bb", "m2", None, NOW + 1);
        assert_eq!(shown(&store, "bb"), None);
        // A clear lands in the successor, so the old chat id reads it as
        // cleared too, not the predecessor's title beneath it.
        assert_eq!(mine(&store, "aa", "m1"), None);
        assert_eq!(mine(&store, "bb", "m1"), None);
        // A member outside the successor's roster stops naming it through
        // the predecessor too.
        write("bb", "m1", Some("again"), NOW + 2);
        write("aa", "a3", Some("removed"), NOW + 3);
        seat(&store, "bb", &["a3"]);
        assert_eq!(shown(&store, "bb"), Some(("removed".into(), "a3".into())));
        seat(&store, "bb", &["a4"]);
        assert_eq!(shown(&store, "bb"), None);
    }
}
