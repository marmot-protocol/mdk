//! The opt-in "Keep media" setting (mdk#2314 step 10): retained attachments
//! older than the account's window are removed as explicit `Remove` does,
//! but recorded as cleaned by the setting, so hosts can tell the two apart.
//! Download-again works for both.
//!
//! Age is the later of the message's received time and the last explicit
//! request for the body (`keep_from`): something the user asked for is kept
//! for the whole window from that request. Forever, the default, removes
//! nothing.
use std::sync::LazyLock;

use super::storage_usage::RemovalReason;
use super::*;

const DAY_SECONDS: u64 = 24 * 60 * 60;

/// How long retained attachments are kept, per account.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AttachmentKeepMedia {
    /// Nothing is removed automatically.
    #[default]
    Forever,
    OneYear,
    SixMonths,
    ThirtyDays,
}

impl AttachmentKeepMedia {
    /// The window in days, as stored; `None` for Forever.
    pub fn days(self) -> Option<u64> {
        match self {
            Self::Forever => None,
            Self::OneYear => Some(365),
            Self::SixMonths => Some(183),
            Self::ThirtyDays => Some(30),
        }
    }

    fn from_days(days: Option<i64>) -> StorageResult<Self> {
        match days {
            None => Ok(Self::Forever),
            Some(365) => Ok(Self::OneYear),
            Some(183) => Ok(Self::SixMonths),
            Some(30) => Ok(Self::ThirtyDays),
            Some(_) => Err(invalid("invalid stored keep media setting")),
        }
    }

    /// Attachments aged before this (Unix seconds) are past the window at
    /// `now`; `None` for Forever.
    pub fn cutoff(self, now: u64) -> Option<u64> {
        self.days()
            .map(|days| now.saturating_sub(days.saturating_mul(DAY_SECONDS)))
    }
}

/// Index-matched predicate for an acquisition `q` past the keep-media cutoff
/// (`?1` is `now`, `?2` is `cutoff`). Shared by the read-only probe and the
/// write-time batch selection so they cannot drift apart.
fn keep_window_predicate() -> String {
    format!(
        "q.keep_age IS NOT NULL
         AND (q.state=3 OR (q.explicit_request=0 AND q.keep_from IS NULL))
         AND q.keep_age<?2
         AND ({} OR (q.state<>3 AND q.explicit_request=0 AND q.keep_from IS NULL))",
        super::storage_usage::retained("?1")
    )
}

pub(crate) static KEEP_WINDOW_PROBE_SQL: LazyLock<String> = LazyLock::new(|| {
    format!(
        "SELECT EXISTS(SELECT 1 FROM attachment_acquisition q WHERE {})",
        keep_window_predicate()
    )
});

pub(crate) static KEEP_WINDOW_SELECT_SQL: LazyLock<String> = LazyLock::new(|| {
    format!(
        "SELECT q.group_id_hex,q.message_id_hex,q.attachment_index
         FROM attachment_acquisition q
         WHERE {}
         ORDER BY q.keep_age,q.group_id_hex,q.message_id_hex,q.attachment_index
         LIMIT ?3",
        keep_window_predicate()
    )
});

fn keep_cutoff_i64(keep: AttachmentKeepMedia, now: u64) -> StorageResult<Option<i64>> {
    let Some(days) = keep.days() else {
        return Ok(None);
    };
    let now = u64_to_i64(now)?;
    let window = i64::try_from(days.saturating_mul(DAY_SECONDS))
        .map_err(|_| invalid("keep media window out of range"))?;
    Ok(Some(now - window))
}

fn keep_media_in(conn: &Connection) -> StorageResult<AttachmentKeepMedia> {
    let days = conn
        .query_row(
            "SELECT keep_days FROM attachment_keep_media WHERE id=1",
            [],
            |r| r.get::<_, Option<i64>>(0),
        )
        .optional()
        .storage()?
        .flatten();
    AttachmentKeepMedia::from_days(days)
}

/// When automatic demand meets a slot that has no acquisition yet and whose
/// message was received before the window, records it as cleaned by the
/// setting instead of fetching a body the next sweep would delete. True when
/// it did; the caller then reports the demand as suppressed.
pub(super) fn suppress_past_window(
    conn: &Connection,
    group: &str,
    message: &str,
    index: u32,
    now: u64,
) -> StorageResult<bool> {
    let group = canonical_group_id_hex(group);
    let Some(cutoff) = keep_media_in(conn)?.cutoff(now) else {
        return Ok(false);
    };
    let cutoff = i64::try_from(cutoff).unwrap_or(i64::MAX);
    Ok(conn
        .execute(
            "INSERT INTO attachment_removal_suppression(group_id_hex,message_id_hex,attachment_index,reason)
             SELECT h.group_id_hex,h.message_id_hex,h.attachment_index,?5 FROM attachment_history h
             JOIN app_events a USING(group_id_hex,message_id_hex)
             WHERE h.group_id_hex=?1 AND h.message_id_hex=?2 AND h.attachment_index=?3
               AND h.visible=1 AND h.received_at<?4
               AND NOT EXISTS(SELECT 1 FROM attachment_acquisition q
                   WHERE q.group_id_hex=h.group_id_hex AND q.message_id_hex=h.message_id_hex
                     AND q.attachment_index=h.attachment_index)
             ON CONFLICT DO NOTHING",
            params![group.as_ref(), message, index, cutoff, RemovalReason::BySetting as i64],
        )
        .storage()?
        == 1)
}

impl SqliteAppStorage {
    /// The account's "Keep media" setting; Forever when never set.
    pub fn attachment_keep_media(&self) -> StorageResult<AttachmentKeepMedia> {
        keep_media_in(&*self.lock()?)
    }

    /// Persists the setting. It removes nothing itself: run
    /// [`Self::clean_attachments_past_keep_window`] afterwards.
    pub fn set_attachment_keep_media(&self, keep: AttachmentKeepMedia) -> StorageResult<()> {
        let days = keep.days().map(|days| days as i64);
        self.lock()?
            .execute(
                "INSERT INTO attachment_keep_media(id,keep_days) VALUES(1,?1)
                 ON CONFLICT(id) DO UPDATE SET keep_days=excluded.keep_days",
                [days],
            )
            .storage()?;
        Ok(())
    }

    /// [`Self::request_attachment_acquisition`] for automatic demand: a slot
    /// with no acquisition yet whose message is already past the "Keep media"
    /// window is recorded as cleaned by the setting and reported as
    /// suppressed instead. Explicit requests never go through this gate.
    pub fn request_automatic_acquisition(
        &self,
        group: &str,
        selected: &crate::AttachmentHistoryEntry,
        plaintext_digest: [u8; 32],
        now: u64,
    ) -> StorageResult<AttachmentDemand> {
        let index = u32::try_from(selected.attachment_index)
            .map_err(|_| invalid("invalid attachment index"))?;
        self.connection.with_transaction(|| {
            if suppress_past_window(&*self.lock()?, group, &selected.message_id_hex, index, now)? {
                return Ok(AttachmentDemand::Suppressed);
            }
            self.request_attachment_acquisition(group, selected, plaintext_digest, now)
        })
    }

    /// Removes up to [`ATTACHMENT_REMOVAL_BATCH`] attachments past the "Keep
    /// media" window, oldest effective keep-age first, as explicit `Remove`
    /// does but recorded as cleaned by the setting, in one transaction:
    /// retained ones, and unfinished automatic downloads the user never
    /// requested. Nothing under Forever. Unlink the returned files, then call
    /// again while `more`.
    pub fn clean_attachments_past_keep_window(&self, now: u64) -> StorageResult<AttachmentRemoval> {
        let has_candidate = self.connection.with_deferred_read_only(|conn| {
            let Some(cutoff) = keep_cutoff_i64(keep_media_in(conn)?, now)? else {
                return Ok(false);
            };
            let now = u64_to_i64(now)?;
            conn.query_row_cached(&KEEP_WINDOW_PROBE_SQL, params![now, cutoff], |row| {
                row.get::<_, bool>(0)
            })
            .storage()
        })?;
        if !has_candidate {
            return Ok(AttachmentRemoval::default());
        }
        // Retained attachments, and automatic downloads the user never asked
        // for that have not finished: those were demanded before the window
        // reached them, and would otherwise fetch a body only to remove it.
        // The window and exact row eligibility are re-checked inside the write
        // transaction, so a concurrent change to Forever, a wider window, or
        // an explicit keep removes nothing that is no longer eligible.
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let Some(cutoff) = keep_cutoff_i64(keep_media_in(&conn)?, now)? else {
                return Ok(AttachmentRemoval::default());
            };
            let now = u64_to_i64(now)?;
            let slots = {
                let mut stmt = conn.prepare_cached(&KEEP_WINDOW_SELECT_SQL).storage()?;
                stmt.query_map(
                    params![now, cutoff, (ATTACHMENT_REMOVAL_BATCH + 1) as i64],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, u32>(2)?,
                        ))
                    },
                )
                .storage()?
                .collect::<Result<Vec<_>, _>>()
                .storage()?
            };
            super::storage_usage::remove_slots(&conn, slots, RemovalReason::BySetting)
        })
    }
}
