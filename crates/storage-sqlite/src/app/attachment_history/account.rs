//! Bounded account-local attachment discovery over the existing canonical slot index.
use super::*;
use crate::SqliteAppStorage;

/// Empty selections mean every group/sender. Selections compose with inclusive date bounds.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct AccountAttachmentQuery {
    pub groups: Vec<String>,
    pub senders: Vec<String>,
    pub min_timeline_at: Option<u64>,
    pub max_timeline_at: Option<u64>,
}
impl std::fmt::Debug for AccountAttachmentQuery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountAttachmentQuery")
            .finish_non_exhaustive()
    }
}
impl AccountAttachmentQuery {
    fn canonical(&self) -> Result<Self, AccountAttachmentHistoryError> {
        if self.groups.len() > 100
            || self.senders.len() > 100
            || self.min_timeline_at.is_some_and(|v| v > i64::MAX as u64)
            || self.max_timeline_at.is_some_and(|v| v > i64::MAX as u64)
            || matches!((self.min_timeline_at,self.max_timeline_at),(Some(a),Some(b)) if a>b)
        {
            return Err(AccountAttachmentHistoryError::InvalidQuery);
        }
        let mut result = self.clone();
        for group in &mut result.groups {
            if group.is_empty() || group.len() > 512 || hex::decode(&*group).is_err() {
                return Err(AccountAttachmentHistoryError::InvalidQuery);
            }
            group.make_ascii_lowercase();
        }
        for sender in &mut result.senders {
            if sender.len() != 64 || hex::decode(&*sender).is_err() {
                return Err(AccountAttachmentHistoryError::InvalidQuery);
            }
            sender.make_ascii_lowercase();
        }
        result.groups.sort();
        result.groups.dedup();
        result.senders.sort();
        result.senders.dedup();
        Ok(result)
    }
    /// This canonical query with each selected group widened to every hop of
    /// its `ReInit` chain.
    fn with_lineage_hops(&self, conn: &Connection) -> Result<Self, StorageError> {
        let mut result = self.clone();
        if self.groups.is_empty() {
            return Ok(result);
        }
        result.groups.clear();
        for group in &self.groups {
            result
                .groups
                .extend(crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(
                    conn, group,
                )?);
        }
        result.groups.sort();
        result.groups.dedup();
        Ok(result)
    }
    fn accepts(&self, group: &str, sender: &str) -> bool {
        // Query IDs are canonical hex; imported historical rows can retain casing.
        // Keep the stored ordering key and returned identity intact for continuation.
        let group = group.to_ascii_lowercase();
        let sender = sender.to_ascii_lowercase();
        (self.groups.is_empty()
            || self
                .groups
                .binary_search_by(|v| v.as_str().cmp(group.as_str()))
                .is_ok())
            && (self.senders.is_empty()
                || self
                    .senders
                    .binary_search_by(|v| v.as_str().cmp(sender.as_str()))
                    .is_ok())
    }
}

#[derive(Clone)]
pub struct AccountAttachmentVersion {
    store_epoch: Vec<u8>,
    revision: i64,
    additions: i64,
    expiry_watermark: Option<u64>,
    /// Every stitched `ReInit` edge: a stitch changes which hops a selection
    /// covers and which head names an entry.
    lineage: Option<String>,
    pub next_expiry: Option<u64>,
}
impl PartialEq for AccountAttachmentVersion {
    fn eq(&self, other: &Self) -> bool {
        self.store_epoch == other.store_epoch
            && self.revision == other.revision
            && self.additions == other.additions
            && self.expiry_watermark == other.expiry_watermark
            && self.lineage == other.lineage
    }
}
impl Eq for AccountAttachmentVersion {}
impl AccountAttachmentVersion {
    /// Source/visibility/incarnation changes invalidate loaded rows; additions advertise a separate refresh.
    pub fn requires_restart_since(&self, previous: &Self) -> bool {
        self.store_epoch != previous.store_epoch
            || self.revision != previous.revision
            || self.expiry_watermark != previous.expiry_watermark
            || self.lineage != previous.lineage
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct AccountAttachmentCursor {
    version: AccountAttachmentVersion,
    query: AccountAttachmentQuery,
    key: (i64, String, String, i64),
}
macro_rules! private_formatter {
    ($ty:ty,$name:literal) => {
        impl std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct($name).finish_non_exhaustive()
            }
        }
    };
}
private_formatter!(AccountAttachmentVersion, "AccountAttachmentVersion");
private_formatter!(AccountAttachmentCursor, "AccountAttachmentCursor");
#[derive(Clone)]
pub struct AccountAttachmentEntry {
    pub metadata_limited: bool,
    pub group_id_hex: String,
    pub attachment: AttachmentHistoryEntry,
}
#[derive(Clone, Debug)]
pub struct AccountAttachmentPage {
    pub entries: Vec<AccountAttachmentEntry>,
    pub version: AccountAttachmentVersion,
    pub next_cursor: Option<AccountAttachmentCursor>,
}
#[derive(Debug, thiserror::Error)]
pub enum AccountAttachmentHistoryError {
    #[error("invalid account attachment query")]
    InvalidQuery,
    #[error("attachment page limit must be between 1 and 100")]
    InvalidLimit,
    #[error("attachment cursor belongs to another account or query")]
    CursorMismatch,
    #[error("attachment history changed; restart")]
    RestartRequired,
    #[error(transparent)]
    Storage(#[from] StorageError),
}
fn clock() -> Result<u64, AccountAttachmentHistoryError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|v| v.as_secs())
        .map_err(|_| StorageError::Backend("local clock unavailable".into()).into())
}
fn version(
    conn: &Connection,
    now: u64,
) -> Result<AccountAttachmentVersion, AccountAttachmentHistoryError> {
    let now = i64::try_from(now).map_err(|_| AccountAttachmentHistoryError::InvalidQuery)?;
    let (revision, additions) = conn
        .query_row_cached(
            "SELECT revision, additions FROM account_attachment_history_version WHERE id=1",
            [],
            |row| Ok((row.get("revision")?, row.get("additions")?)),
        )
        .storage()?;
    Ok(AccountAttachmentVersion {
        store_epoch: conn
            .query_row_cached(
                "SELECT store_epoch FROM chat_presentation_meta WHERE id=1",
                [],
                |r| r.get(0),
            )
            .storage()?,
        revision,
        additions,
        lineage: conn
            .query_row_cached(
                "SELECT group_concat(edge, ',') FROM (
                    SELECT predecessor_group_id_hex || '>' || successor_group_id_hex AS edge
                    FROM app_group_reinit_continuity ORDER BY predecessor_group_id_hex)",
                [],
                |r| r.get(0),
            )
            .storage()?,
        expiry_watermark: conn.query_row_cached("SELECT max(retention_expires_at) FROM attachment_history WHERE visible=1 AND retention_expires_at IS NOT NULL AND retention_expires_at<=?1",[now],|r|r.get::<_,Option<i64>>(0)).storage()?.map(|v|u64::try_from(v).map_err(|_|AccountAttachmentHistoryError::InvalidQuery)).transpose()?,
        next_expiry: conn.query_row_cached("SELECT min(retention_expires_at) FROM attachment_history WHERE visible=1 AND retention_expires_at IS NOT NULL AND retention_expires_at>?1",[now],|r|r.get::<_,Option<i64>>(0)).storage()?.map(|v|u64::try_from(v).map_err(|_|AccountAttachmentHistoryError::InvalidQuery)).transpose()?,
    })
}
const MAX_SLOT_BYTES: usize = 32 * 1024;
const MAX_PAGE_BYTES: usize = 512 * 1024;
fn sql(seek: bool) -> String {
    let seek = if seek {
        " AND (timeline_at,group_id_hex,message_id_hex,attachment_order)<(?4,?5,?6,?7)"
    } else {
        ""
    };
    format!("SELECT timeline_at,message_id_hex,attachment_order,
        EXISTS(SELECT 1 FROM app_events a WHERE a.group_id_hex=h.group_id_hex AND a.message_id_hex=h.message_id_hex AND a.kind=7) AS reaction_artwork,
        attachment_index,source_message_id_hex,source_epoch,sender,received_at,
        substr(slot_json,1,32769) AS slot_json,substr((SELECT json_group_array(json(e.value)) FROM (SELECT tags_json FROM message_timeline WHERE group_id_hex=h.group_id_hex AND message_id_hex=h.message_id_hex
                UNION ALL SELECT tags_json FROM app_events WHERE group_id_hex=h.group_id_hex AND message_id_hex=h.message_id_hex AND kind=7) t,
            json_each(CASE WHEN json_valid(t.tags_json) THEN CASE WHEN json_type(t.tags_json)='array' THEN t.tags_json ELSE '[]' END ELSE '[]' END)e
            WHERE CASE WHEN e.type='array' THEN json_extract(e.value,'$[0]')='emoji' ELSE 0 END),1,32769) AS emoji_tags_json,group_id_hex,retention_expires_at
        FROM attachment_history h INDEXED BY idx_account_attachment_history_page
        WHERE visible=1 AND timeline_at>=?1 AND timeline_at<=?2{seek}
        ORDER BY timeline_at DESC,group_id_hex DESC,message_id_hex DESC,attachment_order DESC LIMIT ?3")
}
impl SqliteAppStorage {
    /// Constant-work local refresh token. Source/visibility/role changes invalidate account cursors; additions advertise refresh.
    pub fn account_attachment_history_version(
        &self,
    ) -> Result<AccountAttachmentVersion, AccountAttachmentHistoryError> {
        let now = clock()?;
        self.connection
            .with_deferred_read_only(|conn| version(conn, now))
    }
    /// Seek at most `limit` candidate slots, then apply group/sender selection without an account-wide filter scan.
    /// A filtered empty page may have a continuation. Never infer exhaustion from entries.len().
    /// The cursor binds account incarnation and canonical query; destructive changes require replacing loaded rows.
    /// Reads start no acquisition and return no message bodies. Metadata is bounded to 32 KiB per field / 512 KiB per page.
    pub fn account_attachment_history_page(
        &self,
        query: &AccountAttachmentQuery,
        limit: usize,
        cursor: Option<&AccountAttachmentCursor>,
    ) -> Result<AccountAttachmentPage, AccountAttachmentHistoryError> {
        let now = clock()?;
        self.account_attachment_history_page_at(query, limit, cursor, now)
    }
    /// Clock-injected read for deterministic retention qualification.
    pub(crate) fn account_attachment_history_page_at(
        &self,
        query: &AccountAttachmentQuery,
        limit: usize,
        cursor: Option<&AccountAttachmentCursor>,
        now: u64,
    ) -> Result<AccountAttachmentPage, AccountAttachmentHistoryError> {
        if !(1..=100).contains(&limit) {
            return Err(AccountAttachmentHistoryError::InvalidLimit);
        }
        let query = query.canonical()?;
        self.connection.with_deferred_read_only(|conn| {
            let version = version(conn, now)?;
            if let Some(cursor) = cursor {
                if cursor.version.store_epoch != version.store_epoch || cursor.query != query {
                    return Err(AccountAttachmentHistoryError::CursorMismatch);
                }
                if version.requires_restart_since(&cursor.version) {
                    return Err(AccountAttachmentHistoryError::RestartRequired);
                }
            }
            // A selected chat continued through `ReInit` selects every hop of
            // its chain, and entries name the chat's current head.
            let filter = query.with_lineage_hops(conn)?;
            let mut heads = std::collections::HashMap::<String, String>::new();
            let mut values = vec![
                Value::Integer(query.min_timeline_at.unwrap_or(0) as i64),
                Value::Integer(query.max_timeline_at.unwrap_or(i64::MAX as u64) as i64),
                Value::Integer((limit + 1) as i64),
            ];
            if let Some(cursor) = cursor {
                values.extend([
                    Value::Integer(cursor.key.0),
                    Value::Text(cursor.key.1.clone()),
                    Value::Text(cursor.key.2.clone()),
                    Value::Integer(cursor.key.3),
                ]);
            }
            let mut stmt = conn.prepare_cached(&sql(cursor.is_some())).storage()?;
            // Skip Rust decoding for the look-ahead row. SQLite still evaluates
            // the bounded metadata expressions selected by this candidate query.
            let mut rows = stmt.query(params_from_iter(values)).storage()?;
            let mut entries = Vec::new();
            let mut key = None;
            let mut seen = 0;
            let mut more = false;
            let mut bytes = 0;
            while let Some(row) = rows.next().storage()? {
                if seen == limit {
                    more = true;
                    break;
                }
                seen += 1;
                let group: String = row.get("group_id_hex").storage()?;
                let sender: String = row.get("sender").storage()?;
                let current_key = (
                    row.get("timeline_at").storage()?,
                    group.clone(),
                    row.get("message_id_hex").storage()?,
                    row.get("attachment_order").storage()?,
                );
                let expiry: Option<i64> = row.get("retention_expires_at").storage()?;
                if expiry.is_some_and(|v| v < 0 || v as u64 <= now)
                    || !filter.accepts(&group, &sender)
                {
                    key = Some(current_key);
                    continue;
                }
                let slot: String = row.get("slot_json").storage()?;
                let emojis: String = row.get("emoji_tags_json").storage()?;
                let metadata_limited = slot.len() > MAX_SLOT_BYTES || emojis.len() > MAX_SLOT_BYTES;
                let cost = if metadata_limited {
                    group.len() + sender.len() + 256
                } else {
                    slot.len() + emojis.len() + group.len() + sender.len() + 256
                };
                if bytes + cost > MAX_PAGE_BYTES {
                    more = true;
                    break;
                }
                bytes += cost;
                let attachment = if metadata_limited {
                    entry_with_metadata(row, serde_json::Value::Null, Vec::new()).storage()?
                } else {
                    entry_from_row(row).storage()?
                };
                // Only a stitched predecessor is renamed; every other row
                // keeps its stored identity (including historical casing).
                let head = match heads.get(&group) {
                    Some(head) => head.clone(),
                    None => {
                        let head =
                            crate::app::reinit_lineage::resolve_reinit_head_hex_tx(conn, &group)?;
                        let head = if head == canonical_group_id_hex(&group) {
                            group.clone()
                        } else {
                            head
                        };
                        heads.insert(group.clone(), head.clone());
                        head
                    }
                };
                entries.push(AccountAttachmentEntry {
                    group_id_hex: head,
                    attachment,
                    metadata_limited,
                });
                key = Some(current_key);
            }
            Ok(AccountAttachmentPage {
                entries,
                next_cursor: key.filter(|_| more).map(|key| AccountAttachmentCursor {
                    version: version.clone(),
                    query,
                    key,
                }),
                version,
            })
        })
    }
}

impl std::fmt::Debug for AccountAttachmentEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountAttachmentEntry")
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
