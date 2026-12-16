//! Schema gate for binary `MDKGR` v1 (`cgka_groups`), `MDKTF` v1
//! (`cgka_transport_fanout`), `MDKS` v3 (`cgka_group_snapshots` /
//! `cgka_group_state_checkpoints`), and `MDKPQRW` v1 (`PqWelcomeRewrapMaterial`)
//! record encodings, plus the `cgka_outbound_fanout_pending_welcomes` index.
//!
//! Legacy JSON and `MDKS` v2 rows remain readable on upgrade without rewriting
//! existing rows, while builds capped at schema 263 refuse upgraded databases
//! through `reject_unknown_future_migrations`
//! (`StorageError::UnsupportedSchemaVersion`).
//!
//! `cgka_outbound_fanout_pending_welcomes` indexes unreleased post-confirmation
//! Welcome IDs per `cgka_outbound_fanout` row so Welcome fanout compaction
//! checks references in O(log N) without scanning or decoding
//! `cgka_outbound_fanout.record` payloads. Rows are streamed one at a time
//! during backfill so peak memory stays bounded to a single row, and
//! undecodable rows are skipped rather than blocking account open so per-group
//! hydration quarantine remains intact.

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use cgka_traits::types::MessageId;
use rusqlite::{Transaction, params};

#[derive(serde::Deserialize)]
struct OutboundPendingWelcomeId {
    id: MessageId,
}

#[derive(serde::Deserialize)]
struct OutboundPendingWelcomeRefs {
    #[serde(default)]
    post_confirmation_welcomes: Vec<OutboundPendingWelcomeId>,
    #[serde(default)]
    post_confirmation_welcomes_pending: bool,
}

fn pending_welcome_ids_from_outbound_record(raw: &[u8]) -> Option<Vec<MessageId>> {
    let refs: OutboundPendingWelcomeRefs = serde_json::from_slice(raw).ok()?;
    if !refs.post_confirmation_welcomes_pending {
        return Some(Vec::new());
    }
    Some(
        refs.post_confirmation_welcomes
            .into_iter()
            .map(|welcome| welcome.id)
            .collect(),
    )
}

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS cgka_outbound_fanout_pending_welcomes (
             outbound_message_id BLOB NOT NULL
                 REFERENCES cgka_outbound_fanout(message_id) ON DELETE CASCADE,
             welcome_id BLOB NOT NULL,
             PRIMARY KEY (outbound_message_id, welcome_id)
         ) WITHOUT ROWID;
         CREATE INDEX IF NOT EXISTS idx_outbound_fanout_pending_welcomes_welcome
             ON cgka_outbound_fanout_pending_welcomes(welcome_id);",
    )
    .storage()?;

    let mut select = tx
        .prepare("SELECT message_id, record FROM cgka_outbound_fanout")
        .storage()?;
    let mut insert = tx
        .prepare(
            "INSERT OR IGNORE INTO cgka_outbound_fanout_pending_welcomes
                 (outbound_message_id, welcome_id)
             VALUES (?1, ?2)",
        )
        .storage()?;
    let mut rows = select.query([]).storage()?;
    while let Some(row) = rows.next().storage()? {
        let Ok(outbound_id) = row.get_ref(0).storage()?.as_blob() else {
            continue;
        };
        let Ok(raw) = row.get_ref(1).storage()?.as_blob() else {
            continue;
        };
        let Some(welcome_ids) = pending_welcome_ids_from_outbound_record(raw) else {
            continue;
        };
        for welcome_id in welcome_ids {
            insert
                .execute(params![outbound_id, welcome_id.as_slice()])
                .storage()?;
        }
    }
    Ok(())
}
