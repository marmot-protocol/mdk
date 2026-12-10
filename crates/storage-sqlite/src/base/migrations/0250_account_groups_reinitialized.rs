//! Migration 0250: persist `account_groups.reinitialized` and retire stale push state (`marmot-protocol/mdk#3976`).
//!
//! Adds `account_groups.reinitialized INTEGER NOT NULL DEFAULT 0`, backfills
//! `1` for any existing non-device predecessor group in `cgka_group_reinit_lineage`
//! or non-device `cgka_groups` row with a `reinitialized` tombstone (and no
//! `disbanded` tombstone), and deletes stale push shares, removals, gossip
//! state, and tokens for those reinitialized groups.

use crate::SqliteResultExt;
use cgka_traits::app_components::{AppComponentSet, DEVICE_ROSTER_COMPONENT_ID};
use cgka_traits::storage::StorageResult;
use rusqlite::{Transaction, params};
use serde::Deserialize;
use std::collections::HashSet;

#[derive(Deserialize)]
struct BackfillReInitializedGroupRecord {
    #[serde(default)]
    required_capabilities: BackfillCapabilities,
    #[serde(default)]
    disbanded: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    reinitialized: Option<serde::de::IgnoredAny>,
}

#[derive(Default, Deserialize)]
struct BackfillCapabilities {
    #[serde(default)]
    app_components: AppComponentSet,
}

const RETIRED_PUSH_TABLES: [&str; 4] = [
    "pending_push_registration_shares",
    "pending_push_registration_removals",
    "group_push_gossip_state",
    "group_push_tokens",
];

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "ALTER TABLE account_groups ADD COLUMN reinitialized INTEGER NOT NULL DEFAULT 0;",
    )
    .storage()?;

    // 1. Any predecessor already recorded in `cgka_group_reinit_lineage` is a
    //    verified non-device reinitialized predecessor (including wiped ones).
    tx.execute(
        "UPDATE account_groups
         SET reinitialized = 1
         WHERE reinitialized = 0
           AND EXISTS (
               SELECT 1 FROM cgka_group_reinit_lineage AS lineage
               WHERE lower(hex(lineage.predecessor_group_id)) = lower(account_groups.group_id_hex)
           )",
        [],
    )
    .storage()?;

    // 2. Also mark non-device `cgka_groups` rows in `reinitialized` state whose
    //    successor has not yet joined or completed Phase 2 (no lineage edge yet).
    let disbanded_tombstones = {
        let mut stmt = tx
            .prepare("SELECT group_id FROM cgka_disband_tombstones")
            .storage()?;
        let rows = stmt
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .storage()?;
        rows.map(|row| row.storage())
            .collect::<StorageResult<HashSet<Vec<u8>>>>()?
    };

    let mut reinit_group_ids_hex = Vec::new();
    {
        let mut stmt = tx
            .prepare("SELECT id, record FROM cgka_groups ORDER BY id ASC")
            .storage()?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })
            .storage()?;
        for row in rows {
            let (id, bytes) = row.storage()?;
            if id.is_empty() || disbanded_tombstones.contains(id.as_slice()) {
                continue;
            }
            let Ok(record) = serde_json::from_slice::<BackfillReInitializedGroupRecord>(&bytes)
            else {
                continue;
            };
            if record.disbanded.is_some()
                || record.reinitialized.is_none()
                || record
                    .required_capabilities
                    .app_components
                    .contains(DEVICE_ROSTER_COMPONENT_ID)
            {
                continue;
            }
            reinit_group_ids_hex.push(hex::encode(&id));
        }
    }

    if !reinit_group_ids_hex.is_empty() {
        let mut mark_stmt = tx
            .prepare(
                "UPDATE account_groups
                 SET reinitialized = 1
                 WHERE reinitialized = 0 AND lower(group_id_hex) = ?1",
            )
            .storage()?;
        for group_id_hex in reinit_group_ids_hex {
            mark_stmt.execute(params![group_id_hex]).storage()?;
        }
    }

    // 3. Retire any stale push registration/gossip state for reinitialized groups.
    for table in RETIRED_PUSH_TABLES {
        tx.execute(
            &format!(
                "DELETE FROM {table}
                 WHERE lower(group_id_hex) IN (
                     SELECT lower(group_id_hex) FROM account_groups WHERE reinitialized != 0
                 )"
            ),
            [],
        )
        .storage()?;
    }

    Ok(())
}
