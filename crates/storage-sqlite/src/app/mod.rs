//! App storage: projections, timeline, chat list, recovery and media.

pub(crate) mod account_projection;
pub(crate) mod account_recovery;
pub(crate) mod attachment_acquisition;
pub(crate) mod attachment_history;
pub(crate) mod automatic_fetch_policy;
pub(crate) mod avatar_cache;
pub(crate) mod backup_ledger;
pub(crate) mod backup_recovery_key;
pub(crate) mod backup_restore;
pub(crate) mod caches;
pub(crate) mod chat_list;
pub(crate) mod chat_presentation;
pub(crate) mod compromise_warning;
pub(crate) mod device_activity;
pub(crate) mod device_group_messages;
pub(crate) mod device_group_moves;
pub(crate) mod device_groups;
pub(crate) mod device_links;
pub(crate) mod device_removals;
pub(crate) mod device_renames;
pub(crate) mod emoji_sets;
pub(crate) mod encrypted_media_secrets;
pub(crate) mod group_system;
pub(crate) mod handle;
pub(crate) mod history_deliveries;
pub(crate) mod invitation_decisions;
pub(crate) mod invite_plans;
pub(crate) mod link_chat_progress;
pub(crate) mod local_submissions;
pub(crate) mod media_catalog;
pub(crate) mod message_drafts;
pub(crate) mod notification_settings;
pub(crate) mod peer_pq_keys;
pub(crate) mod pending_welcome_delivery;
pub(crate) mod private_key_packages;
pub(crate) mod push;
pub(crate) mod ratchet_tree_welcomes;
pub(crate) mod recovery_copies;
pub(crate) mod recovery_coverage;
pub(crate) mod recovery_epoch_gap;
pub(crate) mod recovery_staging;
pub(crate) mod recovery_units;
pub(crate) mod reinit_lineage;
pub(crate) mod sibling_recovery;
pub(crate) mod sibling_welcomes;
pub(crate) mod sign_ins;
pub(crate) mod stickers;
pub(crate) mod storage_compaction;
pub(crate) mod timeline;
pub(crate) mod transport;
pub(crate) mod worker_due;

pub(crate) mod sibling_welcome_resends;

#[cfg(test)]
mod wal_read_only_tests;

fn query_rows<T>(
    conn: &rusqlite::Connection,
    sql: &str,
    params: impl rusqlite::Params,
    read: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
) -> cgka_traits::storage::StorageResult<Vec<T>> {
    use crate::SqliteResultExt as _;
    conn.prepare_cached(sql)
        .storage()?
        .query_map(params, read)
        .storage()?
        .collect::<rusqlite::Result<_>>()
        .storage()
}
