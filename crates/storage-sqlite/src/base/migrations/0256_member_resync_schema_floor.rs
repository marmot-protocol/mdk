//! Raise the account schema version past every reader that cannot recognize a
//! member re-sync (#4107).
//!
//! A pending re-sync commit's outbound fanout records that it re-syncs a
//! member, so a reopen can roll it back once its Welcome expires or is
//! withdrawn before any relay holds it. A reader from before that marker drops
//! it and could publish the commit with no deliverable Welcome, replacing
//! working leaves with ones no Welcome installs. Raising the version makes
//! those readers refuse the database at open. No table changes.

use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(_tx: &Transaction<'_>) -> StorageResult<()> {
    Ok(())
}
