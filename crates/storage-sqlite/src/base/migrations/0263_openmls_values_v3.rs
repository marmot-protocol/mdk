//! Version marker for the v3 compact binary + blob-deduplicating encoding of
//! `openmls_values` (`marmot-protocol/mdk#4414`, Track A).
//!
//! Rows written from this version on start with `[0x00, 0x03]` instead of the
//! v2 MessagePack prefix `[0x00, 0x02]` or legacy `serde_json` (`KeyPackage`
//! bundles stay JSON). The table shape is unchanged and older JSON/v2 rows stay
//! readable indefinitely until their next write replaces them, so this
//! migration alters no rows; it exists so an older build without the v3 decoder
//! refuses to open the database through `reject_unknown_future_migrations`
//! instead of treating v3 rows as corrupt (for example clearing the proposal
//! queue in `queued_proposals`).

use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(_tx: &Transaction<'_>) -> StorageResult<()> {
    Ok(())
}
