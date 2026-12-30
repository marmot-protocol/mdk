//! Migration 0275: profile pictures MDK refused for good get one more try.
//!
//! Migration 0272 requeued earlier refusals, but a restricted fetch could
//! still reject the redirect from blossom.primal.net to r2a.primal.net
//! (mdk#5254). A restart alone leaves that source blocked under the same
//! policy. The stored flag records which policy applied, not the failed hop.
//!
//! Give refused URL pictures one more attempt under the new redirect rule.
//! Claim still checks fetch policy and blocks, including for pictures the
//! host requested in a pending chat. A fresh refusal blocks the source again.

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "UPDATE avatar_acquisition SET state = 1, due = 0, failures = 0, restricted_refusal = 0
         WHERE state = 4
             AND CASE WHEN json_valid(CAST(descriptor AS TEXT))
                 THEN json_type(CAST(descriptor AS TEXT), '$.value.RemoteImage') = 'object'
                 ELSE 0 END;",
    )
    .storage()
}
