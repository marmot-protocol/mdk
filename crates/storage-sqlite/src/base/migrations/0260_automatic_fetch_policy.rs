use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS automatic_fetch_policy (
             id INTEGER PRIMARY KEY CHECK (id = 1),
             images INTEGER NOT NULL CHECK (images IN (0, 1, 2)),
             videos INTEGER NOT NULL CHECK (videos IN (0, 1, 2)),
             audio INTEGER NOT NULL CHECK (audio IN (0, 1, 2)),
             files INTEGER NOT NULL CHECK (files IN (0, 1, 2)),
             remote_avatars INTEGER NOT NULL CHECK (remote_avatars IN (0, 1, 2)),
             sender_audience INTEGER NOT NULL CHECK (sender_audience IN (0, 1)),
             host_policy INTEGER NOT NULL CHECK (host_policy IN (0, 1)),
             updated_at INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS trusted_fetch_senders (
             public_key TEXT PRIMARY KEY NOT NULL CHECK (length(public_key) = 64),
             created_at INTEGER NOT NULL
         );
         ALTER TABLE attachment_acquisition
             ADD COLUMN untrusted_host_blocked INTEGER NOT NULL DEFAULT 0 CHECK (untrusted_host_blocked IN (0, 1));
         ALTER TABLE avatar_acquisition
             ADD COLUMN policy_held INTEGER NOT NULL DEFAULT 0 CHECK (policy_held IN (0, 1));",
    )
    .storage()?;
    Ok(())
}
