//! Migration 0227: gate the Welcome payload that carries an expiry mark
//! (stored-message tag 16, mdk#3589).
//!
//! The body changes no table. The schema ledger is the compatibility gate: a
//! pre-0227 reader cannot decode tag 16, so it would read a Welcome
//! marked expired as withdrawn and lose what its last attempt found. The
//! runner refuses this database to it before exposing application tables.
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(_tx: &Transaction<'_>) -> StorageResult<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::fixtures::assert_downgrade_refused;

    #[test]
    fn schema_227_blocks_old_readers() {
        assert_downgrade_refused(227, 226);
    }
}
