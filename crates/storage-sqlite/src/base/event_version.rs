//! Which of two versions of a replaceable event is current: the later one and,
//! of two equally late ones, the one with the lower event id. SQL applies the
//! rule through `marmot_event_supersedes`.

use cgka_traits::storage::{StorageError, StorageResult};
use rusqlite::functions::FunctionFlags;

/// Whether the event `id` of `created_at` replaces the event `stored_id` of
/// `stored_at`.
pub(crate) fn supersedes<T: Ord>(
    (created_at, id): (T, &str),
    (stored_at, stored_id): (T, &str),
) -> bool {
    (created_at, stored_id) > (stored_at, id)
}

/// The order needs a real event id. An empty or non-canonical one could win a
/// tie, and an empty one then reads as "no stored version", which lets any
/// later event replace the row.
pub(crate) fn require_canonical_event_id(id: &str) -> StorageResult<()> {
    if id.len() == 64
        && id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        Ok(())
    } else {
        Err(StorageError::Backend(
            "event id must be 64 lowercase hex characters".to_owned(),
        ))
    }
}

/// [`supersedes`] in SQL: `marmot_event_supersedes(created_at, id, stored_at, stored_id)`.
pub(crate) fn register_event_version_function(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    conn.create_scalar_function(
        "marmot_event_supersedes",
        4,
        FunctionFlags::SQLITE_UTF8
            | FunctionFlags::SQLITE_DETERMINISTIC
            | FunctionFlags::SQLITE_INNOCUOUS,
        |ctx| {
            Ok(supersedes(
                (ctx.get_raw(0).as_i64()?, ctx.get_raw(1).as_str()?),
                (ctx.get_raw(2).as_i64()?, ctx.get_raw(3).as_str()?),
            ))
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_later_event_and_then_the_lower_id_is_current() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        register_event_version_function(&conn).unwrap();
        for (created_at, id, stored_at, stored_id, expected) in [
            (2, "bb", 1, "aa", true),
            (1, "aa", 2, "bb", false),
            (1, "aa", 1, "bb", true),
            (1, "bb", 1, "aa", false),
            (1, "aa", 1, "aa", false),
        ] {
            let in_sql: bool = conn
                .query_row(
                    "SELECT marmot_event_supersedes(?1, ?2, ?3, ?4)",
                    rusqlite::params![created_at, id, stored_at, stored_id],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                in_sql, expected,
                "{id} of {created_at} over {stored_id} of {stored_at}"
            );
        }
    }
}
