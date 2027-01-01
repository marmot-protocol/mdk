//! The kind of each device-group message this device sent or read whose
//! withdrawal a feature acts on (mdk#2628). The engine withdraws a message by
//! its message id alone (an own send's transport id, a received message's
//! content id), so this is how the app tells which feature's message it was.
//! See migration 0161 for the columns.

use crate::base::connection::{CachedSql, canonical_group_id_hex};
use crate::{SqliteAppStorage, SqliteResultExt, i64_to_u64, u64_to_i64};
use cgka_traits::storage::StorageResult;
use rusqlite::{OptionalExtension, params};

/// How long a row is kept, in seconds.
const DEVICE_GROUP_MESSAGE_RETENTION_SECS: u64 = 7 * 24 * 60 * 60;
/// The most rows kept; the oldest go first.
const MAX_DEVICE_GROUP_MESSAGES: i64 = 4_096;

/// One recorded message: device group, app event id, message id (once
/// known) and kind.
#[cfg(any(test, feature = "test-support"))]
pub type RecordedDeviceGroupMessage = (String, String, Option<String>, u64);

impl SqliteAppStorage {
    /// Remember that the app event `app_event_id`, of `kind`, was sent or
    /// read in the device group `group_id_hex` at `now`, as the message
    /// `message_id_hex` when that is known. A known message id is
    /// never forgotten by a later call without one. Rows older than a week,
    /// and all but the newest 4,096, go.
    pub fn record_device_group_message(
        &self,
        group_id_hex: &str,
        app_event_id: &str,
        message_id_hex: Option<&str>,
        kind: u64,
        now: u64,
    ) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            conn.execute_cached(
                "INSERT INTO device_group_messages
                     (group_id_hex, app_event_id, message_id_hex, kind, recorded_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(group_id_hex, app_event_id) DO UPDATE SET
                     message_id_hex = COALESCE(excluded.message_id_hex,
                                               device_group_messages.message_id_hex),
                     kind = excluded.kind,
                     recorded_at = excluded.recorded_at",
                params![
                    group_id_hex.as_ref(),
                    app_event_id,
                    message_id_hex,
                    u64_to_i64(kind)?,
                    u64_to_i64(now)?
                ],
            )
            .storage()?;
            conn.execute_cached(
                "DELETE FROM device_group_messages WHERE recorded_at < ?1",
                params![u64_to_i64(
                    now.saturating_sub(DEVICE_GROUP_MESSAGE_RETENTION_SECS)
                )?],
            )
            .storage()?;
            conn.execute_cached(
                "DELETE FROM device_group_messages WHERE rowid IN (
                     SELECT rowid FROM device_group_messages
                     ORDER BY recorded_at DESC, rowid DESC
                     LIMIT -1 OFFSET ?1
                 )",
                params![MAX_DEVICE_GROUP_MESSAGES],
            )
            .storage()?;
            Ok(())
        })
    }

    /// Fill in the transport id each own send of `sent`, given as (device
    /// group, app event id, message id), became, where a row for it still
    /// lacks one. Messages with no row are not this device's to track.
    pub fn note_device_group_message_ids(
        &self,
        sent: &[(String, String, String)],
    ) -> StorageResult<()> {
        // Every drain comes here, chat sends included; most have nothing to
        // fill in, so they take no write lock.
        if sent.is_empty() {
            return Ok(());
        }
        let unidentified: bool = self
            .lock()?
            .query_row_cached(
                "SELECT EXISTS(
                     SELECT 1 FROM device_group_messages WHERE message_id_hex IS NULL
                 )",
                [],
                |row| row.get(0),
            )
            .storage()?;
        if !unidentified {
            return Ok(());
        }
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            for (group_id_hex, app_event_id, message_id_hex) in sent {
                let group_id_hex = canonical_group_id_hex(group_id_hex);
                conn.execute_cached(
                    "UPDATE device_group_messages SET message_id_hex = ?3
                     WHERE group_id_hex = ?1 AND app_event_id = ?2
                       AND message_id_hex IS NULL",
                    params![group_id_hex.as_ref(), app_event_id, message_id_hex],
                )
                .storage()?;
            }
            Ok(())
        })
    }

    /// Whether `app_event_id` is already recorded for `group_id_hex`.
    pub fn has_device_group_message_event(
        &self,
        group_id_hex: &str,
        app_event_id: &str,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.lock()?
            .query_row_cached(
                "SELECT EXISTS(
                     SELECT 1 FROM device_group_messages
                     WHERE group_id_hex = ?1 AND app_event_id = ?2
                 )",
                params![group_id_hex.as_ref(), app_event_id],
                |row| row.get(0),
            )
            .storage()
    }

    /// Remove a pending (unidentified, `message_id_hex IS NULL`) device-group
    /// message row for `(group_id_hex, app_event_id)`, leaving any already
    /// published row (`message_id_hex IS NOT NULL`) intact.
    pub fn delete_unidentified_device_group_message_by_event(
        &self,
        group_id_hex: &str,
        app_event_id: &str,
    ) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.lock()?
            .execute_cached(
                "DELETE FROM device_group_messages
                 WHERE group_id_hex = ?1 AND app_event_id = ?2
                   AND message_id_hex IS NULL",
                params![group_id_hex.as_ref(), app_event_id],
            )
            .storage()?;
        Ok(())
    }

    /// Remove the device-group message row for `(group_id_hex, app_event_id)`
    /// once the send is confirmed to have reached no relay, so repeated relay
    /// refusals do not accumulate rows and evict live records.
    pub fn delete_device_group_message_by_event(
        &self,
        group_id_hex: &str,
        app_event_id: &str,
    ) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.lock()?
            .execute_cached(
                "DELETE FROM device_group_messages
                 WHERE group_id_hex = ?1 AND app_event_id = ?2",
                params![group_id_hex.as_ref(), app_event_id],
            )
            .storage()?;
        Ok(())
    }

    /// The `kind` of the device-group message `(group_id_hex, app_event_id)`,
    /// when this device recorded it.
    pub fn device_group_message_kind_by_event(
        &self,
        group_id_hex: &str,
        app_event_id: &str,
    ) -> StorageResult<Option<u64>> {
        Ok(self
            .device_group_message_info_by_event(group_id_hex, app_event_id)?
            .map(|(_, kind)| kind))
    }

    /// The recorded `(message_id_hex, kind)` of `(group_id_hex, app_event_id)`,
    /// when this device recorded it.
    pub fn device_group_message_info_by_event(
        &self,
        group_id_hex: &str,
        app_event_id: &str,
    ) -> StorageResult<Option<(Option<String>, u64)>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let row: Option<(Option<String>, i64)> = self
            .lock()?
            .query_row_cached(
                "SELECT message_id_hex, kind FROM device_group_messages
                 WHERE group_id_hex = ?1 AND app_event_id = ?2",
                params![group_id_hex.as_ref(), app_event_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .storage()?;
        row.map(|(mid, kind)| Ok((mid, i64_to_u64(kind)?)))
            .transpose()
    }

    /// The `(app_event_id, kind)` of the device-group message `message_id_hex`
    /// in `group_id_hex`, when this device recorded it.
    pub fn device_group_message_info(
        &self,
        group_id_hex: &str,
        message_id_hex: &str,
    ) -> StorageResult<Option<(String, u64)>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.lock()?
            .query_row_cached(
                "SELECT app_event_id, kind FROM device_group_messages
                 WHERE group_id_hex = ?1 AND message_id_hex = ?2",
                params![group_id_hex.as_ref(), message_id_hex],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()
            .storage()?
            .map(|(app_event_id, kind)| Ok((app_event_id, i64_to_u64(kind)?)))
            .transpose()
    }

    /// The kind of the device-group message `message_id_hex` in
    /// `group_id_hex`, when this device recorded it.
    pub fn device_group_message_kind(
        &self,
        group_id_hex: &str,
        message_id_hex: &str,
    ) -> StorageResult<Option<u64>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.lock()?
            .query_row_cached(
                "SELECT kind FROM device_group_messages
                 WHERE group_id_hex = ?1 AND message_id_hex = ?2",
                params![group_id_hex.as_ref(), message_id_hex],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .storage()?
            .map(i64_to_u64)
            .transpose()
    }

    /// The app event id of the device-group message `message_id_hex` in
    /// `group_id_hex`, when this device recorded it.
    pub fn device_group_message_event_id(
        &self,
        group_id_hex: &str,
        message_id_hex: &str,
    ) -> StorageResult<Option<String>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.lock()?
            .query_row_cached(
                "SELECT app_event_id FROM device_group_messages
                 WHERE group_id_hex = ?1 AND message_id_hex = ?2",
                params![group_id_hex.as_ref(), message_id_hex],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .storage()
    }

    /// Every recorded message, oldest first. Test support only.
    #[cfg(any(test, feature = "test-support"))]
    pub fn device_group_messages(&self) -> StorageResult<Vec<RecordedDeviceGroupMessage>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT group_id_hex, app_event_id, message_id_hex, kind
                 FROM device_group_messages ORDER BY recorded_at, rowid",
            )
            .storage()?;
        let rows = stmt
            .query_map([], |row| {
                <(String, String, Option<String>, i64)>::try_from(row)
            })
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        rows.into_iter()
            .map(|(group, event, message, kind)| Ok((group, event, message, i64_to_u64(kind)?)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqliteAccountStorage;

    const DAY: u64 = 24 * 60 * 60;

    #[test]
    fn an_own_send_is_found_by_the_message_it_became_and_a_read_by_its_id() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        store
            .record_device_group_message("aa", "e1", None, 475, 10)
            .unwrap();
        assert_eq!(store.device_group_message_kind("aa", "m1").unwrap(), None);
        store
            .note_device_group_message_ids(&[
                ("aa".into(), "e1".into(), "m1".into()),
                ("bb".into(), "e1".into(), "m9".into()),
            ])
            .unwrap();
        assert_eq!(
            store.device_group_message_kind("aa", "m1").unwrap(),
            Some(475)
        );
        assert_eq!(
            store.device_group_message_event_id("aa", "m1").unwrap(),
            Some("e1".into())
        );
        assert_eq!(
            store.device_group_message_info("aa", "m1").unwrap(),
            Some(("e1".into(), 475))
        );
        assert_eq!(
            store
                .device_group_message_kind_by_event("aa", "e1")
                .unwrap(),
            Some(475)
        );
        assert_eq!(
            store
                .device_group_message_kind_by_event("bb", "e1")
                .unwrap(),
            None
        );
        assert!(store.has_device_group_message_event("aa", "e1").unwrap());
        assert!(!store.has_device_group_message_event("bb", "e1").unwrap());
        assert_eq!(store.device_group_message_kind("bb", "m9").unwrap(), None);
        assert_eq!(
            store.device_group_message_event_id("bb", "m9").unwrap(),
            None
        );
        // A known message id stays.
        store
            .note_device_group_message_ids(&[("aa".into(), "e1".into(), "m2".into())])
            .unwrap();
        store
            .record_device_group_message("aa", "e1", None, 475, 11)
            .unwrap();
        assert_eq!(
            store.device_group_message_kind("aa", "m1").unwrap(),
            Some(475)
        );
        assert_eq!(store.device_group_message_kind("aa", "m2").unwrap(), None);

        store
            .record_device_group_message("aa", "e2", Some("m3"), 476, 12)
            .unwrap();
        assert_eq!(
            store.device_group_message_kind("aa", "m3").unwrap(),
            Some(476)
        );
        assert_eq!(store.device_group_message_kind("bb", "m3").unwrap(), None);

        // `delete_unidentified_device_group_message_by_event` removes only
        // pending `message_id_hex IS NULL` rows, preserving already-published
        // rows that share `(group_id_hex, app_event_id)`.
        store
            .record_device_group_message("aa", "pending-only", None, 478, 300)
            .unwrap();
        assert!(
            store
                .device_group_messages()
                .unwrap()
                .iter()
                .any(|(group, _, message_id, _)| group == "aa" && message_id.is_none())
        );
        store
            .delete_unidentified_device_group_message_by_event("aa", "e2")
            .unwrap();
        assert_eq!(
            store.device_group_message_kind("aa", "m3").unwrap(),
            Some(476),
            "identified row must not be deleted by unidentified pre-publish cleanup"
        );
        store
            .delete_unidentified_device_group_message_by_event("aa", "pending-only")
            .unwrap();
        assert!(
            !store
                .device_group_messages()
                .unwrap()
                .iter()
                .any(|(group, _, message_id, _)| group == "aa" && message_id.is_none())
        );
        assert!(
            !store
                .has_device_group_message_event("aa", "pending-only")
                .unwrap()
        );
    }

    #[test]
    fn rows_go_after_a_week_and_beyond_the_cap() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        store
            .record_device_group_message("aa", "old", Some("m0"), 475, DAY)
            .unwrap();
        store
            .record_device_group_message("aa", "kept", Some("m1"), 475, 2 * DAY)
            .unwrap();
        store
            .record_device_group_message("aa", "new", Some("m2"), 475, 8 * DAY + 1)
            .unwrap();
        assert_eq!(store.device_group_message_kind("aa", "m0").unwrap(), None);
        assert_eq!(
            store.device_group_message_kind("aa", "m1").unwrap(),
            Some(475)
        );

        // Fill to one under the cap, all newer than `m2`; the record that
        // follows reaches the cap and drops the oldest rows.
        store
            .lock()
            .unwrap()
            .execute(
                "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
                 INSERT INTO device_group_messages
                     (group_id_hex, app_event_id, message_id_hex, kind, recorded_at)
                 SELECT 'aa', 'e' || i, 'n' || i, 476, ?2 FROM n",
                params![MAX_DEVICE_GROUP_MESSAGES - 1, u64_to_i64(9 * DAY).unwrap()],
            )
            .unwrap();
        store
            .record_device_group_message("aa", "e0", Some("n0"), 476, 9 * DAY)
            .unwrap();
        assert_eq!(store.device_group_message_kind("aa", "m1").unwrap(), None);
        assert_eq!(store.device_group_message_kind("aa", "m2").unwrap(), None);
        for kept in ["n0", "n1"] {
            assert_eq!(
                store.device_group_message_kind("aa", kept).unwrap(),
                Some(476)
            );
        }
    }

    #[test]
    fn delete_and_lookup_device_group_message_by_event_are_scoped_to_group_and_event() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        store
            .record_device_group_message("aa", "ev-1", Some("m1"), 459, 100)
            .unwrap();
        store
            .record_device_group_message("aa", "ev-2", Some("m2"), 460, 101)
            .unwrap();
        store
            .record_device_group_message("bb", "ev-1", Some("m3"), 459, 102)
            .unwrap();
        assert_eq!(
            store
                .device_group_message_info_by_event("aa", "ev-1")
                .unwrap(),
            Some((Some("m1".to_owned()), 459))
        );
        store
            .delete_device_group_message_by_event("aa", "ev-1")
            .unwrap();
        assert_eq!(
            store
                .device_group_message_info_by_event("aa", "ev-1")
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .device_group_message_info_by_event("aa", "ev-2")
                .unwrap(),
            Some((Some("m2".to_owned()), 460))
        );
        assert_eq!(
            store
                .device_group_message_info_by_event("bb", "ev-1")
                .unwrap(),
            Some((Some("m3".to_owned()), 459))
        );
    }
}
