//! Migration 0281: bind `history_delivery_sends` rows to the specific
//! `history_deliveries_owed` instance (`owed_at`, `owed_revision`) that
//! produced each send (`mdk#5232`).
//!
//! When retention deletes an expired `history_deliveries_owed` row while
//! keeping a still-retrying `history_delivery_sends` mapping, a fresh
//! replacement owed row for the same `(group_id_hex, receiver_slot_hex)` could
//! later be created before the old carrier settles terminally. Recording
//! `owed_at` and `owed_revision` on `history_delivery_sends` (with `owed_at = -1`
//! marking rows detached from an expired, forgotten, or replaced owed row)
//! prevents a stale send failure from mutating or being attributed to a newer
//! replacement owed row.
//!
//! Schema 280 did not store `owed_revision` on `history_delivery_sends`, and
//! `revision > 0` can mean either a retry of the same owed row (keeping its
//! original `owed_at`) or a later replacement. Existing rows are therefore
//! bound using the bracketing timestamps: `o.sent_at IS NOT NULL`,
//! `recorded_at <= o.sent_at`, and either `o.owed_at < recorded_at` (covering
//! both `revision = 0` and retries with `revision > 0`) or
//! `o.revision = 0 AND o.owed_at = recorded_at`. Ambiguous rows (already
//! unsent, same-second `revision > 0` replacements, backward-clock-skew
//! replacements with `recorded_at > o.sent_at`, replacements with a newer
//! `owed_at`, or orphaned sends) are detached to `(-1, NULL)`.
//!
//! For any pre-upgrade sent row (`o.sent_at IS NOT NULL`) that still has an
//! ambiguous `history_delivery_sends` mapping detached by Statement 1
//! (`s.owed_at = -1`) — covering same-second `revision > 0` replacements
//! (`s.recorded_at = o.owed_at <= o.sent_at`, including multi-bundle inline
//! transfers), backward wall-clock adjustments between recording and marking
//! sent (`s.recorded_at > o.sent_at`), backward adjustments after `owed_at`
//! (`o.sent_at < o.owed_at`), and single small backward clock steps where
//! normal wall-clock progress catches up before `mark_history_delivery_sent`
//! (`s.recorded_at < o.owed_at <= o.sent_at`) — detaching the legacy mapping
//! alone would drop the delivery if that carrier later fails with zero relay
//! acknowledgements. Every such row therefore receives a conservative one-time
//! requeue (`sent_at = NULL, revision = revision + 1`, preserving `owed_at` so
//! normal retention expiry still applies, and clamping any future
//! `blossom_due_at > sent_at` down to `sent_at` so a backward clock jump cannot
//! strand a Blossom retry past expiry) while leaving all prior-revision
//! `history_delivery_sends` mappings for those requeued rows detached at
//! `(-1, NULL)` (at worst one idempotent extra send for a pre-upgrade
//! replacement that still carried an older receipt). Any late failure of a
//! detached send therefore returns `Expired` without mutating the requeued
//! row.

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "ALTER TABLE history_delivery_sends ADD COLUMN owed_at INTEGER;
         ALTER TABLE history_delivery_sends ADD COLUMN owed_revision INTEGER;
         UPDATE history_delivery_sends
         SET owed_at = COALESCE(
                 (SELECT o.owed_at
                  FROM history_deliveries_owed o
                  WHERE o.group_id_hex = history_delivery_sends.group_id_hex
                    AND o.receiver_slot_hex = history_delivery_sends.receiver_slot_hex
                    AND o.sent_at IS NOT NULL
                    AND history_delivery_sends.recorded_at <= o.sent_at
                    AND (
                        o.owed_at < history_delivery_sends.recorded_at
                        OR (o.revision = 0 AND o.owed_at = history_delivery_sends.recorded_at)
                    )),
                 -1
             ),
             owed_revision = (
                 SELECT o.revision
                 FROM history_deliveries_owed o
                 WHERE o.group_id_hex = history_delivery_sends.group_id_hex
                   AND o.receiver_slot_hex = history_delivery_sends.receiver_slot_hex
                   AND o.sent_at IS NOT NULL
                   AND history_delivery_sends.recorded_at <= o.sent_at
                   AND (
                       o.owed_at < history_delivery_sends.recorded_at
                       OR (o.revision = 0 AND o.owed_at = history_delivery_sends.recorded_at)
                   )
             );
         UPDATE history_deliveries_owed
         SET blossom_due_at = CASE
                 WHEN blossom_due_at > sent_at THEN sent_at
                 ELSE blossom_due_at
             END,
             sent_at = NULL,
             revision = revision + 1
         WHERE sent_at IS NOT NULL
           AND EXISTS (
               SELECT 1
               FROM history_delivery_sends s
               WHERE s.group_id_hex = history_deliveries_owed.group_id_hex
                 AND s.receiver_slot_hex = history_deliveries_owed.receiver_slot_hex
                 AND s.owed_at = -1
           );
         UPDATE history_delivery_sends
         SET owed_at = -1,
             owed_revision = NULL
         WHERE owed_at >= 0
           AND EXISTS (
               SELECT 1
               FROM history_deliveries_owed o
               WHERE o.group_id_hex = history_delivery_sends.group_id_hex
                 AND o.receiver_slot_hex = history_delivery_sends.receiver_slot_hex
                 AND o.sent_at IS NULL
                 AND o.owed_at = history_delivery_sends.owed_at
                 AND o.revision != history_delivery_sends.owed_revision
           );",
    )
    .storage()
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::fixtures::schema_at;
    use crate::base::migrations::run_through;

    #[test]
    fn migration_0281_binds_matching_rows_and_detaches_unmatched_or_newer_rows() {
        let mut conn = schema_at(280);
        // 1. Unreplaced sent pre-upgrade row (`revision = 0`, `owed_at <= recorded_at <= sent_at`)
        //    -> bound to `(900, 0)`.
        conn.execute(
            "INSERT INTO history_deliveries_owed
                 (group_id_hex, receiver_slot_hex, owed_at, sent_at, revision)
             VALUES ('aa', 's1', 900, 1005, 0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO history_delivery_sends
                 (app_event_id, group_id_hex, receiver_slot_hex, recorded_at)
             VALUES ('matched-send', 'aa', 's1', 1000)",
            [],
        )
        .unwrap();
        // 2. Unmatched pre-upgrade send (owed row already gone) -> detached `(-1, NULL)`.
        conn.execute(
            "INSERT INTO history_delivery_sends
                 (app_event_id, group_id_hex, receiver_slot_hex, recorded_at)
             VALUES ('orphan-send', 'bb', 's2', 1000)",
            [],
        )
        .unwrap();
        // 3. Replaced pre-upgrade send (current owed row is unsent / newer) -> detached `(-1, NULL)`.
        conn.execute(
            "INSERT INTO history_deliveries_owed
                 (group_id_hex, receiver_slot_hex, owed_at, sent_at, revision)
             VALUES ('cc', 's3', 2000, NULL, 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO history_delivery_sends
                 (app_event_id, group_id_hex, receiver_slot_hex, recorded_at)
             VALUES ('replaced-send', 'cc', 's3', 1000)",
            [],
        )
        .unwrap();
        // 4. Backward clock movement (`owed_at = 900 <= 1000`, but
        //    `sent_at = 950 < recorded_at = 1000`, with a future Blossom retry
        //    timestamp `blossom_due_at = 5000 > sent_at`) -> detached
        //    `(-1, NULL)`, requeued once (`sent_at = NULL`, `revision = 1`),
        //    and `blossom_due_at` clamped down to `sent_at = 950` so a future
        //    Blossom timestamp cannot strand retries past retention expiry.
        conn.execute(
            "INSERT INTO history_deliveries_owed
                 (group_id_hex, receiver_slot_hex, owed_at, sent_at, revision, blossom_due_at)
             VALUES ('dd', 's4', 900, 950, 0, 5000)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO history_delivery_sends
                 (app_event_id, group_id_hex, receiver_slot_hex, recorded_at)
             VALUES ('clock-skew-send', 'dd', 's4', 1000)",
            [],
        )
        .unwrap();
        // 4b. Backward clock movement after `owed_at` was stamped
        //     (`recorded_at = 950 <= sent_at = 960 < owed_at = 1000`) ->
        //     detached `(-1, NULL)` and requeued once (`sent_at = NULL`,
        //     `revision = 1`) so a legitimate send across an earlier backward
        //     clock step cannot be lost on 0-ack failure.
        conn.execute(
            "INSERT INTO history_deliveries_owed
                 (group_id_hex, receiver_slot_hex, owed_at, sent_at, revision)
             VALUES ('33', 's9', 1000, 960, 0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO history_delivery_sends
                 (app_event_id, group_id_hex, receiver_slot_hex, recorded_at)
             VALUES ('clock-skew-before-record-send', '33', 's9', 950)",
            [],
        )
        .unwrap();
        // 4c. Single small backward clock step before recording followed by
        //     normal wall-clock progress before `mark_history_delivery_sent`
        //     (`recorded_at = 999 < owed_at = 1000 <= sent_at = 1001`,
        //     `revision = 0`) -> detached `(-1, NULL)` and conservatively
        //     requeued once (`sent_at = NULL`, `revision = 1`) preserving
        //     original `owed_at = 1000`.
        conn.execute(
            "INSERT INTO history_deliveries_owed
                 (group_id_hex, receiver_slot_hex, owed_at, sent_at, revision)
             VALUES ('44', 's10', 1000, 1001, 0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO history_delivery_sends
                 (app_event_id, group_id_hex, receiver_slot_hex, recorded_at)
             VALUES ('clock-skew-small-step-send', '44', 's10', 999)",
            [],
        )
        .unwrap();
        // 5. Same-second upsert replacement (`revision = 1` at same timestamp 1000)
        //    -> legacy mapping detached `(-1, NULL)`, and the owed row receives a
        //    one-time requeue (`sent_at = NULL`, `revision = 2`) so a later
        //    zero-ack terminal failure cannot drop the delivery.
        conn.execute(
            "INSERT INTO history_deliveries_owed
                 (group_id_hex, receiver_slot_hex, owed_at, sent_at, revision)
             VALUES ('ee', 's5', 1000, 1000, 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO history_delivery_sends
                 (app_event_id, group_id_hex, receiver_slot_hex, recorded_at)
             VALUES ('same-second-replaced-send', 'ee', 's5', 1000)",
            [],
        )
        .unwrap();
        // 5b. Multi-bundle transfer where bundle 1 queued in the same second as
        //     `owed_at` and bundle 2 queued later (`recorded_at = 1002 <= 1005`)
        //     -> the owed row STILL receives a one-time requeue `(1000, NULL, 2)`
        //     and statement 3 detaches bundle 2 to `(-1, NULL)` alongside
        //     bundle 1 so a zero-ack terminal failure on either bundle cannot
        //     drop part of the history or double-bump the requeued row.
        conn.execute(
            "INSERT INTO history_deliveries_owed
                 (group_id_hex, receiver_slot_hex, owed_at, sent_at, revision)
             VALUES ('22', 's8', 1000, 1005, 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO history_delivery_sends
                 (app_event_id, group_id_hex, receiver_slot_hex, recorded_at)
             VALUES ('same-second-bundle-1', '22', 's8', 1000)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO history_delivery_sends
                 (app_event_id, group_id_hex, receiver_slot_hex, recorded_at)
             VALUES ('later-bundle-2', '22', 's8', 1002)",
            [],
        )
        .unwrap();
        // 6. Retry of an earlier owed row (`revision = 1`, `owed_at = 900 < recorded_at = 1000 <= sent_at = 1005`)
        //    -> preserved and bound to `(900, 1)`.
        conn.execute(
            "INSERT INTO history_deliveries_owed
                 (group_id_hex, receiver_slot_hex, owed_at, sent_at, revision)
             VALUES ('ff', 's6', 900, 1005, 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO history_delivery_sends
                 (app_event_id, group_id_hex, receiver_slot_hex, recorded_at)
             VALUES ('retry-send', 'ff', 's6', 1000)",
            [],
        )
        .unwrap();
        // 7. Newer replacement already sent (`owed_at = 2000 > recorded_at = 1000`, `revision = 1`)
        //    -> stale receipt detached `(-1, NULL)`; because schema 280 cannot
        //    distinguish `recorded_at < owed_at <= sent_at` from a single
        //    backward clock step, the owed row also receives one conservative
        //    requeue `(2000, NULL, 2)` preserving its original expiry.
        conn.execute(
            "INSERT INTO history_deliveries_owed
                 (group_id_hex, receiver_slot_hex, owed_at, sent_at, revision)
             VALUES ('11', 's7', 2000, 2005, 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO history_delivery_sends
                 (app_event_id, group_id_hex, receiver_slot_hex, recorded_at)
             VALUES ('replaced-already-sent', '11', 's7', 1000)",
            [],
        )
        .unwrap();

        run_through(&mut conn, 281).unwrap();

        let query = |id: &str| -> (Option<i64>, Option<i64>) {
            conn.query_row(
                "SELECT owed_at, owed_revision
                 FROM history_delivery_sends
                 WHERE app_event_id = ?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap()
        };
        assert_eq!(query("matched-send"), (Some(900), Some(0)));
        assert_eq!(query("orphan-send"), (Some(-1), None));
        assert_eq!(query("replaced-send"), (Some(-1), None));
        assert_eq!(query("clock-skew-send"), (Some(-1), None));
        assert_eq!(query("clock-skew-before-record-send"), (Some(-1), None));
        assert_eq!(query("clock-skew-small-step-send"), (Some(-1), None));
        assert_eq!(query("same-second-replaced-send"), (Some(-1), None));
        assert_eq!(query("same-second-bundle-1"), (Some(-1), None));
        assert_eq!(query("later-bundle-2"), (Some(-1), None));
        assert_eq!(query("retry-send"), (Some(900), Some(1)));
        assert_eq!(query("replaced-already-sent"), (Some(-1), None));

        let owed_state = |group: &str, slot: &str| -> (i64, Option<i64>, i64, Option<i64>) {
            conn.query_row(
                "SELECT owed_at, sent_at, revision, blossom_due_at
                 FROM history_deliveries_owed
                 WHERE group_id_hex = ?1 AND receiver_slot_hex = ?2",
                [group, slot],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap()
        };
        assert_eq!(
            owed_state("dd", "s4"),
            (900, None, 1, Some(950)),
            "backward clock-step row (recorded_at > sent_at) must be requeued once with blossom_due_at clamped to sent_at"
        );
        assert_eq!(
            owed_state("33", "s9"),
            (1000, None, 1, None),
            "backward clock-step row (recorded_at <= sent_at < owed_at) must be requeued once"
        );
        assert_eq!(
            owed_state("44", "s10"),
            (1000, None, 1, None),
            "small backward clock-step row (recorded_at < owed_at <= sent_at) must be requeued once"
        );
        assert_eq!(
            owed_state("ee", "s5"),
            (1000, None, 2, None),
            "ambiguous same-second revision > 0 owed row must be requeued once"
        );
        assert_eq!(
            owed_state("22", "s8"),
            (1000, None, 2, None),
            "multi-bundle transfer with a same-second bundle must also be requeued once"
        );
        assert_eq!(
            owed_state("aa", "s1"),
            (900, Some(1005), 0, None),
            "unambiguous bound row must stay sent"
        );
        assert_eq!(
            owed_state("ff", "s6"),
            (900, Some(1005), 1, None),
            "strictly newer retry row must stay sent"
        );
        assert_eq!(
            owed_state("11", "s7"),
            (2000, None, 2, None),
            "sent row with an ambiguous detached receipt receives a conservative one-time requeue"
        );
    }

    #[test]
    fn migration_0281_same_second_replacement_preserves_retry_after_terminal_zero_ack_failure() {
        use crate::{
            HistoryDeliveryReoweOutcome, SqlCipherHardening, SqlCipherKey, SqliteAccountStorage,
            open_hardened_sqlcipher,
        };
        use tempfile::tempdir;

        let dir = tempdir().unwrap();
        let db_path = dir.path().join("upgrade-281.sqlite3");
        let key = SqlCipherKey::raw([0x71; 32]);
        {
            fs_private::ensure_private_db_files(&db_path).unwrap();
            let mut conn = rusqlite::Connection::open(&db_path).unwrap();
            open_hardened_sqlcipher(&conn, &key, SqlCipherHardening::live_cache()).unwrap();
            run_through(&mut conn, 280).unwrap();
            conn.execute(
                "INSERT INTO history_deliveries_owed
                     (group_id_hex, receiver_slot_hex, owed_at, sent_at, revision)
                 VALUES ('ee', 's5', 1000, 1000, 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO history_delivery_sends
                     (app_event_id, group_id_hex, receiver_slot_hex, recorded_at)
                 VALUES ('same-second-carrier', 'ee', 's5', 1000)",
                [],
            )
            .unwrap();
            // Multi-bundle case: bundle 1 queued at `owed_at = 1000` and bundle
            // 2 queued at `1002` before `sent_at = 1005`.
            conn.execute(
                "INSERT INTO history_deliveries_owed
                     (group_id_hex, receiver_slot_hex, owed_at, sent_at, revision)
                 VALUES ('22', 's8', 1000, 1005, 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO history_delivery_sends
                     (app_event_id, group_id_hex, receiver_slot_hex, recorded_at)
                 VALUES ('multi-bundle-1', '22', 's8', 1000),
                        ('multi-bundle-2', '22', 's8', 1002)",
                [],
            )
            .unwrap();
            // Backward wall-clock adjustment between recording the send
            // (`1000`) and marking it sent (`950`), with a future Blossom
            // retry timestamp (`blossom_due_at = 5000`).
            conn.execute(
                "INSERT INTO history_deliveries_owed
                     (group_id_hex, receiver_slot_hex, owed_at, sent_at, revision, blossom_due_at)
                 VALUES ('dd', 's4', 900, 950, 0, 5000)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO history_delivery_sends
                     (app_event_id, group_id_hex, receiver_slot_hex, recorded_at)
                 VALUES ('clock-skew-carrier', 'dd', 's4', 1000)",
                [],
            )
            .unwrap();
            // Backward wall-clock adjustment after `owed_at` was stamped
            // (`recorded_at = 950 <= sent_at = 960 < owed_at = 1000`).
            conn.execute(
                "INSERT INTO history_deliveries_owed
                     (group_id_hex, receiver_slot_hex, owed_at, sent_at, revision)
                 VALUES ('33', 's9', 1000, 960, 0)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO history_delivery_sends
                     (app_event_id, group_id_hex, receiver_slot_hex, recorded_at)
                 VALUES ('clock-skew-before-record-carrier', '33', 's9', 950)",
                [],
            )
            .unwrap();
            // Single small backward clock step before recording followed by
            // normal time progression (`recorded_at = 999 < owed_at = 1000 <=
            // sent_at = 1001`, `revision = 0`).
            conn.execute(
                "INSERT INTO history_deliveries_owed
                     (group_id_hex, receiver_slot_hex, owed_at, sent_at, revision)
                 VALUES ('44', 's10', 1000, 1001, 0)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO history_delivery_sends
                     (app_event_id, group_id_hex, receiver_slot_hex, recorded_at)
                 VALUES ('clock-skew-small-step-carrier', '44', 's10', 999)",
                [],
            )
            .unwrap();
        }

        // Opening through `SqliteAccountStorage::open_encrypted` runs migration 0281.
        let account = SqliteAccountStorage::open_encrypted(&db_path, &key).unwrap();
        let store = account.app_storage();
        // Legacy carriers fail terminally with zero relay acknowledgements:
        // their detached send mappings are consumed cleanly, while all five
        // one-time requeued owed rows stay unsent and ready to retry (with the
        // Blossom row's future `blossom_due_at` clamped so it is immediately due).
        assert_eq!(
            store
                .owe_history_delivery_again_if_unexpired("same-second-carrier", 1010, |_| None)
                .unwrap(),
            HistoryDeliveryReoweOutcome::Expired
        );
        assert_eq!(
            store
                .owe_history_delivery_again_if_unexpired("multi-bundle-1", 1010, |_| None)
                .unwrap(),
            HistoryDeliveryReoweOutcome::Expired
        );
        // Bundle 2 was also detached to `(-1, NULL)` when its owed row was
        // requeued, so its late failure returns `Expired` and leaves the
        // requeued revision 2 row intact without double-bumping it.
        assert_eq!(
            store
                .owe_history_delivery_again_if_unexpired("multi-bundle-2", 1010, |_| None)
                .unwrap(),
            HistoryDeliveryReoweOutcome::Expired
        );
        assert_eq!(
            store
                .owe_history_delivery_again_if_unexpired("clock-skew-carrier", 1010, |_| None)
                .unwrap(),
            HistoryDeliveryReoweOutcome::Expired
        );
        assert_eq!(
            store
                .owe_history_delivery_again_if_unexpired(
                    "clock-skew-before-record-carrier",
                    1010,
                    |_| None,
                )
                .unwrap(),
            HistoryDeliveryReoweOutcome::Expired
        );
        assert_eq!(
            store
                .owe_history_delivery_again_if_unexpired(
                    "clock-skew-small-step-carrier",
                    1010,
                    |_| None,
                )
                .unwrap(),
            HistoryDeliveryReoweOutcome::Expired
        );
        assert_eq!(
            store
                .history_delivery_send_destination("same-second-carrier")
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .history_delivery_send_destination("multi-bundle-1")
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .history_delivery_send_destination("multi-bundle-2")
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .history_delivery_send_destination("clock-skew-carrier")
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .history_delivery_send_destination("clock-skew-before-record-carrier")
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .history_delivery_send_destination("clock-skew-small-step-carrier")
                .unwrap(),
            None
        );
        assert!(
            store.device_group_work_owed(1010).unwrap(),
            "worker due query must still see retryable unsent history work after detached terminal failure"
        );
        let unsent = store.unsent_history_deliveries().unwrap();
        assert_eq!(unsent.len(), 5);
        assert_eq!(
            unsent
                .iter()
                .map(|row| (
                    row.group_id_hex.as_str(),
                    row.receiver_slot_hex.as_str(),
                    row.owed_at,
                    row.revision,
                    row.blossom_due_at,
                ))
                .collect::<Vec<_>>(),
            vec![
                ("dd", "s4", 900, 1, Some(950)),
                ("22", "s8", 1000, 2, None),
                ("33", "s9", 1000, 1, None),
                ("44", "s10", 1000, 1, None),
                ("ee", "s5", 1000, 2, None),
            ]
        );
        let due_blossom = store.due_blossom_history_deliveries(1010).unwrap();
        assert_eq!(
            due_blossom
                .iter()
                .map(|row| (
                    row.group_id_hex.as_str(),
                    row.receiver_slot_hex.as_str(),
                    row.owed_at,
                    row.revision,
                    row.blossom_due_at,
                ))
                .collect::<Vec<_>>(),
            vec![("dd", "s4", 900, 1, Some(950))]
        );
    }
}
