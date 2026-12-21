//! The account's sign-ins this device does not recognize (mdk#2628 item 3.2).
//! See migration 0131 for the columns.
//!
//! The app decides which slots are unrecognized; this module keeps what each
//! check found and this device's answers. Every check is one transaction, and
//! the first one takes the baseline in the same transaction as its rows.

use std::collections::BTreeSet;

use crate::base::connection::CachedSql;
use crate::{PqKeyHash, SqliteAppStorage, SqliteResultExt, i64_to_u64, u64_to_i64};
use cgka_traits::storage::{StorageError, StorageResult};
use rusqlite::{OptionalExtension, params};

/// This device's answer to a sign-in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignInAnswer {
    Unanswered,
    /// Listed as unrecognized, with no prompt.
    NotNow,
    /// Not this account's user. The rejection names the slot alone.
    Rejected,
    /// Answered on another device and seen here, or a rejection that a link
    /// of the slot ended.
    Dismissed,
}

impl SignInAnswer {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Unanswered => "none",
            Self::NotNow => "not_now",
            Self::Rejected => "rejected",
            Self::Dismissed => "dismissed",
        }
    }

    fn parse(value: &str) -> StorageResult<Self> {
        Ok(match value {
            "none" => Self::Unanswered,
            "not_now" => Self::NotNow,
            "rejected" => Self::Rejected,
            "dismissed" => Self::Dismissed,
            _ => return Err(StorageError::Backend("unknown sign-in answer".into())),
        })
    }
}

/// The `0x8011` key a sign-in's newest KeyPackage carries (mdk#4241).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignInPqKey {
    /// Recorded before migration 0255, and not published again since.
    NotRecorded,
    /// The KeyPackage carries no `0x8011`.
    Absent,
    /// SHA-256 of the `ML-DSA-44` key it carries.
    Key(PqKeyHash),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignInRecord {
    pub slot_id_hex: String,
    /// This device's first check found it.
    pub before_this_device: bool,
    /// The newest publication's self-reported client name; empty when it
    /// carried none.
    pub client: String,
    pub appeared_at: u64,
    pub last_published_at: u64,
    pub key_package_event_id_hex: String,
    pub key_package_ref_hex: String,
    /// Cleared once a complete read found no valid publication in the slot,
    /// fresh or not, and set again only by a complete read that finds one.
    pub signed_in: bool,
    pub answer: SignInAnswer,
    pub answered_at: Option<u64>,
    /// A rejection the device group's roster does not record yet.
    pub roster_pending: bool,
    /// Decoded MLS ciphersuite id carried by the latest observed KeyPackage.
    pub ciphersuite: u16,
    pub pq_key: SignInPqKey,
    /// The signature key of the leaf the newest KeyPackage builds, which names
    /// every message that leaf sends. `None` for a row recorded before it was
    /// kept, until the slot publishes again.
    pub leaf_signature_key: Option<Vec<u8>>,
}

/// One unrecognized slot's newest fresh, valid publication, as a check found
/// it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedSignIn {
    pub slot_id_hex: String,
    pub client: String,
    pub published_at: u64,
    pub key_package_event_id_hex: String,
    pub key_package_ref_hex: String,
    /// Decoded MLS ciphersuite id carried by this KeyPackage.
    pub ciphersuite: u16,
    /// SHA-256 of the `0x8011` key this KeyPackage carries, if any.
    pub pq_key_hash: Option<PqKeyHash>,
    /// The signature key of the leaf this KeyPackage builds.
    pub leaf_signature_key: Vec<u8>,
}

/// What one check of the account's KeyPackages found.
#[derive(Clone, Copy, Debug)]
pub struct SignInCheck<'a> {
    pub unrecognized: &'a [ObservedSignIn],
    /// Every slot the check found a valid publication in, fresh or not,
    /// recognized or not.
    pub present_slots: &'a BTreeSet<String>,
    /// Every slot the read returned, whether or not its publication counted.
    /// The first check keeps them as the baseline.
    pub returned_slots: &'a BTreeSet<String>,
    /// Whether the read was complete. Only a complete read changes
    /// `signed_in`.
    pub complete: bool,
    pub now: u64,
}

const COLUMNS: &str = "slot_id_hex, before_this_device, client, appeared_at, last_published_at,
     key_package_event_id_hex, key_package_ref_hex, signed_in, answer, answered_at,
     roster_pending, ciphersuite, pq_key_hash, leaf_signature_key";

impl SqliteAppStorage {
    /// When this device's first check took the baseline, if one has.
    pub fn sign_in_baseline(&self) -> StorageResult<Option<u64>> {
        self.lock()?
            .query_row_cached(
                "SELECT taken_at FROM account_sign_in_baseline WHERE id = 1",
                [],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .storage()?
            .map(i64_to_u64)
            .transpose()
    }

    /// Record one check: take the baseline if none is taken, so every slot
    /// this check's read returned is a device that was here before this one,
    /// whenever it counts; add or refresh each unrecognized slot; and, on a
    /// complete read only, mark every listed slot in `present_slots`, now
    /// recognized or not, as signed in and every slot missing from it as no
    /// longer signed in. Returns whether anything a host shows changed.
    pub fn record_sign_in_check(&self, check: &SignInCheck<'_>) -> StorageResult<bool> {
        let now = u64_to_i64(check.now)?;
        self.with_write_tx(|tx| {
            let baseline_taken: bool = tx
                .query_row_cached(
                    "SELECT EXISTS(SELECT 1 FROM account_sign_in_baseline)",
                    [],
                    |row| row.get(0),
                )
                .storage()?;
            if !baseline_taken {
                tx.execute_cached(
                    "INSERT INTO account_sign_in_baseline (id, taken_at) VALUES (1, ?1)",
                    params![now],
                )
                .storage()?;
                for slot in check.returned_slots {
                    tx.execute_cached(
                        "INSERT OR IGNORE INTO account_sign_in_baseline_slots (slot_id_hex)
                         VALUES (?1)",
                        params![slot],
                    )
                    .storage()?;
                }
            }
            let mut changed = false;
            for observed in check.unrecognized {
                let published_at = u64_to_i64(observed.published_at)?;
                let removed_device: bool = tx
                    .query_row_cached(
                        "SELECT EXISTS(SELECT 1 FROM account_sign_in_removals
                             WHERE slot_id_hex = ?1 AND removed_at >= ?2)",
                        params![observed.slot_id_hex, published_at],
                        |row| row.get(0),
                    )
                    .storage()?;
                if removed_device {
                    continue;
                }
                changed |= tx
                    .execute_cached(
                        UPSERT_SIGN_IN,
                        params![
                            observed.slot_id_hex,
                            !baseline_taken,
                            observed.client,
                            published_at,
                            now,
                            observed.key_package_event_id_hex,
                            observed.key_package_ref_hex,
                            i64::from(observed.ciphersuite),
                            observed
                                .pq_key_hash
                                .as_ref()
                                .map_or(&[][..], |hash| &hash[..]),
                            observed.leaf_signature_key,
                        ],
                    )
                    .storage()?
                    != 0;
            }
            if check.complete {
                for slot in check.present_slots {
                    changed |= tx
                        .execute_cached(
                            "UPDATE account_sign_ins SET signed_in = 1
                             WHERE slot_id_hex = ?1 AND signed_in = 0",
                            params![slot],
                        )
                        .storage()?
                        != 0;
                }
                let signed_in: Vec<String> = {
                    let mut stmt = tx
                        .prepare_cached(
                            "SELECT slot_id_hex FROM account_sign_ins WHERE signed_in = 1",
                        )
                        .storage()?;
                    stmt.query_map([], |row| row.get(0))
                        .storage()?
                        .collect::<Result<_, _>>()
                        .storage()?
                };
                for slot in signed_in
                    .iter()
                    .filter(|slot| !check.present_slots.contains(*slot))
                {
                    tx.execute_cached(
                        "UPDATE account_sign_ins SET signed_in = 0 WHERE slot_id_hex = ?1",
                        params![slot],
                    )
                    .storage()?;
                    changed = true;
                }
            }
            Ok(changed)
        })
    }

    /// Remove previously-unpaired secondary sign-in rows once a check pairs them
    /// with a primary device (`PairedSecondary`). Matches both the slot id and
    /// the paired non-default ciphersuite so a stored decoded `0x0001` sign-in
    /// row in that slot is never deleted. Returns whether any row went.
    pub fn dismiss_paired_secondary_sign_ins(
        &self,
        slots: &[(String, u16)],
    ) -> StorageResult<bool> {
        if slots.is_empty() {
            return Ok(false);
        }
        self.with_write_tx(|tx| {
            let mut changed = false;
            for (slot_id_hex, ciphersuite) in slots {
                if *ciphersuite == cgka_traits::DEFAULT_CIPHERSUITE_ID {
                    continue;
                }
                changed |= tx
                    .execute_cached(
                        "DELETE FROM account_sign_ins
                         WHERE slot_id_hex = ?1
                           AND ciphersuite = ?2
                           AND ciphersuite != ?3
                           AND answer != 'rejected'",
                        params![
                            slot_id_hex,
                            i64::from(*ciphersuite),
                            i64::from(cgka_traits::DEFAULT_CIPHERSUITE_ID),
                        ],
                    )
                    .storage()?
                    != 0;
            }
            Ok(changed)
        })
    }

    /// Record each of `removed`, a slot the trusted roster records as
    /// `removed` with the time through which a publication there is the
    /// removed device's: the user linked that device and then removed it.
    /// The slot's sign-in, unless this device rejected it or it holds a later
    /// publication, is answered by that link and removal and goes, and a
    /// later check adds none for a publication no later than that time,
    /// after the roster drops the record too. A later publication is a new
    /// sign-in. Returns whether a sign-in went.
    pub fn record_sign_in_removals(&self, removed: &[(String, u64)]) -> StorageResult<bool> {
        if removed.is_empty() {
            return Ok(false);
        }
        self.with_write_tx(|tx| {
            let mut changed = false;
            for (slot_id_hex, removed_at) in removed {
                // A time past `i64::MAX` saturates: another device wrote it.
                let removed_at = i64::try_from(*removed_at).unwrap_or(i64::MAX);
                tx.execute_cached(
                    "INSERT INTO account_sign_in_removals (slot_id_hex, removed_at) VALUES (?1, ?2)
                     ON CONFLICT(slot_id_hex) DO UPDATE SET removed_at = excluded.removed_at
                     WHERE excluded.removed_at > removed_at",
                    params![slot_id_hex, removed_at],
                )
                .storage()?;
                changed |= tx
                    .execute_cached(
                        "DELETE FROM account_sign_ins
                         WHERE slot_id_hex = ?1 AND answer != 'rejected'
                             AND last_published_at <= (SELECT removed_at FROM account_sign_in_removals
                                                       WHERE slot_id_hex = ?1)",
                        params![slot_id_hex],
                    )
                    .storage()?
                    != 0;
            }
            Ok(changed)
        })
    }

    /// Every sign-in row, the earliest to appear first.
    pub fn sign_ins(&self) -> StorageResult<Vec<SignInRecord>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(&format!(
                "SELECT {COLUMNS} FROM account_sign_ins ORDER BY appeared_at ASC, slot_id_hex ASC"
            ))
            .storage()?;
        let rows = stmt
            .query_map([], sign_in_row)
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        rows.into_iter().map(sign_in_record).collect()
    }

    pub fn sign_in(&self, slot_id_hex: &str) -> StorageResult<Option<SignInRecord>> {
        self.lock()?
            .query_row_cached(
                &format!("SELECT {COLUMNS} FROM account_sign_ins WHERE slot_id_hex = ?1"),
                params![slot_id_hex],
                sign_in_row,
            )
            .optional()
            .storage()?
            .map(sign_in_record)
            .transpose()
    }

    /// Every removed slot remembered for sign-in suppression alongside its
    /// removal timestamp.
    pub fn sign_in_removals(&self) -> StorageResult<Vec<(String, u64)>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT slot_id_hex, removed_at FROM account_sign_in_removals ORDER BY slot_id_hex ASC",
            )
            .storage()?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        rows.into_iter()
            .map(|(slot_id_hex, removed_at)| Ok((slot_id_hex, i64_to_u64(removed_at)?)))
            .collect()
    }

    /// Move the sign-in's answer from one of `from` to `to`. A rejection is
    /// pending in the roster. Returns whether the answer moved.
    pub fn answer_sign_in(
        &self,
        slot_id_hex: &str,
        from: &[SignInAnswer],
        to: SignInAnswer,
        answered_at: u64,
    ) -> StorageResult<bool> {
        if to == SignInAnswer::Unanswered {
            return Err(StorageError::Backend(
                "a sign-in answer cannot be withdrawn".into(),
            ));
        }
        let from = from
            .iter()
            .map(|answer| format!("'{}'", answer.as_str()))
            .collect::<Vec<_>>()
            .join(", ");
        let changed = self
            .lock()?
            .execute_cached(
                &format!(
                    "UPDATE account_sign_ins SET
                         answer = ?2,
                         answered_at = ?3,
                         roster_pending = ?4
                     WHERE slot_id_hex = ?1 AND answer IN ({from})"
                ),
                params![
                    slot_id_hex,
                    to.as_str(),
                    u64_to_i64(answered_at)?,
                    to == SignInAnswer::Rejected
                ],
            )
            .storage()?;
        Ok(changed != 0)
    }

    /// The device group's roster records this rejection, or cannot name its
    /// slot. Returns whether it was pending.
    pub fn settle_sign_in_rejection(&self, slot_id_hex: &str) -> StorageResult<bool> {
        let changed = self
            .lock()?
            .execute_cached(
                "UPDATE account_sign_ins SET roster_pending = 0
                 WHERE slot_id_hex = ?1 AND roster_pending = 1",
                params![slot_id_hex],
            )
            .storage()?;
        Ok(changed != 0)
    }

    /// Start this device without the devices its first check found (D54):
    /// answer Not now for every one of them still unanswered, and for any
    /// slot that check returned once it is listed later. Rejects nothing.
    /// Returns `None` before the first check, otherwise whether any answer
    /// moved.
    pub fn start_fresh(&self, now: u64) -> StorageResult<Option<bool>> {
        let now = u64_to_i64(now)?;
        self.with_write_tx(|tx| {
            let baseline = tx
                .execute_cached(
                    "UPDATE account_sign_in_baseline
                     SET started_fresh_at = COALESCE(started_fresh_at, ?1) WHERE id = 1",
                    params![now],
                )
                .storage()?;
            if baseline == 0 {
                return Ok(None);
            }
            let changed = tx
                .execute_cached(
                    "UPDATE account_sign_ins SET answer = 'not_now', answered_at = ?1
                     WHERE before_this_device = 1 AND answer = 'none'",
                    params![now],
                )
                .storage()?;
            Ok(Some(changed != 0))
        })
    }

    /// Whether this device started fresh ([`Self::start_fresh`]).
    pub fn started_fresh(&self) -> StorageResult<bool> {
        Ok(self
            .lock()?
            .query_row_cached(
                "SELECT started_fresh_at IS NOT NULL FROM account_sign_in_baseline WHERE id = 1",
                [],
                |row| row.get::<_, bool>(0),
            )
            .optional()
            .storage()?
            .unwrap_or(false))
    }

    /// Check every rejection against the roster again: the device group
    /// changed, and its roster may have lost one. Returns how many it
    /// re-armed.
    pub fn rearm_sign_in_rejections(&self) -> StorageResult<usize> {
        self.lock()?
            .execute_cached(
                "UPDATE account_sign_ins SET roster_pending = 1
                 WHERE answer = 'rejected' AND roster_pending = 0",
                [],
            )
            .storage()
    }
}

/// Add a slot, or refresh it when anything shown changes. A later
/// publication, or an equally recent one with the lower event id (the one
/// NIP-01 keeps), replaces the slot's client and KeyPackage. `appeared_at`
/// is never later than the check that first found the slot. A baseline slot
/// first listed after this device started fresh is answered Not now.
const UPSERT_SIGN_IN: &str = "INSERT INTO account_sign_ins (
         slot_id_hex, before_this_device, client, appeared_at, last_published_at,
         key_package_event_id_hex, key_package_ref_hex, signed_in, answer, answered_at,
         roster_pending, ciphersuite, pq_key_hash, leaf_signature_key)
     VALUES (
         ?1,
         ?2 OR EXISTS(SELECT 1 FROM account_sign_in_baseline_slots WHERE slot_id_hex = ?1),
         ?3, MIN(?4, ?5), ?4, ?6, ?7, 1,
         CASE WHEN (EXISTS(SELECT 1 FROM account_sign_in_baseline_slots WHERE slot_id_hex = ?1)
                 AND EXISTS(SELECT 1 FROM account_sign_in_baseline
                            WHERE started_fresh_at IS NOT NULL))
             THEN 'not_now' ELSE 'none' END,
         CASE WHEN (EXISTS(SELECT 1 FROM account_sign_in_baseline_slots WHERE slot_id_hex = ?1)
                 AND EXISTS(SELECT 1 FROM account_sign_in_baseline
                            WHERE started_fresh_at IS NOT NULL))
             THEN ?5 ELSE NULL END,
         0, ?8, ?9, ?10)
     ON CONFLICT(slot_id_hex) DO UPDATE SET
         appeared_at = MIN(appeared_at, excluded.appeared_at),
         client = CASE WHEN (excluded.last_published_at > last_published_at
                 OR (excluded.last_published_at = last_published_at
                     AND excluded.key_package_event_id_hex < key_package_event_id_hex))
             THEN excluded.client ELSE client END,
         key_package_event_id_hex = CASE WHEN (excluded.last_published_at > last_published_at
                 OR (excluded.last_published_at = last_published_at
                     AND excluded.key_package_event_id_hex < key_package_event_id_hex))
             THEN excluded.key_package_event_id_hex ELSE key_package_event_id_hex END,
         key_package_ref_hex = CASE WHEN (excluded.last_published_at > last_published_at
                 OR (excluded.last_published_at = last_published_at
                     AND excluded.key_package_event_id_hex < key_package_event_id_hex))
             THEN excluded.key_package_ref_hex ELSE key_package_ref_hex END,
         ciphersuite = CASE WHEN (excluded.last_published_at > last_published_at
                 OR (excluded.last_published_at = last_published_at
                     AND excluded.key_package_event_id_hex <= key_package_event_id_hex))
             THEN excluded.ciphersuite ELSE ciphersuite END,
         pq_key_hash = CASE WHEN (excluded.last_published_at > last_published_at
                 OR (excluded.last_published_at = last_published_at
                     AND excluded.key_package_event_id_hex <= key_package_event_id_hex))
             THEN excluded.pq_key_hash ELSE pq_key_hash END,
         leaf_signature_key = CASE WHEN (excluded.last_published_at > last_published_at
                 OR (excluded.last_published_at = last_published_at
                     AND excluded.key_package_event_id_hex <= key_package_event_id_hex))
             THEN excluded.leaf_signature_key ELSE leaf_signature_key END,
         last_published_at = MAX(last_published_at, excluded.last_published_at)
     WHERE excluded.appeared_at < appeared_at
         OR excluded.last_published_at > last_published_at
         OR (excluded.last_published_at = last_published_at
             AND excluded.key_package_event_id_hex < key_package_event_id_hex)
         OR (excluded.last_published_at = last_published_at
             AND excluded.key_package_event_id_hex = key_package_event_id_hex
             AND (ciphersuite != excluded.ciphersuite
                 OR pq_key_hash IS NOT excluded.pq_key_hash
                 OR leaf_signature_key IS NOT excluded.leaf_signature_key))";

type SignInRow = (
    String,
    bool,
    String,
    i64,
    i64,
    String,
    String,
    bool,
    String,
    Option<i64>,
    bool,
    i64,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
);

fn sign_in_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SignInRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
        row.get(11)?,
        row.get(12)?,
        row.get(13)?,
    ))
}

fn sign_in_record(
    (
        slot_id_hex,
        before_this_device,
        client,
        appeared_at,
        last_published_at,
        key_package_event_id_hex,
        key_package_ref_hex,
        signed_in,
        answer,
        answered_at,
        roster_pending,
        ciphersuite,
        pq_key_hash,
        leaf_signature_key,
    ): SignInRow,
) -> StorageResult<SignInRecord> {
    Ok(SignInRecord {
        slot_id_hex,
        before_this_device,
        client,
        appeared_at: i64_to_u64(appeared_at)?,
        last_published_at: i64_to_u64(last_published_at)?,
        key_package_event_id_hex,
        key_package_ref_hex,
        signed_in,
        answer: SignInAnswer::parse(&answer)?,
        answered_at: answered_at.map(i64_to_u64).transpose()?,
        roster_pending,
        ciphersuite: u16::try_from(ciphersuite)
            .map_err(|_| StorageError::Backend("invalid sign-in ciphersuite id".into()))?,
        pq_key: match pq_key_hash {
            None => SignInPqKey::NotRecorded,
            Some(bytes) if bytes.is_empty() => SignInPqKey::Absent,
            Some(bytes) => SignInPqKey::Key(
                bytes
                    .try_into()
                    .map_err(|_| StorageError::Backend("invalid sign-in pq key hash".into()))?,
            ),
        },
        leaf_signature_key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqliteAccountStorage;
    use SignInAnswer::*;

    fn observed(slot: &str, published_at: u64, event: &str) -> ObservedSignIn {
        ObservedSignIn {
            slot_id_hex: slot.into(),
            client: format!("client {event}"),
            published_at,
            key_package_event_id_hex: event.into(),
            key_package_ref_hex: format!("ref {event}"),
            ciphersuite: cgka_traits::DEFAULT_CIPHERSUITE_ID,
            pq_key_hash: None,
            leaf_signature_key: vec![0xAA; 32],
        }
    }

    fn check(
        store: &SqliteAppStorage,
        unrecognized: &[ObservedSignIn],
        complete: bool,
        now: u64,
    ) -> bool {
        let present = unrecognized
            .iter()
            .map(|observed| observed.slot_id_hex.clone())
            .collect();
        store
            .record_sign_in_check(&SignInCheck {
                unrecognized,
                present_slots: &present,
                returned_slots: &present,
                complete,
                now,
            })
            .unwrap()
    }

    fn sign_in(store: &SqliteAppStorage, slot: &str) -> SignInRecord {
        store.sign_in(slot).unwrap().unwrap()
    }

    fn answer(
        store: &SqliteAppStorage,
        slot: &str,
        from: &[SignInAnswer],
        to: SignInAnswer,
        at: u64,
    ) -> bool {
        store.answer_sign_in(slot, from, to, at).unwrap()
    }

    fn assert_first_slots(store: &SqliteAppStorage) {
        let rows = store.sign_ins().unwrap();
        assert_eq!(
            rows.iter()
                .map(|row| (row.slot_id_hex.as_str(), row.before_this_device))
                .collect::<Vec<_>>(),
            [("aa", true), ("bb", false)]
        );
    }

    #[test]
    fn the_first_check_takes_the_baseline() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        assert_eq!(store.sign_in_baseline().unwrap(), None);
        // A read that finds nothing still takes the baseline.
        assert!(!check(&store, &[], true, 100));
        assert_eq!(store.sign_in_baseline().unwrap(), Some(100));
        assert!(check(&store, &[observed("aa", 90, "e1")], true, 200));
        assert!(!sign_in(&store, "aa").before_this_device);

        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        assert!(check(&store, &[observed("aa", 90, "e1")], false, 100));
        assert!(check(&store, &[observed("bb", 150, "e2")], true, 200));
        assert_first_slots(&store);
        assert_eq!(store.sign_in_baseline().unwrap(), Some(100));
    }

    /// A slot the first read returned was here first even when nothing in it
    /// counted then: freshness is a publication time, which never decides.
    #[test]
    fn a_slot_the_first_check_returned_was_here_first_whenever_it_counts() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        // The first read takes the baseline but records no sign-in yet.
        assert!(
            !store
                .record_sign_in_check(&SignInCheck {
                    unrecognized: &[],
                    present_slots: &BTreeSet::new(),
                    returned_slots: &BTreeSet::from(["aa".to_owned()]),
                    complete: true,
                    now: 100,
                })
                .unwrap()
        );
        assert_eq!(store.sign_in_baseline().unwrap(), Some(100));
        assert!(store.sign_ins().unwrap().is_empty());

        assert!(check(
            &store,
            &[observed("aa", 150, "e1"), observed("bb", 150, "e2")],
            true,
            200
        ));
        assert_first_slots(&store);
    }

    #[test]
    fn a_check_keeps_the_earliest_appearance_and_the_newest_publication() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        // A publication dated after the check appeared when the check saw it.
        assert!(check(&store, &[observed("aa", 500, "e5")], true, 100));
        let row = sign_in(&store, "aa");
        assert_eq!((row.appeared_at, row.last_published_at), (100, 500));

        // An older publication moves the appearance back, not the KeyPackage.
        assert!(check(&store, &[observed("aa", 50, "e0")], true, 200));
        let row = sign_in(&store, "aa");
        assert_eq!((row.appeared_at, row.last_published_at), (50, 500));
        assert_eq!(row.key_package_event_id_hex, "e5");

        // A newer one replaces the KeyPackage and the client.
        assert!(check(&store, &[observed("aa", 600, "e6")], true, 300));
        let row = sign_in(&store, "aa");
        assert_eq!(
            (
                row.appeared_at,
                row.last_published_at,
                row.key_package_ref_hex.as_str(),
                row.client.as_str()
            ),
            (50, 600, "ref e6", "client e6")
        );
        // The same publication again changes nothing.
        assert!(!check(&store, &[observed("aa", 600, "e6")], true, 400));
        // As recent, with the lower event id, is the one NIP-01 keeps.
        assert!(check(&store, &[observed("aa", 600, "e0")], true, 400));
        assert_eq!(sign_in(&store, "aa").key_package_event_id_hex, "e0");
        assert!(!check(&store, &[observed("aa", 600, "e9")], true, 400));
    }

    #[test]
    fn only_a_complete_read_signs_a_slot_out() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        check(&store, &[observed("aa", 10, "e1")], true, 100);
        assert!(!check(&store, &[], false, 200));
        assert!(sign_in(&store, "aa").signed_in);
        // A slot the check recognized is still present.
        let present = BTreeSet::from(["aa".to_owned()]);
        let recognized = |complete, now| {
            store
                .record_sign_in_check(&SignInCheck {
                    unrecognized: &[],
                    present_slots: &present,
                    returned_slots: &present,
                    complete,
                    now,
                })
                .unwrap()
        };
        assert!(!recognized(true, 300));
        assert!(check(&store, &[], true, 400));
        assert!(!sign_in(&store, "aa").signed_in);
        assert!(check(&store, &[observed("aa", 10, "e1")], true, 500));
        assert!(sign_in(&store, "aa").signed_in);
        // A slot that returns recognized (another device linked it) is signed
        // in again, but only by a complete read.
        assert!(check(&store, &[], true, 600));
        assert!(!recognized(false, 700));
        assert!(!sign_in(&store, "aa").signed_in);
        assert!(recognized(true, 800));
        assert!(sign_in(&store, "aa").signed_in);
    }

    #[test]
    fn answers_move_only_from_the_expected_states() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        check(&store, &[observed("aa", 10, "e1")], true, 100);
        assert!(answer(&store, "aa", &[Unanswered], NotNow, 200));
        assert!(!answer(&store, "aa", &[Unanswered], NotNow, 300));
        assert!(
            store
                .answer_sign_in("aa", &[Unanswered], Unanswered, 300)
                .is_err()
        );

        // A rejection holds, even after the slot publishes another.
        assert!(answer(&store, "aa", &[Unanswered, NotNow], Rejected, 300));
        check(&store, &[observed("aa", 20, "e2")], true, 400);
        let row = sign_in(&store, "aa");
        assert_eq!(row.answer, Rejected);
        assert_eq!(row.answered_at, Some(300));
        assert_eq!(row.key_package_ref_hex, "ref e2");
        assert!(row.roster_pending);
        assert!(store.settle_sign_in_rejection("aa").unwrap());
        assert!(!store.settle_sign_in_rejection("aa").unwrap());
        assert!(!sign_in(&store, "aa").roster_pending);
        // Convergence dropped a roster update: every rejection is checked again.
        assert_eq!(store.rearm_sign_in_rejections().unwrap(), 1);
        assert!(sign_in(&store, "aa").roster_pending);
        assert_eq!(store.rearm_sign_in_rejections().unwrap(), 0);
        assert!(!answer(&store, "aa", &[Unanswered, NotNow], Dismissed, 500));
        assert!(!answer(&store, "bb", &[Unanswered], Dismissed, 500));
    }

    /// A removed device's sign-in goes, and its publications through the
    /// removal never bring it back; a later one is a new sign-in, whether
    /// this device stored it before or after it learned of the removal. A
    /// rejection stays.
    #[test]
    fn a_removed_devices_sign_in_goes_until_the_slot_publishes_again() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        check(
            &store,
            &[
                observed("aa", 30, "e1"),
                observed("bb", 10, "e2"),
                observed("cc", 70, "e4"),
            ],
            true,
            100,
        );
        assert!(answer(&store, "bb", &[Unanswered], Rejected, 100));
        assert!(!store.record_sign_in_removals(&[]).unwrap());
        // `cc` was removed at 40 and published again at 70, which this
        // device saw before the removal reached it.
        assert!(
            store
                .record_sign_in_removals(
                    &[("aa".into(), 40), ("bb".into(), 40), ("cc".into(), 40),]
                )
                .unwrap()
        );
        assert_eq!(store.sign_in("aa").unwrap(), None);
        assert_eq!(sign_in(&store, "bb").answer, Rejected);
        assert_eq!(sign_in(&store, "cc").answer, Unanswered);

        // The removed device's publication through the removal stays out.
        assert!(!check(&store, &[observed("aa", 40, "e1")], false, 200));
        assert_eq!(store.sign_in("aa").unwrap(), None);
        assert!(check(&store, &[observed("aa", 60, "e3")], false, 300));
        let row = sign_in(&store, "aa");
        assert_eq!((row.answer, row.appeared_at), (Unanswered, 60));
        // A roster that restores the record leaves the later sign-in.
        assert!(!store.record_sign_in_removals(&[("aa".into(), 40)]).unwrap());
        assert!(store.sign_in("aa").unwrap().is_some());
    }

    /// Starting fresh answers Not now for every device the first check
    /// found, and for one of its slots first listed later; never for a new
    /// sign-in, and never a rejection.
    #[test]
    fn starting_fresh_puts_off_every_device_here_first() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        assert_eq!(store.start_fresh(50).unwrap(), None);
        assert!(!store.started_fresh().unwrap());
        assert!(
            store
                .record_sign_in_check(&SignInCheck {
                    unrecognized: &[observed("aa", 90, "e1")],
                    present_slots: &BTreeSet::from(["aa".to_owned()]),
                    returned_slots: &BTreeSet::from(["aa".to_owned(), "bb".to_owned()]),
                    complete: true,
                    now: 100,
                })
                .unwrap()
        );
        assert_eq!(store.start_fresh(150).unwrap(), Some(true));
        assert!(store.started_fresh().unwrap());
        let row = sign_in(&store, "aa");
        assert_eq!((row.answer, row.answered_at), (NotNow, Some(150)));
        assert!(!row.roster_pending);
        // Again changes nothing, and keeps the first time.
        assert_eq!(store.start_fresh(160).unwrap(), Some(false));

        // `bb`, which the first check returned but did not count, is put off
        // once it is listed; `cc`, a new sign-in, still asks.
        assert!(check(
            &store,
            &[observed("bb", 180, "e2"), observed("cc", 180, "e3")],
            true,
            200
        ));
        let bb = sign_in(&store, "bb");
        assert!(bb.before_this_device);
        assert_eq!((bb.answer, bb.answered_at), (NotNow, Some(200)));
        let cc = sign_in(&store, "cc");
        assert!(!cc.before_this_device);
        assert_eq!((cc.answer, cc.answered_at), (Unanswered, None));
    }

    /// A sign-in's `0x8011` key is its newest publication's, and a row
    /// recorded before migration 0255 takes it when its slot is read again.
    #[test]
    fn a_sign_ins_pq_key_follows_its_newest_publication() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let with_key = |published_at, event: &str, key: Option<u8>| ObservedSignIn {
            pq_key_hash: key.map(|byte| [byte; 32]),
            ..observed("aa", published_at, event)
        };
        let pq_key = |store: &SqliteAppStorage| sign_in(store, "aa").pq_key;

        check(&store, &[with_key(100, "e1", Some(1))], true, 100);
        assert_eq!(pq_key(&store), SignInPqKey::Key([1; 32]));
        // An older publication changes nothing; a newer one replaces it.
        check(&store, &[with_key(90, "e0", Some(2))], true, 110);
        assert_eq!(pq_key(&store), SignInPqKey::Key([1; 32]));
        assert!(check(&store, &[with_key(120, "e2", None)], true, 120));
        assert_eq!(pq_key(&store), SignInPqKey::Absent);

        store
            .lock()
            .unwrap()
            .execute_batch("UPDATE account_sign_ins SET pq_key_hash = NULL")
            .unwrap();
        assert_eq!(pq_key(&store), SignInPqKey::NotRecorded);
        assert!(check(&store, &[with_key(120, "e2", Some(3))], true, 130));
        assert_eq!(pq_key(&store), SignInPqKey::Key([3; 32]));
    }

    /// A sign-in's leaf signature key is its newest publication's, and a row
    /// recorded before migration 0269 takes it when its slot is read again
    /// (mdk#3682). A message from the same leaf names that key.
    #[test]
    fn a_sign_ins_leaf_signature_key_follows_its_newest_publication() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let with_key = |published_at, event: &str, key: u8| ObservedSignIn {
            leaf_signature_key: vec![key; 32],
            ..observed("aa", published_at, event)
        };
        let key = |store: &SqliteAppStorage| sign_in(store, "aa").leaf_signature_key;

        check(&store, &[with_key(100, "e1", 1)], true, 100);
        assert_eq!(key(&store), Some(vec![1; 32]));
        // An older publication changes nothing; a newer one replaces it.
        check(&store, &[with_key(90, "e0", 2)], true, 110);
        assert_eq!(key(&store), Some(vec![1; 32]));
        assert!(check(&store, &[with_key(120, "e2", 4)], true, 120));
        assert_eq!(key(&store), Some(vec![4; 32]));

        store
            .lock()
            .unwrap()
            .execute_batch("UPDATE account_sign_ins SET leaf_signature_key = NULL")
            .unwrap();
        assert_eq!(key(&store), None);
        assert!(check(&store, &[with_key(120, "e2", 4)], true, 130));
        assert_eq!(key(&store), Some(vec![4; 32]));
    }

    #[test]
    fn sign_ins_preserve_96_hex_sha384_key_package_ref() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let sha384_ref_hex = "cd".repeat(48);
        let item = ObservedSignIn {
            slot_id_hex: "aa".into(),
            client: "client".into(),
            published_at: 100,
            key_package_event_id_hex: "11".repeat(32),
            key_package_ref_hex: sha384_ref_hex.clone(),
            ciphersuite: 0x0020,
            pq_key_hash: None,
            leaf_signature_key: vec![0xAA; 32],
        };
        assert!(check(&store, &[item], true, 100));
        let stored = sign_in(&store, "aa");
        assert_eq!(stored.key_package_ref_hex, sha384_ref_hex);
        assert_eq!(stored.ciphersuite, 0x0020);
    }

    #[test]
    fn dismiss_paired_secondary_sign_ins_matches_secondary_ciphersuite_only() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let secondary = |slot, event| ObservedSignIn {
            ciphersuite: 0x0020,
            ..observed(slot, 10, event)
        };
        let slots = [
            observed("aa", 10, "e1"),
            secondary("bb", "e2"),
            secondary("cc", "e3"),
            secondary("dd", "e4"),
        ];
        assert!(check(&store, &slots, true, 100));
        assert!(answer(&store, "cc", &[Unanswered], NotNow, 110));
        assert!(answer(&store, "dd", &[Unanswered], Rejected, 110));

        assert!(!store.dismiss_paired_secondary_sign_ins(&[]).unwrap());
        // Decoded `0x0001` rows never dismiss, even if paired under `0x0020` or `0x0001`.
        assert!(
            !store
                .dismiss_paired_secondary_sign_ins(&[
                    ("aa".into(), cgka_traits::DEFAULT_CIPHERSUITE_ID),
                    ("aa".into(), 0x0020),
                ])
                .unwrap()
        );
        // Mismatched secondary ciphersuite or rejected rows stay intact.
        assert!(
            !store
                .dismiss_paired_secondary_sign_ins(&[("bb".into(), 0x0021), ("dd".into(), 0x0020)])
                .unwrap()
        );
        assert!(store.sign_in("aa").unwrap().is_some());
        assert!(store.sign_in("bb").unwrap().is_some());
        assert!(store.sign_in("dd").unwrap().is_some());

        // Matching `(slot, secondary_ciphersuite)` dismisses unanswered and not-now rows only.
        assert!(
            store
                .dismiss_paired_secondary_sign_ins(&[("bb".into(), 0x0020), ("cc".into(), 0x0020)])
                .unwrap()
        );
        assert_eq!(store.sign_in("bb").unwrap(), None);
        assert_eq!(store.sign_in("cc").unwrap(), None);
        assert!(store.sign_in("aa").unwrap().is_some());
        assert!(store.sign_in("dd").unwrap().is_some());
    }
}
