//! Pre-compromise peer post-quantum key pins and the alerts they raise
//! (mdk#4157; `account-identity-proof-v3.md`, "Pre-compromise peer pinning").
//! See migrations 0254, 0256 and 0257 for the columns.
//!
//! A peer account is pinned to the first `ML-DSA-44` key this device verifies
//! for it, from a KeyPackage it selects or a leaf of a group it is in. While
//! pinned, a KeyPackage or leaf with another key, or without `0x8011`, raises
//! an alert until the user confirms the new key or dismisses it. A group's
//! alerts are its current conflicts: a scan drops one whose leaf is gone.
//! Keys are stored as their SHA-256 (`pq_pubkey_hash`). This device's own
//! account is never passed in.

use std::collections::{BTreeMap, HashMap};

use crate::base::connection::{CachedSql, canonical_group_id_hex};
use crate::{SqliteAppStorage, SqliteResultExt, i64_to_u64, u64_to_i64};
use cgka_traits::storage::{StorageError, StorageResult};
use rusqlite::{OptionalExtension, params};

/// SHA-256 of an `ML-DSA-44` `pq_pubkey`.
pub type PqKeyHash = [u8; 32];

/// The most alerts this device keeps. Each distinct key a peer account shows
/// takes one per group it shows in; past the cap the oldest go, dismissed
/// ones first.
pub const PEER_PQ_KEY_ALERT_CAP: usize = 1024;

/// Where an alert's key was seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PeerPqKeyAlertSource {
    /// A KeyPackage selected for an invite or a new group. It was not used.
    KeyPackage,
    /// A leaf of a group this device was invited to. The invite is held.
    Welcome,
    /// A leaf a Commit added or replaced in a group this device is in.
    Commit,
}

impl PeerPqKeyAlertSource {
    const fn as_str(self) -> &'static str {
        match self {
            Self::KeyPackage => "key_package",
            Self::Welcome => "welcome",
            Self::Commit => "commit",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "key_package" => Some(Self::KeyPackage),
            "welcome" => Some(Self::Welcome),
            "commit" => Some(Self::Commit),
            _ => None,
        }
    }
}

/// Why a group's leaves are scanned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupPqKeyScan {
    /// This device joined from a Welcome: every leaf is new to it.
    Join,
    /// The group changed, or this device created it. A group never scanned
    /// before takes its leaves as they are, without downgrade alerts.
    Commit,
}

/// One peer leaf of a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerPqKeyLeaf {
    pub leaf_index: u32,
    /// Lowercase hex of the leaf's account.
    pub account_id_hex: String,
    /// `None` when the leaf carries no `0x8011`.
    pub pq_key_hash: Option<PqKeyHash>,
    /// The epoch the leaf's slot was last filled, by an Add or this device's
    /// join. An Update keeps it, so a leaf removed and added again at the
    /// same index in one Commit shows a new one.
    pub incarnation_epoch: u64,
    /// SHA-256 of the leaf's MLS signature key, which tells a leaf restored
    /// by a reorg from another filled at the same epoch.
    pub signature_key_hash: [u8; 32],
}

/// An alert the user has not dismissed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerPqKeyAlertRecord {
    pub account_id_hex: String,
    /// The key seen, or `None` for a KeyPackage or leaf without `0x8011`.
    pub observed_pq_key_hash: Option<PqKeyHash>,
    /// The account's pin now, if it still has one.
    pub pinned_pq_key_hash: Option<PqKeyHash>,
    /// The group, lowercase hex, or `None` for a KeyPackage.
    pub group_id_hex: Option<String>,
    pub leaf_index: Option<u32>,
    pub source: PeerPqKeyAlertSource,
    pub first_seen_at: u64,
}

impl SqliteAppStorage {
    /// The key `account_id_hex` is pinned to.
    pub fn peer_pq_key_pin(&self, account_id_hex: &str) -> StorageResult<Option<PqKeyHash>> {
        let conn = self.lock()?;
        load_pin(&conn, &account_id_hex.to_ascii_lowercase())
    }

    /// Record a scan of `group_id_hex`'s peer leaves at `now`: pin accounts
    /// seen with `0x8011` for the first time, then replace the group's alerts
    /// with its conflicts. A leaf conflicts when its account is pinned and it
    /// carries another key, or carries no `0x8011` and is new
    /// ([`GroupPqKeyScan::Join`], or not the slot's baseline: the leaf, with
    /// the same account and incarnation, that the slot's earlier scans
    /// accepted) or the baseline carried one. A leaf that never carried
    /// `0x8011` does not conflict. A leaf that conflicts for being new does
    /// not replace the baseline, so a reorg back to it raises nothing
    /// (mdk#4272). Returns whether the alerts the user sees changed.
    pub fn record_group_pq_keys(
        &self,
        group_id_hex: &str,
        leaves: &[PeerPqKeyLeaf],
        scan: GroupPqKeyScan,
        now: u64,
    ) -> StorageResult<bool> {
        let group = canonical_group_id_hex(group_id_hex);
        let now = u64_to_i64(now)?;
        let mut conn = self.lock()?;
        let tx = conn.transaction().storage()?;
        let mut baselines = HashMap::new();
        {
            let mut stmt = tx
                .prepare_cached(
                    "SELECT leaf_index, account_id_hex, pq_key_hash, downgraded, incarnation_epoch,
                            held, signature_key_hash
                     FROM group_leaf_pq_keys WHERE group_id_hex = ?1",
                )
                .storage()?;
            let rows = stmt
                .query_map(params![group.as_ref()], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<Vec<u8>>>(2)?,
                        row.get::<_, bool>(3)?,
                        row.get::<_, Option<i64>>(4)?,
                        row.get::<_, bool>(5)?,
                        row.get::<_, Option<Vec<u8>>>(6)?,
                    ))
                })
                .storage()?;
            for row in rows {
                let (leaf_index, account, hash, downgraded, incarnation, held, signature_key) =
                    row.storage()?;
                baselines.insert(
                    leaf_index,
                    Baseline {
                        account,
                        incarnation,
                        carried: hash.is_some(),
                        downgraded,
                        held,
                        signature_key,
                    },
                );
            }
        }
        let scanned: bool = tx
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM group_pq_key_scans WHERE group_id_hex = ?1)",
                params![group.as_ref()],
                |row| row.get(0),
            )
            .storage()?;
        let first_scan = scan == GroupPqKeyScan::Commit && !scanned;
        tx.execute_cached(
            "INSERT OR IGNORE INTO group_pq_key_scans (group_id_hex) VALUES (?1)",
            params![group.as_ref()],
        )
        .storage()?;
        let source = match scan {
            GroupPqKeyScan::Join => PeerPqKeyAlertSource::Welcome,
            GroupPqKeyScan::Commit => PeerPqKeyAlertSource::Commit,
        };
        // A baseline the scan does not replace below is not held now.
        tx.execute_cached(
            "UPDATE group_leaf_pq_keys SET held = 0 WHERE group_id_hex = ?1",
            params![group.as_ref()],
        )
        .storage()?;
        let mut pins = HashMap::new();
        // Pin first, so no leaf order lets a leaf skip the check.
        for leaf in leaves {
            let account = leaf.account_id_hex.to_ascii_lowercase();
            pin_or_first(&tx, &mut pins, &account, leaf.pq_key_hash, now)?;
        }
        let mut conflicts = BTreeMap::new();
        for leaf in leaves {
            let account = leaf.account_id_hex.to_ascii_lowercase();
            let index = i64::from(leaf.leaf_index);
            let incarnation = u64_to_i64(leaf.incarnation_epoch)?;
            let pin = pin_or_first(&tx, &mut pins, &account, leaf.pq_key_hash, now)?;
            let baseline = baselines.get(&index);
            // The baseline, updated since. While the group holds it, a row
            // scanned before incarnations were recorded counts as the same.
            // One not held (the slot emptied, or filled by a leaf that raised
            // an alert) must also show the same signature key: a competing
            // branch can fill the slot again at the same epoch.
            let continues = baseline.is_some_and(|was| {
                was.account == account
                    && if was.held {
                        was.incarnation.is_none_or(|was| was == incarnation)
                    } else {
                        was.incarnation == Some(incarnation)
                            && was.signature_key.as_deref() == Some(&leaf.signature_key_hash[..])
                    }
            });
            let downgraded = match (leaf.pq_key_hash, pin) {
                (None, Some(_)) if !first_scan => match (scan, baseline) {
                    (GroupPqKeyScan::Commit, Some(was)) if continues => {
                        was.carried || was.downgraded
                    }
                    _ => true,
                },
                _ => false,
            };
            let mismatch =
                matches!((leaf.pq_key_hash, pin), (Some(seen), Some(pin)) if seen != pin);
            if mismatch || downgraded {
                let observed = leaf
                    .pq_key_hash
                    .map(|hash| hash.to_vec())
                    .unwrap_or_default();
                conflicts
                    .entry((account.clone(), observed))
                    .or_insert(index);
            }
            // A new leaf without `0x8011` keeps the baseline it replaced.
            if downgraded && baseline.is_some() && !continues {
                continue;
            }
            tx.execute_cached(
                "INSERT OR REPLACE INTO group_leaf_pq_keys
                     (group_id_hex, leaf_index, account_id_hex, pq_key_hash, downgraded,
                      incarnation_epoch, held, signature_key_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7)",
                params![
                    group.as_ref(),
                    index,
                    account,
                    leaf.pq_key_hash.map(|hash| hash.to_vec()),
                    downgraded,
                    incarnation,
                    leaf.signature_key_hash.to_vec()
                ],
            )
            .storage()?;
        }
        let mut changed = false;
        let existing = group_alerts(&tx, group.as_ref())?;
        for ((account, observed), dismissed) in &existing {
            if !conflicts.contains_key(&(account.clone(), observed.clone())) {
                tx.execute_cached(
                    "DELETE FROM peer_pq_key_alerts
                     WHERE account_id_hex = ?1 AND observed_pq_key_hash = ?2 AND group_id_hex = ?3",
                    params![account, observed, group.as_ref()],
                )
                .storage()?;
                changed |= !dismissed;
            }
        }
        for ((account, observed), leaf_index) in conflicts {
            if existing.contains_key(&(account.clone(), observed.clone())) {
                tx.execute_cached(
                    "UPDATE peer_pq_key_alerts SET leaf_index = ?4
                     WHERE account_id_hex = ?1 AND observed_pq_key_hash = ?2 AND group_id_hex = ?3",
                    params![account, observed, group.as_ref(), leaf_index],
                )
                .storage()?;
            } else {
                insert_alert(
                    &tx,
                    &account,
                    &observed,
                    group.as_ref(),
                    Some(leaf_index),
                    source,
                    now,
                )?;
                changed = true;
            }
        }
        changed |= prune(&tx)?;
        tx.commit().storage()?;
        Ok(changed)
    }

    /// Check KeyPackages selected at `now`, each by its account and key:
    /// an unpinned account with `0x8011` is pinned to it, and one whose key
    /// differs from its pin, or that has no `0x8011` while pinned, is refused
    /// and raises an alert. Returns which are accepted, in order, and whether
    /// the alerts the user sees changed.
    pub fn check_key_package_pq_keys(
        &self,
        packages: &[(String, Option<PqKeyHash>)],
        now: u64,
    ) -> StorageResult<(Vec<bool>, bool)> {
        let now = u64_to_i64(now)?;
        let mut conn = self.lock()?;
        let tx = conn.transaction().storage()?;
        let mut pins = HashMap::new();
        // Pin first, so no order lets a package skip the check.
        for (account, hash) in packages {
            pin_or_first(&tx, &mut pins, &account.to_ascii_lowercase(), *hash, now)?;
        }
        let mut accepted = Vec::with_capacity(packages.len());
        let mut changed = false;
        for (account, hash) in packages {
            let account = account.to_ascii_lowercase();
            let pin = pin_or_first(&tx, &mut pins, &account, *hash, now)?;
            let ok = pin.is_none() || *hash == pin;
            if !ok {
                let observed = hash.map(|hash| hash.to_vec()).unwrap_or_default();
                let exists: bool = tx
                    .query_row_cached(
                        "SELECT EXISTS(SELECT 1 FROM peer_pq_key_alerts
                         WHERE account_id_hex = ?1 AND observed_pq_key_hash = ?2
                           AND group_id_hex = '')",
                        params![account, observed],
                        |row| row.get(0),
                    )
                    .storage()?;
                if !exists {
                    insert_alert(
                        &tx,
                        &account,
                        &observed,
                        "",
                        None,
                        PeerPqKeyAlertSource::KeyPackage,
                        now,
                    )?;
                    changed = true;
                }
            }
            accepted.push(ok);
        }
        changed |= prune(&tx)?;
        tx.commit().storage()?;
        Ok((accepted, changed))
    }

    /// The leaves among `leaves` whose account is pinned and that carry
    /// another key or no `0x8011`. Reads only.
    pub fn pq_key_conflicts(&self, leaves: &[PeerPqKeyLeaf]) -> StorageResult<Vec<PeerPqKeyLeaf>> {
        let conn = self.lock()?;
        let mut conflicts = Vec::new();
        for leaf in leaves {
            let pin = load_pin(&conn, &leaf.account_id_hex.to_ascii_lowercase())?;
            if pin.is_some() && leaf.pq_key_hash != pin {
                conflicts.push(leaf.clone());
            }
        }
        Ok(conflicts)
    }

    /// The alerts the user has not dismissed, the earliest first.
    pub fn peer_pq_key_alerts(&self) -> StorageResult<Vec<PeerPqKeyAlertRecord>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT a.account_id_hex, a.observed_pq_key_hash, p.pq_key_hash, a.group_id_hex,
                        a.leaf_index, a.source, a.first_seen_at
                 FROM peer_pq_key_alerts a
                 LEFT JOIN peer_pq_key_pins p ON p.account_id_hex = a.account_id_hex
                 WHERE a.dismissed_at IS NULL
                 ORDER BY a.first_seen_at ASC, a.account_id_hex ASC, a.group_id_hex ASC,
                          a.observed_pq_key_hash ASC",
            )
            .storage()?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Option<Vec<u8>>>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            })
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        let mut records = Vec::with_capacity(rows.len());
        for (account_id_hex, observed, pinned, group, leaf_index, source, first_seen_at) in rows {
            // A source this build does not know stays stored and unshown.
            let Some(source) = PeerPqKeyAlertSource::parse(&source) else {
                continue;
            };
            records.push(PeerPqKeyAlertRecord {
                account_id_hex,
                observed_pq_key_hash: (!observed.is_empty()).then(|| hash(observed)).transpose()?,
                pinned_pq_key_hash: pinned.map(hash).transpose()?,
                group_id_hex: (!group.is_empty()).then_some(group),
                leaf_index: leaf_index
                    .map(|index| {
                        u32::try_from(index)
                            .map_err(|_| StorageError::Backend("leaf index out of range".into()))
                    })
                    .transpose()?,
                source,
                first_seen_at: i64_to_u64(first_seen_at)?,
            });
        }
        Ok(records)
    }

    /// Accept `observed` for `account_id_hex` at `now`: pin it, or, for
    /// `None` (no `0x8011`), clear the pin so the account is pinned again at
    /// its next `0x8011`. Drops the alerts for that key, and raises one for
    /// each scanned leaf that holds another. Returns whether the pin or the
    /// alerts the user sees changed.
    pub fn confirm_peer_pq_key(
        &self,
        account_id_hex: &str,
        observed: Option<PqKeyHash>,
        now: u64,
    ) -> StorageResult<bool> {
        let account = account_id_hex.to_ascii_lowercase();
        let now = u64_to_i64(now)?;
        let mut conn = self.lock()?;
        let tx = conn.transaction().storage()?;
        let mut changed = match observed {
            Some(key) => tx
                .execute_cached(
                    "INSERT INTO peer_pq_key_pins (account_id_hex, pq_key_hash, pinned_at)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(account_id_hex) DO UPDATE
                     SET pq_key_hash = excluded.pq_key_hash, pinned_at = excluded.pinned_at
                     WHERE pq_key_hash != excluded.pq_key_hash",
                    params![account, key.to_vec(), now],
                )
                .storage()?,
            None => tx
                .execute_cached(
                    "DELETE FROM peer_pq_key_pins WHERE account_id_hex = ?1",
                    params![account],
                )
                .storage()?,
        } != 0;
        if let Some(key) = observed {
            // Leaves already scanned with another key now conflict.
            let stale: Vec<(String, i64, Vec<u8>)> = {
                let mut stmt = tx
                    .prepare_cached(
                        "SELECT leaf.group_id_hex, leaf.leaf_index, leaf.pq_key_hash
                         FROM group_leaf_pq_keys AS leaf
                         WHERE leaf.account_id_hex = ?1 AND leaf.held
                           AND leaf.pq_key_hash IS NOT NULL AND leaf.pq_key_hash != ?2",
                    )
                    .storage()?;
                stmt.query_map(params![account, key.to_vec()], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })
                .storage()?
                .collect::<Result<_, _>>()
                .storage()?
            };
            for (group, leaf_index, observed) in stale {
                // One alert per key and group, as a scan raises.
                let exists: bool = tx
                    .query_row_cached(
                        "SELECT EXISTS(SELECT 1 FROM peer_pq_key_alerts
                         WHERE account_id_hex = ?1 AND observed_pq_key_hash = ?2
                           AND group_id_hex = ?3)",
                        params![account, observed, group],
                        |row| row.get(0),
                    )
                    .storage()?;
                if !exists {
                    insert_alert(
                        &tx,
                        &account,
                        &observed,
                        &group,
                        Some(leaf_index),
                        PeerPqKeyAlertSource::Commit,
                        now,
                    )?;
                    changed = true;
                }
            }
        }
        changed |= tx
            .execute_cached(
                "DELETE FROM peer_pq_key_alerts
                 WHERE account_id_hex = ?1 AND observed_pq_key_hash = ?2",
                params![
                    account,
                    observed.map(|key| key.to_vec()).unwrap_or_default()
                ],
            )
            .storage()?
            != 0;
        changed |= prune(&tx)?;
        tx.commit().storage()?;
        Ok(changed)
    }

    /// Hide the alerts for `observed` on `account_id_hex` at `now`, keeping
    /// the pin. A group whose conflicting leaf stays keeps the hidden alert;
    /// one that resolves and conflicts again raises a new one. Returns
    /// whether the alerts the user sees changed.
    pub fn dismiss_peer_pq_key_alert(
        &self,
        account_id_hex: &str,
        observed: Option<PqKeyHash>,
        now: u64,
    ) -> StorageResult<bool> {
        let changed = self
            .lock()?
            .execute_cached(
                "UPDATE peer_pq_key_alerts SET dismissed_at = ?3
                 WHERE account_id_hex = ?1 AND observed_pq_key_hash = ?2 AND dismissed_at IS NULL",
                params![
                    account_id_hex.to_ascii_lowercase(),
                    observed.map(|key| key.to_vec()).unwrap_or_default(),
                    u64_to_i64(now)?
                ],
            )
            .storage()?;
        Ok(changed != 0)
    }
}

/// A slot's baseline leaf, as stored in `group_leaf_pq_keys`.
struct Baseline {
    account: String,
    incarnation: Option<i64>,
    carried: bool,
    downgraded: bool,
    held: bool,
    signature_key: Option<Vec<u8>>,
}

fn hash(bytes: Vec<u8>) -> StorageResult<PqKeyHash> {
    PqKeyHash::try_from(bytes.as_slice())
        .map_err(|_| StorageError::Backend("stored post-quantum key hash is not 32 bytes".into()))
}

fn load_pin(conn: &rusqlite::Connection, account: &str) -> StorageResult<Option<PqKeyHash>> {
    conn.query_row_cached(
        "SELECT pq_key_hash FROM peer_pq_key_pins WHERE account_id_hex = ?1",
        params![account],
        |row| row.get::<_, Vec<u8>>(0),
    )
    .optional()
    .storage()?
    .map(hash)
    .transpose()
}

/// `account`'s pin, pinning it to `seen` when it has none and `seen` is a
/// key.
fn pin_or_first(
    tx: &rusqlite::Connection,
    pins: &mut HashMap<String, Option<PqKeyHash>>,
    account: &str,
    seen: Option<PqKeyHash>,
    now: i64,
) -> StorageResult<Option<PqKeyHash>> {
    let pin = match pins.get(account) {
        Some(pin) => *pin,
        None => load_pin(tx, account)?,
    };
    let pin = match (pin, seen) {
        (None, Some(seen)) => {
            tx.execute_cached(
                "INSERT INTO peer_pq_key_pins (account_id_hex, pq_key_hash, pinned_at)
                 VALUES (?1, ?2, ?3)",
                params![account, seen.to_vec(), now],
            )
            .storage()?;
            Some(seen)
        }
        (pin, _) => pin,
    };
    pins.insert(account.to_owned(), pin);
    Ok(pin)
}

/// `group`'s alerts, by account and observed key, with whether each is
/// dismissed.
fn group_alerts(
    tx: &rusqlite::Connection,
    group: &str,
) -> StorageResult<BTreeMap<(String, Vec<u8>), bool>> {
    let mut stmt = tx
        .prepare_cached(
            "SELECT account_id_hex, observed_pq_key_hash, dismissed_at IS NOT NULL
             FROM peer_pq_key_alerts WHERE group_id_hex = ?1",
        )
        .storage()?;
    let rows = stmt
        .query_map(params![group], |row| {
            Ok(((row.get(0)?, row.get(1)?), row.get(2)?))
        })
        .storage()?
        .collect::<Result<BTreeMap<_, _>, _>>()
        .storage()?;
    Ok(rows)
}

fn insert_alert(
    tx: &rusqlite::Connection,
    account: &str,
    observed: &[u8],
    group: &str,
    leaf_index: Option<i64>,
    source: PeerPqKeyAlertSource,
    now: i64,
) -> StorageResult<()> {
    tx.execute_cached(
        "INSERT INTO peer_pq_key_alerts
             (account_id_hex, observed_pq_key_hash, group_id_hex, leaf_index, source, first_seen_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![account, observed, group, leaf_index, source.as_str(), now],
    )
    .storage()?;
    Ok(())
}

/// Keep at most [`PEER_PQ_KEY_ALERT_CAP`] alerts, dropping the oldest,
/// dismissed ones first. Returns whether a shown alert went.
fn prune(tx: &rusqlite::Connection) -> StorageResult<bool> {
    let cap = i64::try_from(PEER_PQ_KEY_ALERT_CAP).unwrap_or(i64::MAX);
    let shown_before: i64 = tx
        .query_row_cached(
            "SELECT COUNT(*) FROM peer_pq_key_alerts WHERE dismissed_at IS NULL",
            [],
            |row| row.get(0),
        )
        .storage()?;
    let removed = tx
        .execute_cached(
            "DELETE FROM peer_pq_key_alerts
             WHERE (account_id_hex, observed_pq_key_hash, group_id_hex) IN (
                 SELECT account_id_hex, observed_pq_key_hash, group_id_hex
                 FROM peer_pq_key_alerts
                 ORDER BY dismissed_at IS NULL DESC, first_seen_at DESC
                 LIMIT -1 OFFSET ?1)",
            params![cap],
        )
        .storage()?;
    if removed == 0 {
        return Ok(false);
    }
    let shown_after: i64 = tx
        .query_row_cached(
            "SELECT COUNT(*) FROM peer_pq_key_alerts WHERE dismissed_at IS NULL",
            [],
            |row| row.get(0),
        )
        .storage()?;
    Ok(shown_after != shown_before)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqliteAccountStorage;

    const K1: PqKeyHash = [1; 32];
    const K2: PqKeyHash = [2; 32];

    fn leaf(leaf_index: u32, account: &str, key: Option<PqKeyHash>) -> PeerPqKeyLeaf {
        PeerPqKeyLeaf {
            leaf_index,
            account_id_hex: account.into(),
            pq_key_hash: key,
            incarnation_epoch: 1,
            signature_key_hash: [0; 32],
        }
    }

    /// (account, observed, group, source) of each shown alert.
    fn alerts(
        store: &SqliteAppStorage,
    ) -> Vec<(
        String,
        Option<PqKeyHash>,
        Option<String>,
        PeerPqKeyAlertSource,
    )> {
        store
            .peer_pq_key_alerts()
            .unwrap()
            .into_iter()
            .map(|alert| {
                (
                    alert.account_id_hex,
                    alert.observed_pq_key_hash,
                    alert.group_id_hex,
                    alert.source,
                )
            })
            .collect()
    }

    /// The pin comes from the whole batch, so a package or leaf without
    /// `0x8011` ahead of the account's first key is still refused.
    #[test]
    fn a_missing_proof_ahead_of_the_first_key_is_still_refused() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        assert_eq!(
            store
                .check_key_package_pq_keys(&[("aa".into(), None), ("aa".into(), Some(K1))], 1)
                .unwrap(),
            (vec![false, true], true)
        );
        assert!(
            store
                .record_group_pq_keys(
                    "g1",
                    &[leaf(0, "bb", None), leaf(1, "bb", Some(K2))],
                    GroupPqKeyScan::Join,
                    2,
                )
                .unwrap()
        );
        assert!(alerts(&store).contains(&(
            "bb".into(),
            None,
            Some("g1".into()),
            PeerPqKeyAlertSource::Welcome
        )));
    }

    /// Confirming a new key flags the scanned leaves that still hold the old
    /// one.
    #[test]
    fn confirming_a_key_flags_leaves_with_the_old_one() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        store
            .record_group_pq_keys("g1", &[leaf(0, "aa", Some(K1))], GroupPqKeyScan::Join, 1)
            .unwrap();
        assert!(alerts(&store).is_empty());
        assert!(store.confirm_peer_pq_key("aa", Some(K2), 2).unwrap());
        assert_eq!(
            alerts(&store),
            [(
                "aa".into(),
                Some(K1),
                Some("g1".into()),
                PeerPqKeyAlertSource::Commit
            )]
        );
    }

    /// A group scanned with no peer leaves has its baseline: a pinned account
    /// added later without `0x8011` raises an alert.
    #[test]
    fn a_scan_without_peer_leaves_is_the_baseline() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        store
            .check_key_package_pq_keys(&[("aa".into(), Some(K1))], 1)
            .unwrap();
        let scan = |leaves: &[PeerPqKeyLeaf]| {
            store
                .record_group_pq_keys("g1", leaves, GroupPqKeyScan::Commit, 2)
                .unwrap()
        };
        assert!(!scan(&[]));
        assert!(scan(&[leaf(1, "aa", None)]));
        assert_eq!(
            alerts(&store),
            [(
                "aa".into(),
                None,
                Some("g1".into()),
                PeerPqKeyAlertSource::Commit
            )]
        );
    }

    /// The first key seen for an account is its pin. A KeyPackage with
    /// another key, or with none, is refused and raises an alert until the
    /// user confirms it, and confirming moves the pin.
    #[test]
    fn a_key_package_with_another_key_is_refused_until_confirmed() {
        use PeerPqKeyAlertSource::KeyPackage;
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let check = |key| {
            store
                .check_key_package_pq_keys(&[("AA".into(), key)], 10)
                .unwrap()
        };
        assert_eq!(check(Some(K1)), (vec![true], false));
        assert_eq!(store.peer_pq_key_pin("aa").unwrap(), Some(K1));
        assert_eq!(check(Some(K2)), (vec![false], true));
        assert_eq!(check(None), (vec![false], true));
        // Seen again: still refused, no new alert.
        assert_eq!(check(Some(K2)), (vec![false], false));
        assert_eq!(
            alerts(&store),
            [
                ("aa".into(), None, None, KeyPackage),
                ("aa".into(), Some(K2), None, KeyPackage)
            ]
        );
        assert!(store.confirm_peer_pq_key("aa", Some(K2), 20).unwrap());
        assert_eq!(store.peer_pq_key_pin("aa").unwrap(), Some(K2));
        assert_eq!(alerts(&store), [("aa".into(), None, None, KeyPackage)]);
        assert_eq!(check(Some(K2)), (vec![true], false));
        // Accepting a KeyPackage without 0x8011 clears the pin; the next key
        // pins again.
        assert!(store.confirm_peer_pq_key("aa", None, 30).unwrap());
        assert!(alerts(&store).is_empty());
        assert_eq!(check(None), (vec![true], false));
        assert_eq!(check(Some(K1)), (vec![true], false));
        assert_eq!(store.peer_pq_key_pin("aa").unwrap(), Some(K1));
    }

    /// A group leaf of a pinned account conflicts when it carries another
    /// key, or carries no `0x8011` and is new or lost it. A leaf that never
    /// carried one does not, and a group's first scan takes its leaves as
    /// they are. A conflict ends when its leaf goes.
    #[test]
    fn group_leaves_raise_alerts_for_other_keys_and_lost_proofs() {
        use GroupPqKeyScan::{Commit, Join};
        use PeerPqKeyAlertSource::{Commit as FromCommit, Welcome};
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let scan = |group: &str, leaves: &[PeerPqKeyLeaf], scan| {
            store.record_group_pq_keys(group, leaves, scan, 10).unwrap()
        };
        // First contact pins "aa" and "bb"; "cc" has no 0x8011 and stays unpinned.
        assert!(!scan(
            "g1",
            &[
                leaf(0, "aa", Some(K1)),
                leaf(1, "bb", Some(K1)),
                leaf(2, "cc", None)
            ],
            Commit
        ));
        assert_eq!(store.peer_pq_key_pin("cc").unwrap(), None);
        // A group first scanned holds an old leaf of "aa" without 0x8011: no alert.
        assert!(!scan("g2", &[leaf(0, "aa", None)], Commit));
        // Routine updates of that leaf raise none either.
        assert!(!scan("g2", &[leaf(0, "aa", None)], Commit));
        // An added leaf without 0x8011, and a leaf that drops it, do.
        assert!(scan(
            "g1",
            &[
                leaf(0, "aa", Some(K1)),
                leaf(1, "bb", None),
                leaf(2, "cc", None),
                leaf(3, "aa", None)
            ],
            Commit
        ));
        // A leaf with another key does, in a Welcome too.
        assert!(scan(
            "g3",
            &[leaf(0, "bb", Some(K2)), leaf(1, "aa", None)],
            Join
        ));
        assert_eq!(
            alerts(&store),
            [
                ("aa".into(), None, Some("g1".into()), FromCommit),
                ("aa".into(), None, Some("g3".into()), Welcome),
                ("bb".into(), None, Some("g1".into()), FromCommit),
                ("bb".into(), Some(K2), Some("g3".into()), Welcome),
            ]
        );
        // A dropped proof stays a conflict through later updates, until the leaf goes.
        assert!(!scan(
            "g1",
            &[
                leaf(0, "aa", Some(K1)),
                leaf(1, "bb", None),
                leaf(2, "cc", None),
                leaf(3, "aa", None)
            ],
            Commit
        ));
        assert!(scan(
            "g1",
            &[leaf(0, "aa", Some(K1)), leaf(2, "cc", None)],
            Commit
        ));
        assert_eq!(alerts(&store).len(), 2);
        // A dismissed alert stays hidden while its leaf stays.
        assert!(store.dismiss_peer_pq_key_alert("bb", Some(K2), 20).unwrap());
        assert!(!scan(
            "g3",
            &[leaf(0, "bb", Some(K2)), leaf(1, "aa", None)],
            Commit
        ));
        assert_eq!(
            alerts(&store),
            [("aa".into(), None, Some("g3".into()), Welcome)]
        );
        assert_eq!(store.peer_pq_key_pin("bb").unwrap(), Some(K1));
    }

    /// A Commit that removes a pinned account's leaf without `0x8011` and adds
    /// another for the same account at the same index adds a leaf, though the
    /// scan sees the same account there before and after (mdk#4240). An
    /// Update keeps the slot's incarnation and raises nothing, and a leaf
    /// scanned before incarnations were recorded counts as the same leaf
    /// while the group holds it.
    #[test]
    fn a_leaf_added_again_at_its_index_without_a_proof_raises_an_alert() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        store
            .check_key_package_pq_keys(&[("aa".into(), Some(K1))], 1)
            .unwrap();
        let scan = |group: &str, incarnation: Option<u64>| {
            let leaves: Vec<_> = incarnation
                .map(|incarnation_epoch| PeerPqKeyLeaf {
                    incarnation_epoch,
                    ..leaf(1, "aa", None)
                })
                .into_iter()
                .collect();
            store
                .record_group_pq_keys(group, &leaves, GroupPqKeyScan::Commit, 2)
                .unwrap()
        };
        // The baselines, scanned before migration 0256, then an Update.
        assert!(!scan("g1", Some(3)));
        assert!(!scan("g2", Some(3)));
        store
            .lock()
            .unwrap()
            .execute_batch("UPDATE group_leaf_pq_keys SET incarnation_epoch = NULL")
            .unwrap();
        assert!(!scan("g1", Some(3)));
        assert!(!scan("g1", Some(3)));
        assert!(scan("g1", Some(7)));
        // Once such a leaf is gone, its account added back is new.
        assert!(!scan("g2", None));
        assert!(scan("g2", Some(3)));
        assert_eq!(
            alerts(&store),
            [
                (
                    "aa".into(),
                    None,
                    Some("g1".into()),
                    PeerPqKeyAlertSource::Commit
                ),
                (
                    "aa".into(),
                    None,
                    Some("g2".into()),
                    PeerPqKeyAlertSource::Commit
                )
            ]
        );
    }

    /// A fork's losing branch that removes a pinned account's leaf without
    /// `0x8011` and adds another for it at the same index raises an alert,
    /// whether the Remove and Add share a Commit or not. A reorg back to the
    /// earlier leaf drops it, and Updates of that leaf raise none (mdk#4272).
    /// A leaf filled at any other epoch, on a branch that wins, keeps the
    /// alert through its Updates, and so does another leaf filled at the same
    /// epoch on a competing branch. A slot's earlier leaf is remembered while
    /// it is gone, but confirming a key flags only leaves the group holds.
    #[test]
    fn a_reorg_back_to_the_earlier_leaf_drops_its_alert() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        store
            .check_key_package_pq_keys(&[("aa".into(), Some(K1))], 1)
            .unwrap();
        let scan = |group: &str, leaves: &[PeerPqKeyLeaf]| {
            store
                .record_group_pq_keys(group, leaves, GroupPqKeyScan::Commit, 2)
                .unwrap()
        };
        let at = |incarnation_epoch| PeerPqKeyLeaf {
            incarnation_epoch,
            ..leaf(1, "aa", None)
        };
        let shown = |store: &SqliteAppStorage| {
            alerts(store)
                .into_iter()
                .map(|(account, observed, group, _)| (account, observed, group))
                .collect::<Vec<_>>()
        };
        let downgrade = ("aa".to_owned(), None, Some("g1".to_owned()));
        // The group's first scan holds an old leaf of "aa" without 0x8011.
        assert!(!scan("g1", &[at(3)]));
        // Separate Commits on the losing branch: a Remove, then an Add.
        assert!(!scan("g1", &[]));
        assert!(scan("g1", &[at(7)]));
        assert_eq!(shown(&store), std::slice::from_ref(&downgrade));
        // The reorg restores the earlier leaf; its Updates stay quiet.
        assert!(scan("g1", &[at(3)]));
        assert!(!scan("g1", &[at(3)]));
        assert!(shown(&store).is_empty());
        // The same in one Commit (mdk#4271).
        assert!(scan("g1", &[at(8)]));
        assert!(scan("g1", &[at(3)]));
        assert!(shown(&store).is_empty());
        // A competing branch's own leaf filled at the same epoch shows
        // another signature key, and alerts after a Remove or an Add.
        let rival = PeerPqKeyLeaf {
            signature_key_hash: [9; 32],
            ..at(3)
        };
        assert!(!scan("g1", &[]));
        assert!(scan("g1", std::slice::from_ref(&rival)));
        assert!(scan("g1", &[at(3)]));
        assert!(scan("g1", &[at(8)]));
        assert!(!scan("g1", std::slice::from_ref(&rival)));
        assert_eq!(shown(&store), std::slice::from_ref(&downgrade));
        assert!(scan("g1", &[at(3)]));
        // A branch that fills the slot at another epoch and wins keeps the
        // alert through later Updates.
        assert!(scan("g1", &[at(9)]));
        assert!(!scan("g1", &[at(9)]));
        assert!(!scan("g1", &[at(9)]));
        assert_eq!(shown(&store), std::slice::from_ref(&downgrade));
        // A leaf with the old key, replaced by one without 0x8011, is not
        // flagged when the user confirms a new key.
        assert!(!scan("g2", &[leaf(0, "aa", Some(K1))]));
        assert!(scan(
            "g2",
            &[PeerPqKeyLeaf {
                incarnation_epoch: 5,
                ..leaf(0, "aa", None)
            }]
        ));
        assert!(store.confirm_peer_pq_key("aa", Some(K2), 3).unwrap());
        assert_eq!(
            shown(&store),
            [downgrade, ("aa".into(), None, Some("g2".into()))]
        );
    }

    /// Only leaves whose account is pinned and that carry another key or
    /// none conflict, and reading them writes nothing.
    #[test]
    fn conflicts_are_read_against_the_pins() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        store
            .check_key_package_pq_keys(&[("aa".into(), Some(K1))], 1)
            .unwrap();
        let leaves = [
            leaf(0, "aa", Some(K2)),
            leaf(1, "aa", Some(K1)),
            leaf(2, "aa", None),
            leaf(3, "bb", Some(K2)),
        ];
        assert_eq!(
            store.pq_key_conflicts(&leaves).unwrap(),
            [leaves[0].clone(), leaves[2].clone()]
        );
        assert_eq!(store.peer_pq_key_pin("bb").unwrap(), None);
    }
}
