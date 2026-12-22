//! Pre-compromise peer post-quantum key pins and the alerts they raise
//! (mdk#4157; `account-identity-proof-v3.md`, "Pre-compromise peer pinning").
//! See migrations 0254, 0256, 0257 and 0258 for the columns.
//!
//! A peer account is pinned to a set of `ML-DSA-44` keys (marmot#562): every
//! key this device verifies for it in its first observation of the account
//! (one KeyPackage selection or one group scan), since an account whose
//! devices have not yet converged on one key shows a key per device. While
//! pinned, a KeyPackage or leaf with a key outside the set, or without
//! `0x8011`, raises an alert until the user confirms the key, which adds it
//! to the set, or dismisses it; a KeyPackage without `0x8011` raises none
//! beside one that is accepted. A key a leaf moves off to another key of the
//! set is superseded, and leaves the set once no scanned leaf carries it.
//! A group's alerts are its current conflicts: a scan drops one whose leaf
//! is gone, and a group no longer live drops them all. An account's
//! KeyPackage alerts go when a later selection of its KeyPackages raises
//! none. Keys are stored as their SHA-256 (`pq_pubkey_hash`). This
//! device's own account is never passed in.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::base::connection::{CachedSql, canonical_group_id_hex};
use crate::{SqliteAppStorage, SqliteResultExt, i64_to_u64, u64_to_i64};
use cgka_traits::storage::{StorageError, StorageResult};
use rusqlite::params;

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
    /// This device joined from a Welcome, or its copy was restored after it
    /// ended and was forgotten: every leaf is new to it.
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

/// Each account's pinned keys, as one observation reads them.
type Pins = HashMap<String, BTreeSet<PqKeyHash>>;

impl SqliteAppStorage {
    /// The keys `account_id_hex` is pinned to, in order.
    pub fn peer_pq_key_pins(&self, account_id_hex: &str) -> StorageResult<Vec<PqKeyHash>> {
        let conn = self.lock()?;
        Ok(load_pins(&conn, &account_id_hex.to_ascii_lowercase())?
            .into_iter()
            .collect())
    }

    /// Record a scan of `group_id_hex`'s peer leaves at `now`: pin every
    /// key seen with `0x8011` for an account seen for the first time, then
    /// replace the group's alerts with its conflicts. A leaf conflicts when
    /// its account is pinned and it carries a key outside the set, or carries
    /// no `0x8011` and is new ([`GroupPqKeyScan::Join`], or not the slot's
    /// baseline: the leaf, with the same account and incarnation, that the
    /// slot's earlier scans accepted) or the baseline carried one. A leaf
    /// that never carried `0x8011` does not conflict. A leaf that conflicts
    /// for being new does not replace the baseline, so a reorg back to it
    /// raises nothing (mdk#4272). A baseline whose key the leaf replaced
    /// with another pinned key supersedes that key. Returns whether the
    /// alerts the user sees changed.
    pub fn record_group_pq_keys(
        &self,
        group_id_hex: &str,
        leaves: &[PeerPqKeyLeaf],
        scan: GroupPqKeyScan,
        now: u64,
    ) -> StorageResult<bool> {
        let group = canonical_group_id_hex(group_id_hex);
        let now = u64_to_i64(now)?;
        self.with_write_tx(|tx| {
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
                            key: hash,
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
            // Pin first, so no leaf order lets a leaf skip the check.
            let pins = pin_first_contact(
                tx,
                leaves
                    .iter()
                    .map(|leaf| (leaf.account_id_hex.to_ascii_lowercase(), leaf.pq_key_hash)),
                now,
            )?;
            let mut conflicts = BTreeMap::new();
            let mut superseded = Vec::new();
            for leaf in leaves {
                let account = leaf.account_id_hex.to_ascii_lowercase();
                let index = i64::from(leaf.leaf_index);
                let incarnation = u64_to_i64(leaf.incarnation_epoch)?;
                let pin = &pins[&account];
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
                                && was.signature_key.as_deref()
                                    == Some(&leaf.signature_key_hash[..])
                        }
                });
                let downgraded = match leaf.pq_key_hash {
                    None if !first_scan && !pin.is_empty() => match (scan, baseline) {
                        (GroupPqKeyScan::Commit, Some(was)) if continues => {
                            was.key.is_some() || was.downgraded
                        }
                        _ => true,
                    },
                    _ => false,
                };
                let mismatch = leaf
                    .pq_key_hash
                    .is_some_and(|seen| !pin.is_empty() && !pin.contains(&seen));
                // The leaf moved off a pinned key to another: its device took
                // the account's key.
                if continues
                    && let (Some(was), Some(seen)) = (
                        baseline.and_then(|was| was.key.as_deref()),
                        leaf.pq_key_hash,
                    )
                    && was != seen
                    && pin.contains(&seen)
                    && pin.iter().any(|key| key.as_slice() == was)
                {
                    superseded.push((account.clone(), was.to_vec(), seen.to_vec()));
                }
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
            // The key a leaf moved to is current again, so a leaf moving back
            // never leaves both keys superseded.
            for (account, was, seen) in &superseded {
                tx.execute_cached(
                    "UPDATE peer_pq_key_pins SET superseded = (pq_key_hash = ?2)
                 WHERE account_id_hex = ?1 AND pq_key_hash IN (?2, ?3)",
                    params![account, was, seen],
                )
                .storage()?;
            }
            // Accounts whose leaf left the group count too: that leaf may have
            // been the last to carry a superseded key.
            let retiring: BTreeSet<&String> = pins
                .keys()
                .chain(baselines.values().map(|baseline| &baseline.account))
                .collect();
            retire_superseded_pins(tx, retiring)?;
            let mut changed = false;
            let existing = group_alerts(tx, group.as_ref())?;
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
                        tx,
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
            changed |= prune(tx)?;
            Ok(changed)
        })
    }

    /// Check KeyPackages selected at `now`, each by its account and key:
    /// an unpinned account is pinned to every key its packages carry, and a
    /// package whose key is outside its account's set, or that has no
    /// `0x8011` while pinned, is refused. A refused key raises an alert; a
    /// package with no key does so only when the account has none accepted,
    /// as an old install's is not needed beside a usable one. An account with
    /// nothing to alert on drops its earlier KeyPackage alerts, and one with
    /// an accepted package drops at least the missing-key alert, whose
    /// confirmation would forget the pins. Returns which are accepted, in
    /// order, and whether the alerts the user sees changed.
    pub fn check_key_package_pq_keys(
        &self,
        packages: &[(String, Option<PqKeyHash>)],
        now: u64,
    ) -> StorageResult<(Vec<bool>, bool)> {
        let now = u64_to_i64(now)?;
        self.with_write_tx(|tx| {
            // Pin first, so no order lets a package skip the check.
            let pins = pin_first_contact(
                tx,
                packages
                    .iter()
                    .map(|(account, hash)| (account.to_ascii_lowercase(), *hash)),
                now,
            )?;
            let accepted: Vec<bool> = packages
                .iter()
                .map(|(account, hash)| admits(&pins[&account.to_ascii_lowercase()], *hash))
                .collect();
            let usable: BTreeSet<_> = packages
                .iter()
                .zip(&accepted)
                .filter(|(_, ok)| **ok)
                .map(|((account, _), _)| account.to_ascii_lowercase())
                .collect();
            let mut alerted = BTreeSet::new();
            let mut changed = false;
            for ((account, hash), ok) in packages.iter().zip(&accepted) {
                let account = account.to_ascii_lowercase();
                if !ok && (hash.is_some() || !usable.contains(&account)) {
                    alerted.insert(account.clone());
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
                            tx,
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
            }
            for account in pins.keys() {
                let clear_all = !alerted.contains(account);
                if !clear_all && !usable.contains(account) {
                    continue;
                }
                let shown = tx
                    .execute_cached(
                        "DELETE FROM peer_pq_key_alerts
                     WHERE account_id_hex = ?1 AND group_id_hex = '' AND dismissed_at IS NULL
                       AND (?2 OR observed_pq_key_hash = x'')",
                        params![account, clear_all],
                    )
                    .storage()?;
                tx.execute_cached(
                    "DELETE FROM peer_pq_key_alerts
                     WHERE account_id_hex = ?1 AND group_id_hex = ''
                       AND (?2 OR observed_pq_key_hash = x'')",
                    params![account, clear_all],
                )
                .storage()?;
                changed |= shown != 0;
            }
            changed |= prune(tx)?;
            Ok((accepted, changed))
        })
    }

    /// The leaves among `leaves` whose account is pinned and that carry a
    /// key outside its set or no `0x8011`. Reads only.
    pub fn pq_key_conflicts(&self, leaves: &[PeerPqKeyLeaf]) -> StorageResult<Vec<PeerPqKeyLeaf>> {
        let conn = self.lock()?;
        let mut conflicts = Vec::new();
        for leaf in leaves {
            let pins = load_pins(&conn, &leaf.account_id_hex.to_ascii_lowercase())?;
            if !admits(&pins, leaf.pq_key_hash) {
                conflicts.push(leaf.clone());
            }
        }
        Ok(conflicts)
    }

    /// The groups scanned here, lowercase hex.
    pub fn pq_key_scanned_groups(&self) -> StorageResult<Vec<String>> {
        let conn = self.lock()?;
        crate::app::query_rows(
            &conn,
            "SELECT group_id_hex FROM group_pq_key_scans ORDER BY group_id_hex",
            [],
            |row| row.get(0),
        )
    }

    /// Forget `group_id_hex`, which is no longer live here (left, removed,
    /// disbanded or replaced by a ReInit): its alerts, its scanned leaves
    /// and its scan, then the superseded keys only its leaves carried.
    /// Returns whether the alerts the user sees changed.
    pub fn forget_group_pq_keys(&self, group_id_hex: &str) -> StorageResult<bool> {
        let group = canonical_group_id_hex(group_id_hex);
        self.with_write_tx(|tx| {
            let accounts: Vec<String> = crate::app::query_rows(
                tx,
                "SELECT DISTINCT account_id_hex FROM group_leaf_pq_keys WHERE group_id_hex = ?1",
                params![group.as_ref()],
                |row| row.get(0),
            )?;
            let shown = tx
                .execute_cached(
                    "DELETE FROM peer_pq_key_alerts WHERE group_id_hex = ?1 AND dismissed_at IS NULL",
                    params![group.as_ref()],
                )
                .storage()?;
            for table in [
                "peer_pq_key_alerts",
                "group_leaf_pq_keys",
                "group_pq_key_scans",
            ] {
                tx.execute_cached(
                    &format!("DELETE FROM {table} WHERE group_id_hex = ?1"),
                    params![group.as_ref()],
                )
                .storage()?;
            }
            retire_superseded_pins(tx, accounts.iter())?;
            Ok(shown != 0)
        })
    }

    /// The alerts the user has not dismissed, the earliest first.
    pub fn peer_pq_key_alerts(&self) -> StorageResult<Vec<PeerPqKeyAlertRecord>> {
        let conn = self.lock()?;
        // The pin shown is the account's latest key still in use.
        let rows = crate::app::query_rows::<(
            String,
            Vec<u8>,
            Option<Vec<u8>>,
            String,
            Option<i64>,
            String,
            i64,
        )>(
            &conn,
            "SELECT a.account_id_hex, a.observed_pq_key_hash,
                        (SELECT p.pq_key_hash FROM peer_pq_key_pins p
                         WHERE p.account_id_hex = a.account_id_hex
                         ORDER BY p.superseded ASC, p.pinned_at DESC, p.pq_key_hash ASC
                         LIMIT 1),
                        a.group_id_hex, a.leaf_index, a.source, a.first_seen_at
                 FROM peer_pq_key_alerts a
                 WHERE a.dismissed_at IS NULL
                 ORDER BY a.first_seen_at ASC, a.account_id_hex ASC, a.group_id_hex ASC,
                          a.observed_pq_key_hash ASC",
            [],
            |row| row.try_into(),
        )?;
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

    /// Accept `observed` for `account_id_hex` at `now`: add it to the
    /// account's set, or, for `None` (no `0x8011`), clear the set so the
    /// account is pinned again at its next `0x8011`. Drops the account's
    /// alerts for that key. Returns whether the pins or the alerts the user
    /// sees changed.
    pub fn confirm_peer_pq_key(
        &self,
        account_id_hex: &str,
        observed: Option<PqKeyHash>,
        now: u64,
    ) -> StorageResult<bool> {
        let account = account_id_hex.to_ascii_lowercase();
        let now = u64_to_i64(now)?;
        self.with_write_tx(|tx| {
            let mut changed = match observed {
                Some(key) => tx
                    .execute_cached(
                        "INSERT INTO peer_pq_key_pins (account_id_hex, pq_key_hash, pinned_at)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(account_id_hex, pq_key_hash) DO UPDATE
                     SET superseded = 0, pinned_at = excluded.pinned_at
                     WHERE superseded",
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
            Ok(changed)
        })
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
    /// The key it carried, if any.
    key: Option<Vec<u8>>,
    downgraded: bool,
    held: bool,
    signature_key: Option<Vec<u8>>,
}

fn hash(bytes: Vec<u8>) -> StorageResult<PqKeyHash> {
    PqKeyHash::try_from(bytes.as_slice())
        .map_err(|_| StorageError::Backend("stored post-quantum key hash is not 32 bytes".into()))
}

fn load_pins(conn: &rusqlite::Connection, account: &str) -> StorageResult<BTreeSet<PqKeyHash>> {
    let rows = crate::app::query_rows(
        conn,
        "SELECT pq_key_hash FROM peer_pq_key_pins WHERE account_id_hex = ?1",
        params![account],
        |row| row.get::<_, Vec<u8>>(0),
    )?;
    rows.into_iter().map(hash).collect()
}

/// Whether a key set admits `seen`: an unpinned account admits anything, a
/// pinned one only a key in its set.
fn admits(pins: &BTreeSet<PqKeyHash>, seen: Option<PqKeyHash>) -> bool {
    pins.is_empty() || seen.is_some_and(|seen| pins.contains(&seen))
}

/// The pinned keys of each account in one observation's `seen` (account and
/// key pairs), pinning every key seen for an account that has none.
fn pin_first_contact(
    tx: &rusqlite::Connection,
    seen: impl IntoIterator<Item = (String, Option<PqKeyHash>)>,
    now: i64,
) -> StorageResult<Pins> {
    let mut observed: BTreeMap<String, BTreeSet<PqKeyHash>> = BTreeMap::new();
    for (account, key) in seen {
        let keys = observed.entry(account).or_default();
        keys.extend(key);
    }
    let mut pins = Pins::with_capacity(observed.len());
    for (account, keys) in observed {
        let mut pinned = load_pins(tx, &account)?;
        if pinned.is_empty() {
            for key in &keys {
                tx.execute_cached(
                    "INSERT INTO peer_pq_key_pins (account_id_hex, pq_key_hash, pinned_at)
                     VALUES (?1, ?2, ?3)",
                    params![account, key.to_vec(), now],
                )
                .storage()?;
            }
            pinned = keys;
        }
        pins.insert(account, pinned);
    }
    Ok(pins)
}

/// Drop each of `accounts`' superseded keys that no scanned leaf the group
/// holds carries any more, keeping every account at least one key that is
/// not superseded.
fn retire_superseded_pins<'a>(
    tx: &rusqlite::Connection,
    accounts: impl IntoIterator<Item = &'a String>,
) -> StorageResult<()> {
    for account in accounts {
        tx.execute_cached(
            "DELETE FROM peer_pq_key_pins
             WHERE account_id_hex = ?1 AND superseded
               AND NOT EXISTS (
                   SELECT 1 FROM group_leaf_pq_keys AS leaf
                   WHERE leaf.account_id_hex = peer_pq_key_pins.account_id_hex
                     AND leaf.pq_key_hash = peer_pq_key_pins.pq_key_hash AND leaf.held)
               AND EXISTS (
                   SELECT 1 FROM peer_pq_key_pins AS kept
                   WHERE kept.account_id_hex = ?1 AND NOT kept.superseded)",
            params![account],
        )
        .storage()?;
    }
    Ok(())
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

    fn commit_scan(store: &SqliteAppStorage) -> impl Fn(&str, &[PeerPqKeyLeaf]) -> bool + '_ {
        |group, leaves| {
            store
                .record_group_pq_keys(group, leaves, GroupPqKeyScan::Commit, 2)
                .unwrap()
        }
    }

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
            (vec![false, true], false)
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

    /// An account's first observation pins every key in it, as each of its
    /// devices shows its own until they converge (marmot#562). A key seen
    /// later alerts until confirmed, which adds it to the set and leaves the
    /// other keys' leaves alone.
    #[test]
    fn first_contact_pins_every_key_and_confirming_adds_one() {
        const K3: PqKeyHash = [3; 32];
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        assert_eq!(
            store
                .check_key_package_pq_keys(&[("aa".into(), Some(K2)), ("aa".into(), Some(K1))], 1)
                .unwrap(),
            (vec![true, true], false)
        );
        assert_eq!(store.peer_pq_key_pins("aa").unwrap(), [K1, K2]);
        assert!(
            !store
                .record_group_pq_keys(
                    "g1",
                    &[leaf(0, "bb", Some(K1)), leaf(1, "bb", Some(K2))],
                    GroupPqKeyScan::Join,
                    2,
                )
                .unwrap()
        );
        assert_eq!(store.peer_pq_key_pins("bb").unwrap(), [K1, K2]);
        assert!(
            store
                .record_group_pq_keys(
                    "g1",
                    &[
                        leaf(0, "bb", Some(K1)),
                        leaf(1, "bb", Some(K2)),
                        leaf(2, "bb", Some(K3))
                    ],
                    GroupPqKeyScan::Commit,
                    3,
                )
                .unwrap()
        );
        assert_eq!(
            alerts(&store),
            [(
                "bb".into(),
                Some(K3),
                Some("g1".into()),
                PeerPqKeyAlertSource::Commit
            )]
        );
        assert!(store.confirm_peer_pq_key("bb", Some(K3), 4).unwrap());
        assert_eq!(store.peer_pq_key_pins("bb").unwrap(), [K1, K2, K3]);
        assert!(alerts(&store).is_empty());
        assert!(
            store
                .pq_key_conflicts(&[leaf(0, "bb", Some(K1)), leaf(2, "bb", Some(K3))])
                .unwrap()
                .is_empty()
        );
    }

    /// A leaf that moves off a pinned key to another pinned key, as a device
    /// taking the account's seed does, supersedes the old key, which leaves
    /// the set once no scanned leaf carries it; a later leaf with it alerts.
    /// A group forgotten takes its alerts and leaves with it.
    #[test]
    fn a_key_its_leaves_moved_off_leaves_the_set() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let scan = commit_scan(&store);
        assert!(!scan(
            "g1",
            &[leaf(0, "aa", Some(K1)), leaf(1, "aa", Some(K2))]
        ));
        assert!(!scan(
            "g2",
            &[leaf(0, "aa", Some(K1)), leaf(1, "aa", Some(K2))]
        ));
        assert_eq!(store.peer_pq_key_pins("aa").unwrap(), [K1, K2]);
        // The device behind leaf 1 took K1, and refreshed its leaf in g1
        // only: g2 still holds K2.
        assert!(!scan(
            "g1",
            &[leaf(0, "aa", Some(K1)), leaf(1, "aa", Some(K1))]
        ));
        assert_eq!(store.peer_pq_key_pins("aa").unwrap(), [K1, K2]);
        assert!(!scan(
            "g2",
            &[leaf(0, "aa", Some(K1)), leaf(1, "aa", Some(K1))]
        ));
        assert_eq!(store.peer_pq_key_pins("aa").unwrap(), [K1]);
        // A leaf with the retired key is a key change again.
        assert!(scan(
            "g3",
            &[PeerPqKeyLeaf {
                incarnation_epoch: 9,
                ..leaf(0, "aa", Some(K2))
            }]
        ));
        assert_eq!(alerts(&store).len(), 1);
        assert!(store.forget_group_pq_keys("g3").unwrap());
        assert!(alerts(&store).is_empty());
        assert!(!store.forget_group_pq_keys("g3").unwrap());
        assert_eq!(store.pq_key_scanned_groups().unwrap(), ["g1", "g2"]);
    }

    /// A superseded key stays while a held leaf still carries it, and goes
    /// once the last such leaf's group is forgotten or the leaf leaves.
    #[test]
    fn forgetting_a_group_or_a_leaf_leaving_retires_the_keys_only_it_carried() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let scan = commit_scan(&store);
        scan("g1", &[leaf(0, "aa", Some(K1)), leaf(1, "aa", Some(K2))]);
        scan("g2", &[leaf(1, "aa", Some(K2))]);
        scan("g3", &[leaf(1, "aa", Some(K2))]);
        scan("g1", &[leaf(0, "aa", Some(K1)), leaf(1, "aa", Some(K1))]);
        assert_eq!(store.peer_pq_key_pins("aa").unwrap(), [K1, K2]);
        assert!(!store.forget_group_pq_keys("g2").unwrap());
        assert_eq!(store.peer_pq_key_pins("aa").unwrap(), [K1, K2]);
        // The account's only leaf in g3 leaves.
        scan("g3", &[]);
        assert_eq!(store.peer_pq_key_pins("aa").unwrap(), [K1]);
    }

    /// A leaf that moves back to the key it moved off leaves that key
    /// current, so the set still converges on the key every leaf ends on.
    #[test]
    fn a_leaf_moving_back_keeps_the_set_converging() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let scan = commit_scan(&store);
        scan("g1", &[leaf(0, "aa", Some(K1)), leaf(1, "aa", Some(K2))]);
        scan("g2", &[leaf(1, "aa", Some(K2))]);
        scan("g1", &[leaf(0, "aa", Some(K1)), leaf(1, "aa", Some(K1))]);
        scan("g1", &[leaf(0, "aa", Some(K1)), leaf(1, "aa", Some(K2))]);
        scan("g1", &[leaf(0, "aa", Some(K1)), leaf(1, "aa", Some(K1))]);
        assert_eq!(store.peer_pq_key_pins("aa").unwrap(), [K1, K2]);
        scan("g2", &[leaf(1, "aa", Some(K1))]);
        assert_eq!(store.peer_pq_key_pins("aa").unwrap(), [K1]);
    }

    /// A group forgotten when its copy ended and scanned again as a join
    /// when the copy is restored still alerts on a leaf without `0x8011`.
    #[test]
    fn a_restored_copy_is_checked_like_a_join() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let downgraded = [leaf(1, "aa", None)];
        store
            .record_group_pq_keys("g1", &[leaf(1, "aa", Some(K1))], GroupPqKeyScan::Join, 1)
            .unwrap();
        assert!(
            store
                .record_group_pq_keys("g1", &downgraded, GroupPqKeyScan::Commit, 2)
                .unwrap()
        );
        assert!(store.forget_group_pq_keys("g1").unwrap());
        assert!(
            store
                .record_group_pq_keys("g1", &downgraded, GroupPqKeyScan::Join, 3)
                .unwrap()
        );
        assert_eq!(
            alerts(&store),
            [(
                "aa".into(),
                None,
                Some("g1".into()),
                PeerPqKeyAlertSource::Welcome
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

    /// An old install's KeyPackage without `0x8011` is left out silently
    /// while another of the account's packages is accepted, which also drops
    /// the alert raised when it had none. A changed key still alerts, and
    /// another account's packages do not count.
    #[test]
    fn a_key_package_without_a_key_alerts_only_when_none_is_accepted() {
        use PeerPqKeyAlertSource::KeyPackage;
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let check = |keys: &[Option<PqKeyHash>]| {
            let packages: Vec<_> = keys.iter().map(|key| ("aa".into(), *key)).collect();
            store.check_key_package_pq_keys(&packages, 10).unwrap()
        };
        assert_eq!(check(&[Some(K1), None]), (vec![true, false], false));
        assert_eq!(store.peer_pq_key_pins("aa").unwrap(), [K1]);
        assert!(alerts(&store).is_empty());

        let missing = ("aa".into(), None, None, KeyPackage);
        assert_eq!(check(&[None]), (vec![false], true));
        assert_eq!(alerts(&store), std::slice::from_ref(&missing));
        assert_eq!(check(&[None, Some(K1)]), (vec![false, true], true));
        assert!(alerts(&store).is_empty());

        // Beside a changed key, the missing-key alert goes and the other stays.
        assert_eq!(check(&[None]), (vec![false], true));
        assert_eq!(
            check(&[None, Some(K1), Some(K2)]),
            (vec![false, true, false], true)
        );
        assert_eq!(alerts(&store), [("aa".into(), Some(K2), None, KeyPackage)]);

        let mixed = [("AA".into(), None), ("bb".into(), Some(K2))];
        assert_eq!(
            store.check_key_package_pq_keys(&mixed, 20).unwrap(),
            (vec![false, true], true)
        );
        assert!(alerts(&store).contains(&missing));
    }

    /// The first key seen for an account is its pin. A KeyPackage with
    /// another key, or with none, is refused and raises an alert until the
    /// user confirms it, and confirming adds it to the set. A later selection
    /// with no conflict drops the account's KeyPackage alerts.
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
        assert_eq!(store.peer_pq_key_pins("aa").unwrap(), [K1]);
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
        assert_eq!(store.peer_pq_key_pins("aa").unwrap(), [K1, K2]);
        assert_eq!(alerts(&store), [("aa".into(), None, None, KeyPackage)]);
        // The account offers no KeyPackage without 0x8011 any more.
        assert_eq!(check(Some(K2)), (vec![true], true));
        assert!(alerts(&store).is_empty());
        // Accepting a KeyPackage without 0x8011 clears the pins; the next key
        // pins again.
        assert_eq!(check(None), (vec![false], true));
        assert!(store.confirm_peer_pq_key("aa", None, 30).unwrap());
        assert!(alerts(&store).is_empty());
        assert_eq!(check(None), (vec![true], false));
        assert_eq!(check(Some(K1)), (vec![true], false));
        assert_eq!(store.peer_pq_key_pins("aa").unwrap(), [K1]);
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
        assert!(store.peer_pq_key_pins("cc").unwrap().is_empty());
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
        assert_eq!(store.peer_pq_key_pins("bb").unwrap(), [K1]);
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
    /// it is gone.
    #[test]
    fn a_reorg_back_to_the_earlier_leaf_drops_its_alert() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        store
            .check_key_package_pq_keys(&[("aa".into(), Some(K1))], 1)
            .unwrap();
        let scan = commit_scan(&store);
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
        // Confirming a new key flags no leaf: the old key stays pinned.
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
        assert!(store.peer_pq_key_pins("bb").unwrap().is_empty());
    }
}
