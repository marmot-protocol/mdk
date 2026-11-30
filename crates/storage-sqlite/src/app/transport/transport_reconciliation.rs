//! Durable, account-private NIP-77 set-reconciliation inventory.

#[cfg(test)]
use crate::SqliteAccountStorage;
use crate::base::connection::CachedSql;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{SqliteAppStorage, SqliteResultExt, base::connection::retry_on_busy};
use cgka_traits::storage::{StorageError, StorageResult};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

const INBOX_ROUTE_KIND: i64 = 0;
const GROUP_ROUTE_KIND: i64 = 1;
/// A route advertises at most this many exact event ids to NIP-77. When the
/// bound is crossed, an entire authored-time bucket is retired and the durable
/// lower bound advances past it, so compacted ids cannot reappear as missing.
pub const TRANSPORT_RECONCILIATION_MAX_ITEMS_PER_ROUTE: usize = 16_384;
/// The correctness backstop is deliberately finite. Relays and clients may
/// retain more history, but automatic late-publication repair is guaranteed
/// only inside this rolling route-local window.
pub const TRANSPORT_RECONCILIATION_RETENTION_SECS: u64 = 30 * 24 * 60 * 60;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TransportReconciliationRoute {
    Inbox,
    Group([u8; 32]),
}

impl TransportReconciliationRoute {
    pub(crate) fn storage_key(&self) -> (i64, &[u8]) {
        match self {
            Self::Inbox => (INBOX_ROUTE_KIND, &[]),
            Self::Group(route_id) => (GROUP_ROUTE_KIND, route_id),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportReconciliationItem {
    pub event_id: [u8; 32],
    pub created_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportReconciliationInventory {
    pub since: u64,
    pub items: Vec<TransportReconciliationItem>,
}

fn unix_now_secs() -> StorageResult<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|error| StorageError::Backend(format!("system clock before Unix epoch: {error}")))
}

fn read_inventory_since_tx(
    conn: &rusqlite::Connection,
    route_kind: i64,
    route_id: &[u8],
    configured_floor: u64,
) -> StorageResult<u64> {
    let stored: Option<i64> = conn
        .query_row_cached(
            "SELECT inventory_since
             FROM transport_reconciliation_route_state
             WHERE route_kind = ?1 AND route_id = ?2",
            params![route_kind, route_id],
            |row| row.get(0),
        )
        .optional()
        .storage()?;
    let stored = stored
        .map(|value| {
            u64::try_from(value).map_err(|_| {
                StorageError::Serialization(
                    "invalid transport reconciliation inventory floor".to_owned(),
                )
            })
        })
        .transpose()?
        .unwrap_or(0);
    Ok(stored.max(configured_floor))
}

fn route_state_floor_tx(
    tx: &Transaction<'_>,
    route_kind: i64,
    route_id: &[u8],
    configured_floor: i64,
) -> StorageResult<i64> {
    let floor = tx
        .query_row_cached(
            "INSERT INTO transport_reconciliation_route_state (
             route_kind, route_id, inventory_since
         ) VALUES (?1, ?2, ?3)
         ON CONFLICT(route_kind, route_id) DO UPDATE SET
             inventory_since = MAX(inventory_since, excluded.inventory_since)
         RETURNING inventory_since",
            params![route_kind, route_id, configured_floor],
            |row| row.get(0),
        )
        .storage()?;
    crate::app::account_recovery::delete_inventory_tx(
        tx,
        "route_kind = ?1 AND route_id = ?2 AND created_at < ?3",
        params![route_kind, route_id, configured_floor],
    )?;
    Ok(floor)
}

/// Whether the account holds `item` (seen, no release journaled) on a route
/// the engine has not deleted. The inbox is never deleted.
fn held_on_live_route(
    tx: &Transaction<'_>,
    route: &TransportReconciliationRoute,
    item: &TransportReconciliationItem,
) -> StorageResult<bool> {
    if !crate::app::transport::delivery_spill::already_seen(tx, &item.event_id)? {
        return Ok(false);
    }
    match route {
        TransportReconciliationRoute::Inbox => Ok(true),
        TransportReconciliationRoute::Group(route_id) => tx
            .query_row_cached(
                crate::cross::views::GROUP_ROUTE_EXISTS_SQL,
                [route_id.as_slice()],
                |row| row.get(0),
            )
            .storage(),
    }
}

fn compact_route_tx(tx: &Transaction<'_>, route_kind: i64, route_id: &[u8]) -> StorageResult<()> {
    let overflow_cutoff = tx
        .query_row_cached(
            "SELECT created_at
             FROM transport_reconciliation_items
             WHERE route_kind = ?1 AND route_id = ?2
             ORDER BY created_at DESC, event_id DESC
             LIMIT 1 OFFSET ?3",
            params![
                route_kind,
                route_id,
                i64::try_from(TRANSPORT_RECONCILIATION_MAX_ITEMS_PER_ROUTE).map_err(|_| {
                    StorageError::Serialization(
                        "transport reconciliation item bound exceeds SQLite range".to_owned(),
                    )
                })?
            ],
            |row| row.get::<_, i64>(0),
        )
        .optional()
        .storage()?;
    let Some(overflow_cutoff) = overflow_cutoff else {
        return Ok(());
    };
    let compacted_floor = overflow_cutoff.saturating_add(1);
    crate::app::account_recovery::delete_inventory_tx(
        tx,
        "route_kind = ?1 AND route_id = ?2 AND created_at < ?3",
        params![route_kind, route_id, compacted_floor],
    )?;
    tx.execute_cached(
        "UPDATE transport_reconciliation_route_state
         SET inventory_since = MAX(inventory_since, ?3)
         WHERE route_kind = ?1 AND route_id = ?2",
        params![route_kind, route_id, compacted_floor],
    )
    .storage()?;
    Ok(())
}

impl SqliteAppStorage {
    /// Remember transport events in the exact set advertised during NIP-77
    /// reconciliation in one transaction. Rows follow confirmed durable
    /// retention; resource-refused input must remain absent
    /// so a later reconciliation fetches it again.
    pub fn record_reconciliation_items<'a>(
        &self,
        items: impl Iterator<
            Item = (
                &'a TransportReconciliationRoute,
                &'a TransportReconciliationItem,
            ),
        > + Clone,
    ) -> StorageResult<()> {
        self.record_items(items, false)
    }

    /// As [`Self::record_reconciliation_items`], recording only the events the
    /// seen index holds and no release has journaled, on routes the engine has
    /// not deleted, judged in the same transaction. The seen test is the one
    /// staging applies before it lets a staged copy go
    /// (`settle_staged_recovery_events`). A writer that records after its
    /// ingests leaves what recording at each ingest would have left once a
    /// release or route deletion in between had cleared it: it never
    /// advertises an event released in between, nor recreates a deleted
    /// route's inventory.
    pub fn record_held_reconciliation_items<'a>(
        &self,
        items: impl Iterator<
            Item = (
                &'a TransportReconciliationRoute,
                &'a TransportReconciliationItem,
            ),
        > + Clone,
    ) -> StorageResult<()> {
        self.record_items(items, true)
    }

    fn record_items<'a>(
        &self,
        items: impl Iterator<
            Item = (
                &'a TransportReconciliationRoute,
                &'a TransportReconciliationItem,
            ),
        > + Clone,
        held_only: bool,
    ) -> StorageResult<()> {
        if items.clone().next().is_none() {
            return Ok(());
        }
        let configured_floor =
            unix_now_secs()?.saturating_sub(TRANSPORT_RECONCILIATION_RETENTION_SECS);
        let configured_floor = i64::try_from(configured_floor).map_err(|_| {
            StorageError::Serialization(
                "transport reconciliation retention floor exceeds SQLite range".to_owned(),
            )
        })?;
        retry_on_busy(|| {
            let mut conn = self.connection.lock()?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .storage()?;
            let mut active_route: Option<&TransportReconciliationRoute> = None;
            let mut inventory_since = 0;
            let mut inserted = false;
            for (route, item) in items.clone() {
                if held_only && !held_on_live_route(&tx, route, item)? {
                    continue;
                }
                let created_at = i64::try_from(item.created_at).map_err(|_| {
                    StorageError::Serialization(
                        "transport reconciliation timestamp exceeds SQLite range".to_owned(),
                    )
                })?;
                let (route_kind, route_id) = route.storage_key();
                if active_route != Some(route) {
                    if let Some(previous) = active_route
                        && inserted
                    {
                        let (kind, id) = previous.storage_key();
                        compact_route_tx(&tx, kind, id)?;
                    }
                    inventory_since =
                        route_state_floor_tx(&tx, route_kind, route_id, configured_floor)?;
                    active_route = Some(route);
                    inserted = false;
                }
                if created_at >= inventory_since {
                    inserted |= tx
                        .execute_cached(
                            "INSERT OR IGNORE INTO transport_reconciliation_items (
                             route_kind, route_id, event_id, created_at
                         ) VALUES (?1, ?2, ?3, ?4)",
                            params![route_kind, route_id, item.event_id.as_slice(), created_at],
                        )
                        .storage()?
                        != 0;
                }
            }
            if let Some(route) = active_route
                && inserted
            {
                let (kind, id) = route.storage_key();
                compact_route_tx(&tx, kind, id)?;
            }
            tx.commit().storage()?;
            Ok(())
        })
    }

    /// Exact worker-retained membership, after the caller synchronizes release
    /// receipts. SDK seen caches and successful fetches are not admission proof.
    /// Inventory eviction may return false conservatively for an older copy.
    pub fn retained_recovery_event(
        &self,
        route: &TransportReconciliationRoute,
        event_id: &[u8; 32],
        since: Option<u64>,
        until: u64,
    ) -> StorageResult<bool> {
        let (kind, route_id) = route.storage_key();
        let bound = |value| {
            i64::try_from(value).map_err(|_| {
                StorageError::Serialization("recovery timestamp exceeds SQLite range".into())
            })
        };
        self.lock()?
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM transport_reconciliation_items
             WHERE route_kind=?1 AND route_id=?2 AND event_id=?3
             AND created_at >= ?4 AND created_at <= ?5)",
                params![
                    kind,
                    route_id,
                    event_id.as_slice(),
                    bound(since.unwrap_or(0))?,
                    bound(until)?
                ],
                |row| row.get(0),
            )
            .storage()
    }

    /// Read the advisory replay position of an existing account-owned route.
    /// Inventory initialization establishes ownership; a retired route is not recreated.
    pub fn transport_reconciliation_replay_cursor(
        &self,
        route: &TransportReconciliationRoute,
    ) -> StorageResult<Option<[u8; 32]>> {
        let (kind, id) = route.storage_key();
        let bytes: Option<Vec<u8>> = self
            .lock()?
            .query_row_cached(
                "SELECT replay_after FROM transport_reconciliation_route_state
             WHERE route_kind = ?1 AND route_id = ?2",
                params![kind, id],
                |row| row.get(0),
            )
            .optional()
            .storage()?
            .ok_or(StorageError::NotFound)?;
        bytes
            .map(|bytes| {
                bytes.try_into().map_err(|_| {
                    StorageError::Serialization(
                        "invalid transport reconciliation replay cursor".into(),
                    )
                })
            })
            .transpose()
    }

    /// Record selection before replay I/O; this never admits an event.
    /// Update only an existing route, so a cancelled repair cannot resurrect one
    /// deleted while its network comparison was in flight.
    pub fn advance_transport_reconciliation_replay_cursor(
        &self,
        route: &TransportReconciliationRoute,
        cursor: Option<[u8; 32]>,
    ) -> StorageResult<()> {
        let (kind, id) = route.storage_key();
        retry_on_busy(|| {
            let changed = self
                .lock()?
                .execute_cached(
                    "UPDATE transport_reconciliation_route_state SET replay_after = ?3
                 WHERE route_kind = ?1 AND route_id = ?2",
                    params![kind, id, cursor.as_ref().map(|id| id.as_slice())],
                )
                .storage()?;
            if changed == 0 {
                return Err(StorageError::NotFound);
            }
            Ok(())
        })
    }

    pub fn transport_reconciliation_inventory(
        &self,
        route: &TransportReconciliationRoute,
        reconcile_until: u64,
    ) -> StorageResult<TransportReconciliationInventory> {
        let configured_floor =
            reconcile_until.saturating_sub(TRANSPORT_RECONCILIATION_RETENTION_SECS);
        let configured_floor = i64::try_from(configured_floor).map_err(|_| {
            StorageError::Serialization(
                "transport reconciliation retention floor exceeds SQLite range".to_owned(),
            )
        })?;
        let (route_kind, route_id) = route.storage_key();
        retry_on_busy(|| {
            let mut conn = self.connection.lock()?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .storage()?;
            let inventory_since =
                route_state_floor_tx(&tx, route_kind, route_id, configured_floor)?;
            compact_route_tx(&tx, route_kind, route_id)?;
            let inventory_since = tx
                .query_row_cached(
                    "SELECT inventory_since
                     FROM transport_reconciliation_route_state
                     WHERE route_kind = ?1 AND route_id = ?2",
                    params![route_kind, route_id],
                    |row| row.get::<_, i64>(0),
                )
                .storage()?
                .max(inventory_since);
            let mut statement = tx
                .prepare_cached(
                    "SELECT event_id, created_at
                     FROM transport_reconciliation_items
                     WHERE route_kind = ?1 AND route_id = ?2 AND created_at >= ?3
                     ORDER BY created_at, event_id",
                )
                .storage()?;
            let items = statement
                .query_map(params![route_kind, route_id, inventory_since], |row| {
                    let event_id = row.get::<_, Vec<u8>>(0)?;
                    let created_at = row.get::<_, i64>(1)?;
                    Ok((event_id, created_at))
                })
                .storage()?
                .map(|row| {
                    let (event_id, created_at) = row.storage()?;
                    let event_id = event_id.try_into().map_err(|_| {
                        StorageError::Serialization(
                            "invalid transport reconciliation event id".to_owned(),
                        )
                    })?;
                    let created_at = u64::try_from(created_at).map_err(|_| {
                        StorageError::Serialization(
                            "invalid transport reconciliation timestamp".to_owned(),
                        )
                    })?;
                    Ok(TransportReconciliationItem {
                        event_id,
                        created_at,
                    })
                })
                .collect::<StorageResult<Vec<_>>>()?;
            drop(statement);
            tx.commit().storage()?;
            Ok(TransportReconciliationInventory {
                since: u64::try_from(inventory_since).map_err(|_| {
                    StorageError::Serialization(
                        "invalid transport reconciliation inventory floor".to_owned(),
                    )
                })?,
                items,
            })
        })
    }

    /// Read-only effective inventory floor for `route` at `reconcile_until`,
    /// without creating route state or pruning expired rows.
    pub fn transport_reconciliation_inventory_since(
        &self,
        route: &TransportReconciliationRoute,
        reconcile_until: u64,
    ) -> StorageResult<u64> {
        let configured_floor =
            reconcile_until.saturating_sub(TRANSPORT_RECONCILIATION_RETENTION_SECS);
        let (route_kind, route_id) = route.storage_key();
        let conn = self.lock()?;
        read_inventory_since_tx(&conn, route_kind, route_id, configured_floor)
    }

    /// Read-only inventory items for `route` within `[since, until]` at or
    /// above the effective floor for `reconcile_until`. Unlike
    /// [`Self::transport_reconciliation_inventory`], this takes no write
    /// transaction and scans only the requested timestamp window through the
    /// `(route_kind, route_id, created_at, event_id)` index.
    pub fn transport_reconciliation_inventory_in_range(
        &self,
        route: &TransportReconciliationRoute,
        reconcile_until: u64,
        since: u64,
        until: u64,
    ) -> StorageResult<TransportReconciliationInventory> {
        let configured_floor =
            reconcile_until.saturating_sub(TRANSPORT_RECONCILIATION_RETENTION_SECS);
        let (route_kind, route_id) = route.storage_key();
        let mut conn = self.lock()?;
        // Deferred read-only transaction: takes no write lock and keeps one
        // consistent WAL snapshot across the floor read and the item query.
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .storage()?;
        let inventory_since = read_inventory_since_tx(&tx, route_kind, route_id, configured_floor)?;
        let lower = since.max(inventory_since);
        if lower > until {
            return Ok(TransportReconciliationInventory {
                since: inventory_since,
                items: Vec::new(),
            });
        }
        let Ok(lower_i64) = i64::try_from(lower) else {
            return Ok(TransportReconciliationInventory {
                since: inventory_since,
                items: Vec::new(),
            });
        };
        let upper_i64 = i64::try_from(until).unwrap_or(i64::MAX);
        let mut statement = tx
            .prepare_cached(
                "SELECT event_id, created_at
                 FROM transport_reconciliation_items
                 WHERE route_kind = ?1 AND route_id = ?2
                   AND created_at >= ?3 AND created_at <= ?4
                 ORDER BY created_at, event_id",
            )
            .storage()?;
        let items = statement
            .query_map(params![route_kind, route_id, lower_i64, upper_i64], |row| {
                let event_id = row.get::<_, Vec<u8>>(0)?;
                let created_at = row.get::<_, i64>(1)?;
                Ok((event_id, created_at))
            })
            .storage()?
            .map(|row| {
                let (event_id, created_at) = row.storage()?;
                let event_id = event_id.try_into().map_err(|_| {
                    StorageError::Serialization(
                        "invalid transport reconciliation event id".to_owned(),
                    )
                })?;
                let created_at = u64::try_from(created_at).map_err(|_| {
                    StorageError::Serialization(
                        "invalid transport reconciliation timestamp".to_owned(),
                    )
                })?;
                Ok(TransportReconciliationItem {
                    event_id,
                    created_at,
                })
            })
            .collect::<StorageResult<Vec<_>>>()?;
        Ok(TransportReconciliationInventory {
            since: inventory_since,
            items,
        })
    }

    pub fn transport_reconciliation_route_cursor(
        &self,
    ) -> StorageResult<Option<TransportReconciliationRoute>> {
        let conn = self.connection.lock()?;
        let row = conn
            .query_row_cached(
                "SELECT route_kind, route_id
                 FROM transport_reconciliation_scheduler
                 WHERE singleton = 1",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()
            .storage()?;
        row.map(|(route_kind, route_id)| match route_kind {
            INBOX_ROUTE_KIND if route_id.is_empty() => Ok(TransportReconciliationRoute::Inbox),
            GROUP_ROUTE_KIND => route_id
                .try_into()
                .map(TransportReconciliationRoute::Group)
                .map_err(|_| {
                    StorageError::Serialization(
                        "invalid transport reconciliation route cursor".to_owned(),
                    )
                }),
            _ => Err(StorageError::Serialization(
                "invalid transport reconciliation route cursor".to_owned(),
            )),
        })
        .transpose()
    }

    pub fn advance_transport_reconciliation_route_cursor(
        &self,
        route: &TransportReconciliationRoute,
    ) -> StorageResult<()> {
        let (route_kind, route_id) = route.storage_key();
        retry_on_busy(|| {
            self.connection
                .lock()?
                .execute_cached(
                    "INSERT INTO transport_reconciliation_scheduler (
                         singleton, route_kind, route_id
                     ) VALUES (1, ?1, ?2)
                     ON CONFLICT(singleton) DO UPDATE SET
                         route_kind = excluded.route_kind,
                         route_id = excluded.route_id",
                    params![route_kind, route_id],
                )
                .storage()?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A frozen scope the old recovery owner left over `route` from `since`
    /// to `until`, with one covered checkpoint, for the account-open
    /// conversion to read. Removing inventory it overlaps voids it.
    fn seed_frozen_scope(
        store: &SqliteAccountStorage,
        route: &TransportReconciliationRoute,
        since: u64,
        until: u64,
    ) {
        let (kind, id) = route.storage_key();
        let payload = serde_json::json!({
            "required_endpoints": ["a"], "admitted_endpoints": ["a"],
            "checkpoints": [{
                "endpoint": "a", "outcome": "covered", "exhaustive": true,
                "admission_complete": true, "first_boundary": true,
            }],
            "retained_known_event": false, "attempt_serial": 1, "obligation_revision": 1,
            "loss_revision": 0, "route_revision": 0, "inventory_revision": 0,
        })
        .to_string();
        let conn = store.lock().unwrap();
        conn.execute_batch(
            "INSERT INTO account_recovery_obligations
                 (id, demand_key, cause, predicate, created_at_ms, updated_at_ms)
             VALUES (x'07070707070707070707070707070707', 'replay:frozen', 7, 3, 0, 0);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO account_recovery_scopes (obligation_id, scope_id, route_kind,
                 route_role, transport_group_id, since_seconds, until_seconds, snapshot_state,
                 scope_format, scope_payload)
             VALUES (x'07070707070707070707070707070707', 0, ?1, 0, ?2, ?3, ?4, 1, 1,
                 CAST(?5 AS BLOB))",
            params![
                kind,
                (!id.is_empty()).then_some(id),
                i64::try_from(since).unwrap(),
                i64::try_from(until).unwrap(),
                payload
            ],
        )
        .unwrap();
    }

    /// The seeded frozen scope's revision: each voiding raises it.
    fn frozen_scope_revision(store: &SqliteAccountStorage) -> i64 {
        store
            .lock()
            .unwrap()
            .query_row(
                "SELECT scope_revision FROM account_recovery_scopes",
                [],
                |row| row.get(0),
            )
            .unwrap()
    }

    /// The operation failed on the trigger the test injected, not elsewhere.
    fn assert_injected<T: std::fmt::Debug>(result: StorageResult<T>, context: &str) {
        assert!(
            matches!(&result, Err(StorageError::Backend(message)) if message.contains("injected")),
            "{context}: {result:?}"
        );
    }

    #[test]
    fn replay_cursor_retries_observed_writer_contention() {
        use std::cell::Cell;
        use std::sync::mpsc;
        use std::time::Duration;

        thread_local! {
            static BUSY_OBSERVED: Cell<Option<mpsc::Sender<()>>> = const { Cell::new(None) };
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay-contention.db");
        let key = crate::SqlCipherKey::raw([7; 32]);
        let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        store
            .app_storage()
            .transport_reconciliation_inventory(&TransportReconciliationRoute::Inbox, 100)
            .unwrap();
        let blocker = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        blocker
            .lock()
            .unwrap()
            .execute_batch("BEGIN IMMEDIATE")
            .unwrap();
        let (busy_tx, busy_rx) = mpsc::channel();
        let writer = store.clone();
        let worker = std::thread::spawn(move || {
            BUSY_OBSERVED.set(Some(busy_tx));
            writer
                .lock()
                .unwrap()
                .busy_handler(Some(|_| {
                    BUSY_OBSERVED.with(|signal| {
                        if let Some(signal) = signal.take() {
                            let _ = signal.send(());
                        }
                    });
                    // Force this attempt to return SQLITE_BUSY. Only the outer
                    // retry can succeed after the blocker is released.
                    false
                }))
                .unwrap();
            writer
                .app_storage()
                .advance_transport_reconciliation_replay_cursor(
                    &TransportReconciliationRoute::Inbox,
                    Some([7; 32]),
                )
        });
        // Release only after SQLite reports real contention, without a sleep.
        let observed = busy_rx.recv_timeout(Duration::from_secs(5));
        let released = blocker.lock().unwrap().execute_batch("ROLLBACK");
        let result = worker.join();
        released.unwrap();
        observed.unwrap();
        result.unwrap().unwrap();
        assert_eq!(
            store
                .app_storage()
                .transport_reconciliation_replay_cursor(&TransportReconciliationRoute::Inbox)
                .unwrap(),
            Some([7; 32])
        );
        store.close().unwrap();
        blocker.close().unwrap();
    }

    #[test]
    fn retired_route_cannot_be_resurrected_by_late_replay_progress() {
        use crate::base::test_support::{gid, sample_group};
        use cgka_traits::storage::GroupStorage;
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        let route_id = [0x44; 32];
        let route = TransportReconciliationRoute::Group(route_id);
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        store
            .put_transport_group_route(&route_id, &gid(1), cgka_traits::EpochId(0))
            .unwrap();
        app.transport_reconciliation_inventory(&route, unix_now_secs().unwrap())
            .unwrap();
        app.advance_transport_reconciliation_replay_cursor(&route, Some([1; 32]))
            .unwrap();
        store.delete_transport_group_route(&route_id).unwrap();
        assert!(matches!(
            app.transport_reconciliation_replay_cursor(&route),
            Err(StorageError::NotFound)
        ));
        assert!(matches!(
            app.advance_transport_reconciliation_replay_cursor(&route, Some([2; 32])),
            Err(StorageError::NotFound)
        ));
        assert!(matches!(
            app.transport_reconciliation_replay_cursor(&route),
            Err(StorageError::NotFound)
        ));
    }

    #[test]
    fn replay_progress_survives_more_than_256_owned_routes_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("progress.db");
        let key = crate::SqlCipherKey::raw([7; 32]);
        let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let now = unix_now_secs().unwrap();
        let routes = (0_u64..257)
            .map(|index| {
                let mut id = [0; 32];
                id[24..].copy_from_slice(&index.to_be_bytes());
                TransportReconciliationRoute::Group(id)
            })
            .collect::<Vec<_>>();
        for route in &routes {
            store
                .app_storage()
                .transport_reconciliation_inventory(route, now)
                .unwrap();
            store
                .app_storage()
                .advance_transport_reconciliation_replay_cursor(route, Some([7; 32]))
                .unwrap();
        }
        store.close().unwrap();
        let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let app = store.app_storage();
        for route in &routes {
            assert_eq!(
                app.transport_reconciliation_replay_cursor(route).unwrap(),
                Some([7; 32])
            );
            assert!(
                app.transport_reconciliation_inventory(route, now)
                    .unwrap()
                    .items
                    .is_empty(),
                "selecting a replay batch must never manufacture durable admission"
            );
        }
        app.advance_transport_reconciliation_replay_cursor(&routes[0], None)
            .unwrap();
        assert_eq!(
            app.transport_reconciliation_replay_cursor(&routes[0])
                .unwrap(),
            None
        );
        assert_eq!(
            app.transport_reconciliation_replay_cursor(&routes[1])
                .unwrap(),
            Some([7; 32])
        );
        store.close().unwrap();
    }

    #[test]
    fn recovery_inventory_retirement_fences_are_atomic_for_every_delete_path() {
        use crate::base::test_support::{gid, sample_group, sample_message};
        use cgka_traits::{
            EpochId,
            storage::{GroupStorage, MessageStorage},
        };
        for path in 0..5 {
            let store = SqliteAccountStorage::in_memory().unwrap();
            let app = store.app_storage();
            let group = sample_group(gid(1), 1, 1);
            let message = sample_message(
                cgka_traits::MessageId::new(vec![7; 32]),
                group.id.clone(),
                1,
            );
            app.ensure_account_projection("alice").unwrap();
            store.put_group(&group).unwrap();
            store.put_message(&message).unwrap();
            store
                .put_transport_group_route(&[4; 32], &group.id, EpochId(1))
                .unwrap();
            let route = TransportReconciliationRoute::Group([4; 32]);
            let now = unix_now_secs().unwrap();
            let item = TransportReconciliationItem {
                event_id: message.id.as_slice().try_into().unwrap(),
                created_at: now,
            };
            app.record_reconciliation_items(std::iter::once((&route, &item)))
                .unwrap();
            seed_frozen_scope(&store, &route, 0, now);
            let before = frozen_scope_revision(&store);
            let retire = || match path {
                0 => store.release_message_for_replay(&message),
                1 => store.delete_group(&group.id),
                2 => store.delete_transport_group_route(&[4; 32]),
                3 => store.delete_transport_group_routes_below_epoch(&group.id, EpochId(2)),
                _ => store.delete_transport_group_routes_for_group(&group.id),
            };
            store.lock().unwrap().execute_batch("CREATE TRIGGER reject_scope_void BEFORE UPDATE ON account_recovery_scopes BEGIN SELECT RAISE(ABORT,'injected'); END").unwrap();
            assert_injected(
                retire(),
                &format!("path {path} must include the invalidation write"),
            );
            assert_eq!(frozen_scope_revision(&store), before);
            assert!(
                app.retained_recovery_event(&route, &item.event_id, None, now)
                    .unwrap()
            );
            assert!(store.get_group(&group.id).is_ok());
            assert!(store.get_message(&message.id).is_ok());
            assert_eq!(store.list_transport_group_routes().unwrap().len(), 1);
            store
                .lock()
                .unwrap()
                .execute_batch("DROP TRIGGER reject_scope_void")
                .unwrap();
            retire().unwrap();
            assert!(
                !app.retained_recovery_event(&route, &item.event_id, None, now)
                    .unwrap()
            );
            assert_eq!(frozen_scope_revision(&store), before + 1);
            if path != 1 {
                retire().unwrap();
                assert_eq!(
                    frozen_scope_revision(&store),
                    before + 1,
                    "idempotent deletion must not invalidate proof again"
                );
            }
        }
    }

    #[test]
    fn recovery_known_event_proof_requires_retained_route_and_frozen_window() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        let now = unix_now_secs().unwrap();
        let route = TransportReconciliationRoute::Group([4; 32]);
        let item = TransportReconciliationItem {
            event_id: [7; 32],
            created_at: now,
        };
        assert!(
            !app.retained_recovery_event(&route, &item.event_id, None, now)
                .unwrap()
        );
        app.record_reconciliation_items(std::iter::once((&route, &item)))
            .unwrap();
        assert!(
            app.retained_recovery_event(&route, &item.event_id, Some(now), now)
                .unwrap()
        );
        assert!(
            !app.retained_recovery_event(
                &TransportReconciliationRoute::Inbox,
                &item.event_id,
                None,
                now
            )
            .unwrap()
        );
        assert!(
            !app.retained_recovery_event(&route, &item.event_id, None, now - 1)
                .unwrap()
        );
        assert!(
            !app.retained_recovery_event(&route, &item.event_id, Some(now + 1), now + 2)
                .unwrap()
        );
        store
            .lock()
            .unwrap()
            .execute("DELETE FROM transport_reconciliation_items", [])
            .unwrap();
        assert!(
            !app.retained_recovery_event(&route, &item.event_id, None, now)
                .unwrap(),
            "released or evicted copy is not admission proof"
        );
    }

    #[test]
    fn reconciliation_items_are_route_scoped_deduplicated_and_ordered() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let inbox = TransportReconciliationRoute::Inbox;
        let group = TransportReconciliationRoute::Group([0x44; 32]);
        let now = unix_now_secs().unwrap();
        let later = TransportReconciliationItem {
            event_id: [0x02; 32],
            created_at: now,
        };
        let earlier = TransportReconciliationItem {
            event_id: [0x01; 32],
            created_at: now - 1,
        };

        store
            .record_reconciliation_items(
                [
                    (&group, &later),
                    (&group, &earlier),
                    (&group, &later),
                    (&inbox, &later),
                    (
                        &group,
                        &TransportReconciliationItem {
                            event_id: later.event_id,
                            created_at: now + 1,
                        },
                    ),
                ]
                .into_iter(),
            )
            .unwrap();

        assert_eq!(
            store
                .transport_reconciliation_inventory(&group, now)
                .unwrap()
                .items,
            vec![earlier.clone(), later.clone()]
        );
        assert_eq!(
            store
                .transport_reconciliation_inventory(&inbox, now)
                .unwrap()
                .items,
            vec![later.clone()]
        );

        let stale = TransportReconciliationItem {
            event_id: [0x03; 32],
            created_at: now - TRANSPORT_RECONCILIATION_RETENTION_SECS - 1,
        };
        store
            .record_reconciliation_items(std::iter::once((&group, &stale)))
            .unwrap();
        assert_eq!(
            store
                .transport_reconciliation_inventory(&group, now)
                .unwrap()
                .items,
            vec![earlier, later]
        );
    }

    #[test]
    fn batch_inventory_is_atomic() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let route = TransportReconciliationRoute::Inbox;
        let now = unix_now_secs().unwrap();
        let retained = TransportReconciliationItem {
            event_id: [1; 32],
            created_at: now,
        };
        let invalid = TransportReconciliationItem {
            event_id: [2; 32],
            created_at: u64::MAX,
        };
        assert!(matches!(
            store
                .record_reconciliation_items([(&route, &retained), (&route, &invalid)].into_iter()),
            Err(StorageError::Serialization(_))
        ));
        assert!(
            !store
                .retained_recovery_event(&route, &retained.event_id, None, now)
                .unwrap()
        );
    }

    #[test]
    fn reconciliation_inventory_compaction_is_bounded_and_advances_its_floor() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        let route = TransportReconciliationRoute::Group([0x55; 32]);
        let now = unix_now_secs().unwrap();
        let start = now - TRANSPORT_RECONCILIATION_RETENTION_SECS + 1;
        let (route_kind, route_id) = route.storage_key();
        {
            let mut conn = store.connection.lock().unwrap();
            let tx = conn.transaction().unwrap();
            tx.execute(
                "INSERT INTO transport_reconciliation_route_state (
                     route_kind, route_id, inventory_since
                 ) VALUES (?1, ?2, ?3)",
                params![route_kind, route_id, i64::try_from(start).unwrap()],
            )
            .unwrap();
            for offset in 0..=(TRANSPORT_RECONCILIATION_MAX_ITEMS_PER_ROUTE as u64) {
                let event_id = EventIdForTest::from_u64(offset);
                tx.execute(
                    "INSERT INTO transport_reconciliation_items (
                         route_kind, route_id, event_id, created_at
                     ) VALUES (?1, ?2, ?3, ?4)",
                    params![
                        route_kind,
                        route_id,
                        event_id.as_slice(),
                        i64::try_from(start + offset).unwrap()
                    ],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        }

        seed_frozen_scope(&store, &route, start, start);
        let before_revision = frozen_scope_revision(&store);
        let inventory = app.transport_reconciliation_inventory(&route, now).unwrap();
        assert_eq!(
            inventory.items.len(),
            TRANSPORT_RECONCILIATION_MAX_ITEMS_PER_ROUTE
        );
        assert_eq!(inventory.since, start + 1);
        assert!(
            inventory
                .items
                .iter()
                .all(|item| item.created_at >= inventory.since)
        );

        let reopened = app.transport_reconciliation_inventory(&route, now).unwrap();
        assert_eq!(reopened, inventory);
        assert_eq!(
            frozen_scope_revision(&store),
            before_revision + 1,
            "compaction voids the scope over what it dropped, once"
        );
    }

    #[test]
    fn route_cursor_starts_empty_and_holds_the_last_advanced_route() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        assert_eq!(store.transport_reconciliation_route_cursor().unwrap(), None);

        let group = TransportReconciliationRoute::Group([0x66; 32]);
        store
            .advance_transport_reconciliation_route_cursor(&group)
            .unwrap();
        assert_eq!(
            store.transport_reconciliation_route_cursor().unwrap(),
            Some(group)
        );
        store
            .advance_transport_reconciliation_route_cursor(&TransportReconciliationRoute::Inbox)
            .unwrap();
        assert_eq!(
            store.transport_reconciliation_route_cursor().unwrap(),
            Some(TransportReconciliationRoute::Inbox)
        );
    }

    struct EventIdForTest;

    impl EventIdForTest {
        fn from_u64(value: u64) -> [u8; 32] {
            let mut id = [0u8; 32];
            id[24..].copy_from_slice(&value.to_be_bytes());
            id
        }
    }
    #[test]
    fn recovery_inventory_fence_is_atomic_with_expiration_and_ignores_positive_admission() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        let route = TransportReconciliationRoute::Inbox;
        let now = unix_now_secs().unwrap();
        let item = TransportReconciliationItem {
            event_id: [7; 32],
            created_at: now,
        };
        seed_frozen_scope(&store, &route, 0, now);
        let before = frozen_scope_revision(&store);
        app.record_reconciliation_items(std::iter::once((&route, &item)))
            .unwrap();
        app.record_reconciliation_items(std::iter::once((&route, &item)))
            .unwrap();
        assert_eq!(frozen_scope_revision(&store), before);
        store
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER reject_inventory_fence BEFORE UPDATE ON account_recovery_scopes
            BEGIN SELECT RAISE(ABORT,'injected'); END;",
            )
            .unwrap();
        let expired_at = now + TRANSPORT_RECONCILIATION_RETENTION_SECS + 1;
        assert_injected(
            app.transport_reconciliation_inventory(&route, expired_at),
            "expiration must include the fence write",
        );
        store
            .lock()
            .unwrap()
            .execute_batch("DROP TRIGGER reject_inventory_fence")
            .unwrap();
        assert_eq!(
            app.transport_reconciliation_inventory(&route, now)
                .unwrap()
                .items
                .len(),
            1
        );
        assert_eq!(frozen_scope_revision(&store), before);
        assert!(
            app.transport_reconciliation_inventory(&route, expired_at)
                .unwrap()
                .items
                .is_empty()
        );
        assert_eq!(frozen_scope_revision(&store), before + 1);
    }

    /// A deferred writer records only what the account still holds on a
    /// route the engine still has: an event seen and not released, on the
    /// inbox or a standing group route. A released event, an unseen one and
    /// one on a deleted route get no row, as recording each at its ingest would
    /// have left them after the release or the route's deletion.
    #[test]
    fn held_items_skip_released_unseen_and_deleted_route_events() {
        use crate::base::test_support::{gid, sample_group};
        use cgka_traits::storage::GroupStorage;
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        let (standing, deleted) = ([0x44; 32], [0x45; 32]);
        for route in [standing, deleted] {
            store
                .put_transport_group_route(&route, &gid(1), cgka_traits::EpochId(0))
                .unwrap();
        }
        let now = unix_now_secs().unwrap();
        let item = |id: u8| TransportReconciliationItem {
            event_id: [id; 32],
            created_at: now - u64::from(id),
        };
        let seen = |id: u8| {
            store
                .lock()
                .unwrap()
                .execute(
                    "INSERT INTO seen_events(event_id, seen_at) VALUES (?1, 1)",
                    [hex::encode([id; 32])],
                )
                .unwrap();
        };
        for id in [1, 2, 4, 5] {
            seen(id);
        }
        // Released: still in the seen ring, but journaled.
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO cgka_released_transport_receipts(id, group_id, epoch)
                 VALUES (?1, ?2, 0)",
                params![[2u8; 32].as_slice(), gid(1).as_slice()],
            )
            .unwrap();
        store.delete_transport_group_route(&deleted).unwrap();
        let standing = TransportReconciliationRoute::Group(standing);
        let deleted = TransportReconciliationRoute::Group(deleted);
        let inbox = TransportReconciliationRoute::Inbox;
        let records = [
            (standing.clone(), item(1)),
            (standing.clone(), item(2)),
            (standing.clone(), item(3)),
            (deleted.clone(), item(4)),
            (inbox.clone(), item(5)),
        ];
        app.record_held_reconciliation_items(records.iter().map(|(route, item)| (route, item)))
            .unwrap();
        let ids = |route: &TransportReconciliationRoute| {
            store
                .lock()
                .unwrap()
                .prepare(
                    "SELECT event_id FROM transport_reconciliation_items
                     WHERE route_kind = ?1 AND route_id = ?2 ORDER BY event_id",
                )
                .unwrap()
                .query_map(
                    params![route.storage_key().0, route.storage_key().1],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .unwrap()
                .map(|id| id.unwrap()[0])
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(&standing), [1]);
        assert!(ids(&deleted).is_empty());
        let (kind, id) = deleted.storage_key();
        let deleted_state: i64 = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM transport_reconciliation_route_state
                 WHERE route_kind = ?1 AND route_id = ?2",
                params![kind, id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(deleted_state, 0, "a deleted route is not recreated");
        assert_eq!(ids(&inbox), [5]);
    }

    #[test]
    fn inventory_since_and_range_reads_perform_no_writes_and_respect_floor() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        let route = TransportReconciliationRoute::Group([0x77; 32]);
        let now = unix_now_secs().unwrap();
        let configured_floor = now.saturating_sub(TRANSPORT_RECONCILIATION_RETENTION_SECS);

        // Missing route state returns the configured floor without inserting a row.
        let before = store.lock().unwrap().total_changes();
        assert_eq!(
            app.transport_reconciliation_inventory_since(&route, now)
                .unwrap(),
            configured_floor
        );
        let empty = app
            .transport_reconciliation_inventory_in_range(&route, now, configured_floor, now)
            .unwrap();
        assert_eq!(empty.since, configured_floor);
        assert!(empty.items.is_empty());
        assert_eq!(store.lock().unwrap().total_changes(), before);

        // Record items across three timestamps, then query only a narrow window.
        let items = [
            TransportReconciliationItem {
                event_id: [1; 32],
                created_at: now - 300,
            },
            TransportReconciliationItem {
                event_id: [2; 32],
                created_at: now - 200,
            },
            TransportReconciliationItem {
                event_id: [3; 32],
                created_at: now - 100,
            },
        ];
        app.record_reconciliation_items(items.iter().map(|item| (&route, item)))
            .unwrap();

        let before = store.lock().unwrap().total_changes();
        let stored_floor = app
            .transport_reconciliation_inventory_since(&route, now)
            .unwrap();
        assert!(stored_floor >= configured_floor);
        let narrow = app
            .transport_reconciliation_inventory_in_range(&route, now, now - 250, now - 150)
            .unwrap();
        assert_eq!(narrow.since, stored_floor);
        assert_eq!(narrow.items, vec![items[1].clone()]);

        // Advancing reconcile_until clamps out items older than the new retention floor
        // without taking a write transaction.
        let future = now + TRANSPORT_RECONCILIATION_RETENTION_SECS - 150;
        let clamped = app
            .transport_reconciliation_inventory_in_range(&route, future, 0, now)
            .unwrap();
        assert_eq!(clamped.since, now - 150);
        assert_eq!(clamped.items, vec![items[2].clone()]);

        // Inverted or below-floor ranges return empty cleanly.
        let inverted = app
            .transport_reconciliation_inventory_in_range(&route, now, now - 100, now - 200)
            .unwrap();
        assert!(inverted.items.is_empty());
        assert_eq!(
            store.lock().unwrap().total_changes(),
            before,
            "range reads must remain read-only"
        );
    }
}
