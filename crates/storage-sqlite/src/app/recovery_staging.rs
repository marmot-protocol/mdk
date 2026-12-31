//! Fetched history held for oldest-first admission (mdk#2660 phase 4).
//!
//! A proven slice's events and its coverage are written in one transaction:
//! the events to `account_recovery_staged`, keyed by event id, and the slice
//! to the coverage ledger through the subtracting write. A crash after that
//! loses nothing and refetches nothing: the ledger-derived cursor is past the
//! slice and its events are durable. Staging is not admission. A staged row
//! leaves once its event is in the seen index, or once the engine refused it
//! for its group's resources (still covered: fetching it again would only be
//! refused again), or, when it no longer decodes or its route is no longer
//! swept, by un-covering its second so the history is fetched again. Rows are
//! encoded like spill rows, in the account's encrypted database.
//!
//! Only the recovery runner stages fetched slices here. Route ids, relay URLs
//! and event ids are account-private and must never be logged.
#[cfg(test)]
mod tests;

use crate::app::recovery_coverage::{
    RecoveryCoverageMark, RecoveryCoverageProof, RecoveryCoverageRange, RecoveryCoverageSlice,
    integer, invalid, record_coverage_since_tx, route_from, subtract, uncover_second_tx, union,
};
use crate::app::recovery_units::charge_event_bytes_tx;
use crate::app::transport::delivery_spill::{EncodedDelivery, already_seen};
use crate::base::codec::i64_to_u64;
use crate::base::connection::CachedSql;
use crate::{
    SqliteAppStorage, SqliteResultExt, TransportReconciliationItem, TransportReconciliationRoute,
};
use cgka_traits::TransportDelivery;
use cgka_traits::storage::StorageResult;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub(crate) struct StagedSummaryCache {
    data_version: i64,
    staged_mark: crate::RecoveryStatusMark,
    per_route: BTreeMap<TransportReconciliationRoute, RecoveryStagedUsage>,
    total: RecoveryStagedUsage,
}

fn staged_route_usage_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
) -> StorageResult<RecoveryStagedUsage> {
    let (kind, id) = route.storage_key();
    let (events, bytes): (i64, i64) = conn
        .query_row_cached(
            "SELECT COUNT(*), COALESCE(SUM(bytes), 0) FROM account_recovery_staged
             WHERE route_kind = ?1 AND route_id = ?2",
            params![kind, id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .storage()?;
    Ok(RecoveryStagedUsage {
        events: i64_to_u64(events)?,
        bytes: i64_to_u64(bytes)?,
    })
}

fn read_full_staged_summary_tx(
    conn: &Connection,
) -> StorageResult<(
    BTreeMap<TransportReconciliationRoute, RecoveryStagedUsage>,
    RecoveryStagedUsage,
)> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT route_kind, route_id, COUNT(*), COALESCE(SUM(bytes), 0)
             FROM account_recovery_staged
             GROUP BY route_kind, route_id",
        )
        .storage()?;
    let mut rows = stmt.query([]).storage()?;
    let mut per_route = BTreeMap::new();
    let mut total = RecoveryStagedUsage::default();
    while let Some(row) = rows.next().storage()? {
        let kind: i64 = row.get(0).storage()?;
        let id: Vec<u8> = row.get(1).storage()?;
        let events = i64_to_u64(row.get::<_, i64>(2).storage()?)?;
        let bytes = i64_to_u64(row.get::<_, i64>(3).storage()?)?;
        if events > 0 {
            let route = route_from(kind, &id)?;
            let usage = RecoveryStagedUsage { events, bytes };
            total.events = total.events.saturating_add(events);
            total.bytes = total.bytes.saturating_add(bytes);
            per_route.insert(route, usage);
        }
    }
    Ok((per_route, total))
}

fn apply_staged_route_updates(
    per_route: &mut BTreeMap<TransportReconciliationRoute, RecoveryStagedUsage>,
    total: &mut RecoveryStagedUsage,
    updates: Vec<(TransportReconciliationRoute, RecoveryStagedUsage)>,
) {
    for (route, usage) in updates {
        if let Some(old) = per_route.remove(&route) {
            total.events = total.events.saturating_sub(old.events);
            total.bytes = total.bytes.saturating_sub(old.bytes);
        }
        if usage.events > 0 {
            total.events = total.events.saturating_add(usage.events);
            total.bytes = total.bytes.saturating_add(usage.bytes);
            per_route.insert(route, usage);
        }
    }
}

/// Artifact-local version of the `metadata` encoding, as for spill rows.
const STAGED_FORMAT: i64 = 1;

/// One proven slice of a fetch on a (route, relay): the events it returned and
/// the ranges it proved. Not `Debug`: it carries the route and the relay.
#[derive(Clone, Copy)]
pub struct RecoveryStagedSlice<'a> {
    pub route: &'a TransportReconciliationRoute,
    pub relay: &'a str,
    pub events: &'a [TransportDelivery],
    /// Every event byte the relay returned, duplicates included, for the
    /// account's rolling-hour budget.
    pub fetched_bytes: u64,
    pub covered: &'a [RecoveryCoverageRange],
    /// A sweep slice, comparison or re-check; never a live boundary.
    pub proof: RecoveryCoverageProof,
    /// The un-cover generation the fetch started at.
    pub mark: RecoveryCoverageMark,
}

/// What staging a slice did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryStaged {
    /// Events newly staged; seen or already staged events are not.
    pub staged: usize,
    /// Whether the coverage was recorded. `false` when the un-cover log no
    /// longer reaches the fetch's start: the events stay staged, and the
    /// range is fetched again.
    pub covered: bool,
    /// Seconds in `slice.covered` that were not yet covered on `(route, relay)`
    /// before this transaction and are now covered by it (zero when `covered`
    /// is `false` or `slice.covered` is empty).
    pub newly_covered_seconds: u64,
}

/// One staged event. Not `Debug`: it carries the route, relay and event.
#[derive(Clone, PartialEq, Eq)]
pub struct StagedRecoveryEvent {
    pub route: TransportReconciliationRoute,
    pub relay: String,
    pub delivery: TransportDelivery,
}

/// One read of staged events, oldest first. Not `Debug`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct StagedRecoveryEvents {
    pub events: Vec<StagedRecoveryEvent>,
    /// Event ids of rows that no longer decode, for
    /// [`SqliteAppStorage::discard_undecodable_staged_recovery_event`].
    pub undecodable: Vec<Vec<u8>>,
}

/// What admission did with one staged event, for
/// [`SqliteAppStorage::settle_staged_recovery_events`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StagedRecoverySettlement {
    /// Handed to the engine: the row may leave once the seen index holds it.
    Admitted,
    /// Refused for its group's resources after the engine could not open it.
    Refused,
}

/// How much is staged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecoveryStagedUsage {
    pub events: u64,
    pub bytes: u64,
}

type StagedRow = (i64, Vec<u8>, Vec<u8>, String, Vec<u8>, Vec<u8>, i64);

fn second_in_sorted_ranges(ranges: &[RecoveryCoverageRange], second: u64) -> bool {
    let idx = ranges.partition_point(|range| range.until_seconds < second);
    ranges
        .get(idx)
        .is_some_and(|range| range.since_seconds <= second && second <= range.until_seconds)
}

fn covered_in_window_tx(
    conn: &Connection,
    kind: i64,
    id: &[u8],
    relay: &str,
    min_since: u64,
    max_until: u64,
) -> StorageResult<Vec<RecoveryCoverageRange>> {
    let Ok(min_since_i64) = i64::try_from(min_since) else {
        return Ok(Vec::new());
    };
    let max_until_i64 = i64::try_from(max_until).unwrap_or(i64::MAX);
    let rows = crate::app::query_rows::<(i64, i64)>(
        conn,
        "SELECT since_seconds, until_seconds FROM account_recovery_coverage
             WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3
               AND since_seconds <= ?5 AND until_seconds >= ?4",
        params![kind, id, relay, min_since_i64, max_until_i64],
        |row| row.try_into(),
    )?;
    let mut ranges = Vec::with_capacity(rows.len());
    for (since, until) in rows {
        ranges.push(RecoveryCoverageRange {
            since_seconds: i64_to_u64(since)?,
            until_seconds: i64_to_u64(until)?,
        });
    }
    Ok(union(ranges))
}

fn uncovered_seconds_in(
    requested: &[RecoveryCoverageRange],
    covered: &[RecoveryCoverageRange],
) -> u64 {
    requested
        .iter()
        .flat_map(|range| subtract(*range, covered))
        .map(|gap| (gap.until_seconds - gap.since_seconds).saturating_add(1))
        .fold(0u64, u64::saturating_add)
}

impl SqliteAppStorage {
    /// Stage a proven slice: its unseen events and its coverage, written
    /// through the subtracting write, in one transaction.
    pub fn stage_recovery_slice(
        &self,
        slice: &RecoveryStagedSlice<'_>,
        now_seconds: u64,
    ) -> StorageResult<RecoveryStaged> {
        let (staged, _) = self.stage_recovery_slice_counting_covered(slice, &[], now_seconds)?;
        Ok(staged)
    }

    /// As [`Self::stage_recovery_slice`], additionally returning the exact count
    /// of newly inserted (non-seen, non-duplicate) events whose `created_at`
    /// falls inside sorted, disjoint `covered_ranges`.
    pub fn stage_recovery_slice_counting_covered(
        &self,
        slice: &RecoveryStagedSlice<'_>,
        covered_ranges: &[RecoveryCoverageRange],
        now_seconds: u64,
    ) -> StorageResult<(RecoveryStaged, usize)> {
        if slice.proof == RecoveryCoverageProof::LiveBoundary
            || slice.relay.is_empty()
            || slice
                .covered
                .iter()
                .any(|range| range.since_seconds > range.until_seconds)
        {
            return Err(invalid());
        }
        let encoded = slice
            .events
            .iter()
            .map(|delivery| {
                Ok((
                    EncodedDelivery::encode(delivery)?,
                    delivery.message.timestamp.0,
                ))
            })
            .collect::<StorageResult<Vec<_>>>()?;
        let slices = slice
            .covered
            .iter()
            .map(|range| RecoveryCoverageSlice {
                route: slice.route,
                relay: slice.relay,
                since_seconds: range.since_seconds,
                until_seconds: range.until_seconds,
                proof: slice.proof,
            })
            .collect::<Vec<_>>();
        let requested = union(slice.covered.to_vec());
        let bounds = requested
            .first()
            .zip(requested.last())
            .map(|(first, last)| (first.since_seconds, last.until_seconds));
        let (kind, id) = slice.route.storage_key();
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let mut staged = 0;
            let mut staged_in_covered = 0;
            for (event, created_at) in &encoded {
                if already_seen(&conn, &event.event_id)? {
                    continue;
                }
                let inserted = conn
                    .execute_cached(
                        "INSERT OR IGNORE INTO account_recovery_staged
                         (event_id, route_kind, route_id, relay, created_at_seconds, payload,
                          metadata, format, bytes, staged_at_seconds)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                        params![
                            event.event_id,
                            kind,
                            id,
                            slice.relay,
                            integer(*created_at)?,
                            event.payload,
                            event.metadata,
                            STAGED_FORMAT,
                            integer(event.bytes)?,
                            integer(now_seconds)?
                        ],
                    )
                    .storage()?;
                staged += inserted;
                if inserted > 0 && second_in_sorted_ranges(covered_ranges, *created_at) {
                    staged_in_covered += inserted;
                }
            }
            charge_event_bytes_tx(&conn, slice.route, slice.fetched_bytes, now_seconds)?;
            let uncovered_before = match bounds {
                Some((min_since, max_until)) => {
                    let before =
                        covered_in_window_tx(&conn, kind, id, slice.relay, min_since, max_until)?;
                    uncovered_seconds_in(&requested, &before)
                }
                None => 0,
            };
            let covered = record_coverage_since_tx(&conn, &slices, now_seconds, slice.mark)?;
            let newly_covered_seconds = match bounds {
                Some((min_since, max_until)) if covered && uncovered_before > 0 => {
                    let after =
                        covered_in_window_tx(&conn, kind, id, slice.relay, min_since, max_until)?;
                    uncovered_before.saturating_sub(uncovered_seconds_in(&requested, &after))
                }
                _ => 0,
            };
            Ok((
                RecoveryStaged {
                    staged,
                    covered,
                    newly_covered_seconds,
                },
                staged_in_covered,
            ))
        })
    }

    /// Up to `limit` staged events on `routes` sent before `before_seconds`,
    /// oldest first by `(created_at, event id)` across all of them.
    pub fn staged_recovery_events(
        &self,
        routes: &[TransportReconciliationRoute],
        before_seconds: u64,
        limit: usize,
    ) -> StorageResult<StagedRecoveryEvents> {
        let conn = self.lock()?;
        let mut rows: Vec<StagedRow> = Vec::new();
        for route in routes {
            let (kind, id) = route.storage_key();
            rows.extend(
                conn.prepare_cached(
                    "SELECT created_at_seconds, event_id, route_id, relay, payload, metadata,
                     route_kind FROM account_recovery_staged
                     WHERE route_kind = ?1 AND route_id = ?2 AND created_at_seconds < ?3
                     ORDER BY created_at_seconds, event_id LIMIT ?4",
                )
                .storage()?
                .query_map(
                    params![kind, id, integer(before_seconds)?, integer(limit as u64)?],
                    |row| StagedRow::try_from(row),
                )
                .storage()?
                .collect::<Result<Vec<StagedRow>, _>>()
                .storage()?,
            );
        }
        rows.sort_by(|left, right| (left.0, &left.1).cmp(&(right.0, &right.1)));
        rows.truncate(limit);
        let mut read = StagedRecoveryEvents::default();
        for (_, event_id, route_id, relay, payload, metadata, route_kind) in rows {
            match crate::base::codec::deserialize::<TransportDelivery>(&metadata) {
                Ok(mut delivery) => {
                    delivery.message.payload = payload;
                    read.events.push(StagedRecoveryEvent {
                        route: route_from(route_kind, &route_id)?,
                        relay,
                        delivery,
                    });
                }
                Err(_) => read.undecodable.push(event_id),
            }
        }
        Ok(read)
    }

    /// The ids of events staged on `route` from any relay, sent from
    /// `since_seconds` through `until_seconds`, oldest first. A comparison
    /// counts them as held, so it never fetches a staged event again. Ids
    /// that are not 32 bytes are not Nostr events and are left out.
    pub fn staged_recovery_items(
        &self,
        route: &TransportReconciliationRoute,
        since_seconds: u64,
        until_seconds: u64,
    ) -> StorageResult<Vec<TransportReconciliationItem>> {
        self.staged_recovery_items_inner(route, since_seconds, until_seconds, None)
    }

    /// Like [`Self::staged_recovery_items`], stopping once `limit` items have
    /// been read from the index.
    pub fn staged_recovery_items_limited(
        &self,
        route: &TransportReconciliationRoute,
        since_seconds: u64,
        until_seconds: u64,
        limit: usize,
    ) -> StorageResult<Vec<TransportReconciliationItem>> {
        self.staged_recovery_items_inner(route, since_seconds, until_seconds, Some(limit))
    }

    fn staged_recovery_items_inner(
        &self,
        route: &TransportReconciliationRoute,
        since_seconds: u64,
        until_seconds: u64,
        limit: Option<usize>,
    ) -> StorageResult<Vec<TransportReconciliationItem>> {
        let since_i64 = integer(since_seconds)?;
        let until_i64 = integer(until_seconds)?;
        if limit == Some(0) || since_seconds > until_seconds {
            return Ok(Vec::new());
        }
        let (kind, id) = route.storage_key();
        let conn = self.lock()?;
        let limit_i64 = limit.map_or(-1, |n| i64::try_from(n).unwrap_or(i64::MAX));
        let rows = conn
            .prepare_cached(
                "SELECT event_id, created_at_seconds FROM account_recovery_staged
                 WHERE route_kind = ?1 AND route_id = ?2
                 AND created_at_seconds >= ?3 AND created_at_seconds <= ?4
                 AND length(event_id) = 32
                 ORDER BY created_at_seconds, event_id
                 LIMIT ?5",
            )
            .storage()?
            .query_map(params![kind, id, since_i64, until_i64, limit_i64], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?))
            })
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        let mut items = Vec::with_capacity(rows.len());
        for (event_id, created_at) in rows {
            if let Ok(event_id) = <[u8; 32]>::try_from(event_id) {
                items.push(TransportReconciliationItem {
                    event_id,
                    created_at: i64_to_u64(created_at)?,
                });
            }
        }
        Ok(items)
    }

    /// For each `(route, since_seconds, until_seconds)`, when the oldest
    /// event [`Self::staged_recovery_items`] lists there was sent, in order
    /// and from one look at staging.
    pub fn staged_recovery_first_seconds(
        &self,
        ranges: &[(&TransportReconciliationRoute, u64, u64)],
    ) -> StorageResult<Vec<Option<u64>>> {
        if ranges.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.lock()?;
        if ranges.len() > 1 {
            let has_staged: bool = conn
                .query_row_cached(
                    "SELECT EXISTS(SELECT 1 FROM account_recovery_staged)",
                    [],
                    |row| row.get(0),
                )
                .storage()?;
            if !has_staged {
                return Ok(vec![None; ranges.len()]);
            }
        }
        ranges
            .iter()
            .map(|(route, since_seconds, until_seconds)| {
                let (kind, id) = route.storage_key();
                let first: Option<i64> = conn
                    .query_row_cached(
                        "SELECT MIN(created_at_seconds) FROM account_recovery_staged
                         WHERE route_kind = ?1 AND route_id = ?2
                         AND created_at_seconds >= ?3 AND created_at_seconds <= ?4
                         AND length(event_id) = 32",
                        params![kind, id, integer(*since_seconds)?, integer(*until_seconds)?],
                        |row| row.get(0),
                    )
                    .storage()?;
                first.map(i64_to_u64).transpose()
            })
            .collect()
    }

    /// Settle one admission batch in one transaction: a failure removes none
    /// of its rows. An admitted row leaves once its event is in the seen
    /// index, and stays otherwise. A refused row leaves whatever the index
    /// says, and its second stays covered: the relay served the event and the
    /// engine could neither open it nor keep it, so fetching it again would
    /// only be refused again. The seen index still lacks it, so a later
    /// delivery of the same event reaches the engine. Returns, for each row,
    /// whether it left.
    pub fn settle_staged_recovery_events(
        &self,
        settled: &[(&[u8], StagedRecoverySettlement)],
    ) -> StorageResult<Vec<bool>> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let mut removed = Vec::with_capacity(settled.len());
            for (event_id, settlement) in settled {
                let leaves = match settlement {
                    StagedRecoverySettlement::Admitted => already_seen(&conn, event_id)?,
                    StagedRecoverySettlement::Refused => true,
                };
                removed.push(
                    leaves
                        && conn
                            .execute_cached(
                                "DELETE FROM account_recovery_staged WHERE event_id = ?1",
                                [event_id],
                            )
                            .storage()?
                            > 0,
                );
            }
            Ok(removed)
        })
    }

    /// Drop a staged row that no longer decodes. Its event was never admitted,
    /// so its second is un-covered on its route, as for a released receipt,
    /// and fetched again. Returns whether the row was there.
    pub fn discard_undecodable_staged_recovery_event(
        &self,
        event_id: &[u8],
    ) -> StorageResult<bool> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let Some((kind, id, created_at)) = conn
                .query_row_cached(
                    "DELETE FROM account_recovery_staged WHERE event_id = ?1
                     RETURNING route_kind, route_id, created_at_seconds",
                    [event_id],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, Vec<u8>>(1)?,
                            row.get::<_, i64>(2)?,
                        ))
                    },
                )
                .optional()
                .storage()?
            else {
                return Ok(false);
            };
            uncover_second_tx(&conn, &route_from(kind, &id)?, i64_to_u64(created_at)?)?;
            Ok(true)
        })
    }

    /// Give back what `routes` staged, routes the runner no longer lists:
    /// their rows go, and each row's second is un-covered on its route, as
    /// for a row that no longer decodes, so a route that comes back fetches it
    /// again. Returns the rows removed.
    pub fn reclaim_staged_recovery_routes(
        &self,
        routes: &[TransportReconciliationRoute],
    ) -> StorageResult<usize> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let mut removed = 0;
            for route in routes {
                let (kind, id) = route.storage_key();
                let seconds = crate::app::query_rows(
                    &conn,
                    "DELETE FROM account_recovery_staged WHERE route_kind = ?1 AND route_id = ?2
                         RETURNING created_at_seconds",
                    params![kind, id],
                    |row| row.get::<_, i64>(0),
                )?;
                removed += seconds.len();
                for second in seconds.into_iter().collect::<BTreeSet<_>>() {
                    uncover_second_tx(&conn, route, i64_to_u64(second)?)?;
                }
            }
            Ok(removed)
        })
    }

    /// What is staged on `routes` (a group's routes), from `relay` when given.
    pub fn staged_recovery_usage(
        &self,
        routes: &[TransportReconciliationRoute],
        relay: Option<&str>,
    ) -> StorageResult<RecoveryStagedUsage> {
        let conn = self.lock()?;
        let mut usage = RecoveryStagedUsage::default();
        for route in routes {
            let (kind, id) = route.storage_key();
            // Dispatch on `relay` so relay-scoped counts seek
            // `account_recovery_staged_relay(route_kind, route_id, relay)`
            // instead of scanning every relay staged for the route.
            let (events, bytes): (i64, i64) = match relay {
                Some(relay) => conn
                    .query_row_cached(
                        "SELECT COUNT(*), COALESCE(SUM(bytes), 0) FROM account_recovery_staged
                         WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3",
                        params![kind, id, relay],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .storage()?,
                None => conn
                    .query_row_cached(
                        "SELECT COUNT(*), COALESCE(SUM(bytes), 0) FROM account_recovery_staged
                         WHERE route_kind = ?1 AND route_id = ?2",
                        params![kind, id],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .storage()?,
            };
            usage.events = usage.events.saturating_add(i64_to_u64(events)?);
            usage.bytes = usage.bytes.saturating_add(i64_to_u64(bytes)?);
        }
        Ok(usage)
    }

    fn with_staged_summary<T>(
        &self,
        f: impl FnOnce(
            &BTreeMap<TransportReconciliationRoute, RecoveryStagedUsage>,
            RecoveryStagedUsage,
        ) -> T,
    ) -> StorageResult<T> {
        let conn = self.lock()?;
        let data_version: i64 = conn
            .query_row_cached("PRAGMA data_version", [], |row| row.get(0))
            .storage()?;
        let autocommit = conn.is_autocommit();
        let mut slot = self
            .recovery_caches
            .staged_summary
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(cached) = slot.as_mut()
            && cached.data_version == data_version
        {
            let (current_mark, changed) = self
                .recovery_fence_counters
                .staged_changed_routes_since(cached.staged_mark);
            let pending = if autocommit {
                Some(Vec::new())
            } else {
                self.recovery_invalidations.pending_staged_routes()
            };
            if let (Some(shared_dirty), Some(pending_dirty)) = (changed, pending) {
                let dirty: BTreeSet<TransportReconciliationRoute> =
                    shared_dirty.into_iter().chain(pending_dirty).collect();
                if dirty.is_empty() {
                    return Ok(f(&cached.per_route, cached.total));
                }
                let mut updates = Vec::with_capacity(dirty.len());
                for route in dirty {
                    let usage = staged_route_usage_tx(&conn, &route)?;
                    updates.push((route, usage));
                }
                let post_data_version: i64 = conn
                    .query_row_cached("PRAGMA data_version", [], |row| row.get(0))
                    .storage()?;
                if post_data_version == data_version {
                    if autocommit {
                        apply_staged_route_updates(
                            &mut cached.per_route,
                            &mut cached.total,
                            updates,
                        );
                        cached.staged_mark = current_mark;
                        return Ok(f(&cached.per_route, cached.total));
                    }
                    let mut per_route = cached.per_route.clone();
                    let mut total = cached.total;
                    apply_staged_route_updates(&mut per_route, &mut total, updates);
                    return Ok(f(&per_route, total));
                }
            }
        }
        let mark_before = self.recovery_fence_counters.staged_mark();
        let full_dv_before: i64 = conn
            .query_row_cached("PRAGMA data_version", [], |row| row.get(0))
            .storage()?;
        let (per_route, total) = read_full_staged_summary_tx(&conn)?;
        let full_dv_after: i64 = conn
            .query_row_cached("PRAGMA data_version", [], |row| row.get(0))
            .storage()?;
        let out = f(&per_route, total);
        if autocommit {
            if full_dv_before == full_dv_after {
                *slot = Some(StagedSummaryCache {
                    data_version: full_dv_after,
                    staged_mark: mark_before,
                    per_route,
                    total,
                });
            } else {
                *slot = None;
            }
        } else if slot
            .as_ref()
            .is_some_and(|cached| cached.data_version != full_dv_after)
        {
            *slot = None;
        }
        Ok(out)
    }

    /// The routes that have staged events.
    pub fn staged_recovery_routes(&self) -> StorageResult<Vec<TransportReconciliationRoute>> {
        self.with_staged_summary(|per_route, _| per_route.keys().cloned().collect())
    }

    /// Everything staged on the account.
    pub fn staged_recovery_total(&self) -> StorageResult<RecoveryStagedUsage> {
        self.with_staged_summary(|_, total| total)
    }
}

#[cfg(test)]
pub(super) fn test_delivery(
    id: u8,
    at: u64,
    transport_group: u8,
    received: u64,
) -> TransportDelivery {
    use cgka_traits::transport::{TransportEnvelope, TransportMessage, TransportSource};
    use cgka_traits::{MemberId, MessageId, TransportDeliveryPlane, TransportDeliverySource};
    TransportDelivery {
        account_id: MemberId::new(vec![0xAA; 32]),
        group_id_hint: None,
        message: TransportMessage {
            id: MessageId::new(vec![id; 32]),
            payload: vec![id; 64],
            timestamp: cgka_traits::transport::Timestamp(at),
            causal_deps: Vec::new(),
            source: TransportSource("nostr".to_owned()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: vec![transport_group; 32],
            },
        },
        received_at: cgka_traits::transport::Timestamp(received),
        source: TransportDeliverySource {
            transport: TransportSource("nostr".to_owned()),
            plane: TransportDeliveryPlane::Group,
            endpoint: None,
            subscription_id: Some("recovery".to_owned()),
            wire: None,
        },
    }
}
