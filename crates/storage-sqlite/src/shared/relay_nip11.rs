//! Installation-wide cache of public NIP-11 relay information documents and
//! runtime-learned relay limits (`relay_nip11_cache`, shared migration v8,
//! mdk#4637).
//!
//! Stores strictly public relay metadata with zero account-private provenance.
//! `Debug` implementations redact relay URLs and untrusted display metadata so
//! they cannot leak into tracing or error logs.

use std::collections::BTreeSet;
use std::fmt;

use cgka_traits::storage::{StorageError, StorageResult};
use rusqlite::{
    OptionalExtension, Row, Transaction, TransactionBehavior, params, params_from_iter,
};

use super::SqliteSharedStorage;
use super::error::SharedSqliteResultExt;
use crate::base::connection::{CachedSql, retry_on_busy};
use crate::{SQLITE_BIND_PARAMETER_CHUNK, bool_i64};

/// Maximum number of relays retained in `relay_nip11_cache`.
/// Past this cap, writes evict expired / soonest-to-expire / oldest-fetched
/// rows while keeping the just-written relay.
pub const RELAY_NIP11_CACHE_MAX_ENTRIES: usize = 512;

/// Maximum accepted UTF-8 byte length for a canonical relay URL key.
pub const RELAY_NIP11_MAX_URL_BYTES: usize = 2_048;

/// Maximum number of deduplicated NIP numbers persisted in `supported_nips`.
pub const RELAY_NIP11_MAX_SUPPORTED_NIPS: usize = 64;

/// Maximum UTF-8 byte length persisted for NIP-11 `name`.
pub const RELAY_NIP11_MAX_NAME_BYTES: usize = 128;

/// Maximum UTF-8 byte length persisted for NIP-11 `software`.
pub const RELAY_NIP11_MAX_SOFTWARE_BYTES: usize = 256;

/// Maximum UTF-8 byte length persisted for NIP-11 `version`.
pub const RELAY_NIP11_MAX_VERSION_BYTES: usize = 64;

const SELECT_COLUMNS: &str = "relay_url, status, fetched_at_unix, fresh_until_unix,
    max_limit, negentropy, max_message_length, max_content_length,
    min_pow_difficulty, auth_required, payment_required, restricted_writes,
    max_event_tags, created_at_lower_limit, supported_nips_json,
    name, software, version,
    learned_max_event_bytes, learned_max_event_fresh_until_unix,
    learned_min_pow_difficulty, learned_min_pow_fresh_until_unix";

/// Normalized, bounded public fields extracted from a relay's NIP-11 document.
///
/// Display metadata (`name`, `software`, `version`) is redacted in `Debug`
/// output so untrusted relay strings are never emitted to logs.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CachedRelayNip11Document {
    pub max_limit: Option<u32>,
    pub negentropy: bool,
    pub max_message_length: Option<u64>,
    pub max_content_length: Option<u64>,
    pub min_pow_difficulty: Option<u8>,
    pub auth_required: bool,
    pub payment_required: bool,
    pub restricted_writes: bool,
    pub max_event_tags: Option<u32>,
    pub created_at_lower_limit: Option<u64>,
    pub supported_nips: Vec<u16>,
    pub name: Option<String>,
    pub software: Option<String>,
    pub version: Option<String>,
}

impl fmt::Debug for CachedRelayNip11Document {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedRelayNip11Document")
            .field("max_limit", &self.max_limit)
            .field("negentropy", &self.negentropy)
            .field("max_message_length", &self.max_message_length)
            .field("max_content_length", &self.max_content_length)
            .field("min_pow_difficulty", &self.min_pow_difficulty)
            .field("auth_required", &self.auth_required)
            .field("payment_required", &self.payment_required)
            .field("restricted_writes", &self.restricted_writes)
            .field("max_event_tags", &self.max_event_tags)
            .field("created_at_lower_limit", &self.created_at_lower_limit)
            .field("supported_nips", &self.supported_nips)
            .field("has_name", &self.name.is_some())
            .field("has_software", &self.software.is_some())
            .field("has_version", &self.version.is_some())
            .finish()
    }
}

/// Outcome of the most recent NIP-11 document fetch for a relay.
///
/// Only [`Self::Available`] carries normalized NIP-11 fields, so an unreachable,
/// missing, malformed, or not-yet-fetched relay can never be confused with a
/// document that advertises no limits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayNip11Status {
    /// No NIP-11 fetch has been cached yet (row holds runtime-learned limits only).
    Unfetched,
    /// A valid NIP-11 document was fetched and normalized.
    Available(CachedRelayNip11Document),
    /// The relay was unreachable, timed out, or returned no NIP-11 document.
    Unavailable,
    /// The relay returned an oversized, non-UTF-8, or invalid NIP-11 document.
    Malformed,
}

impl RelayNip11Status {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Unfetched => "unfetched",
            Self::Available(_) => "available",
            Self::Unavailable => "unavailable",
            Self::Malformed => "malformed",
        }
    }

    /// Returns the normalized NIP-11 document if the fetch succeeded.
    #[must_use]
    pub fn document(&self) -> Option<&CachedRelayNip11Document> {
        match self {
            Self::Available(doc) => Some(doc),
            Self::Unfetched | Self::Unavailable | Self::Malformed => None,
        }
    }
}

/// Upper bound on event size learned from a runtime `TooLarge` refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LearnedRelayMaxEventBytes {
    pub max_event_bytes: u64,
    pub fresh_until_unix: u64,
}

/// Lower bound on NIP-13 PoW difficulty learned from a runtime `pow:` refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LearnedRelayMinPowDifficulty {
    pub min_pow_difficulty: u8,
    pub fresh_until_unix: u64,
}

/// Optional runtime-learned relay bounds persisted alongside a NIP-11 cache row.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LearnedRelayLimits {
    pub max_event_bytes: Option<LearnedRelayMaxEventBytes>,
    pub min_pow_difficulty: Option<LearnedRelayMinPowDifficulty>,
}

/// Installation-wide cached NIP-11 capability record for one canonical relay URL.
///
/// `Debug` redacts `relay_url` per MDK's privacy-safe logging rules.
#[derive(Clone, PartialEq, Eq)]
pub struct CachedRelayNip11 {
    pub relay_url: String,
    pub status: RelayNip11Status,
    pub fetched_at_unix: u64,
    pub fresh_until_unix: u64,
    pub learned_limits: LearnedRelayLimits,
}

impl fmt::Debug for CachedRelayNip11 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedRelayNip11")
            .field("relay_url", &"<redacted>")
            .field("status", &self.status)
            .field("fetched_at_unix", &self.fetched_at_unix)
            .field("fresh_until_unix", &self.fresh_until_unix)
            .field("learned_limits", &self.learned_limits)
            .finish()
    }
}

impl SqliteSharedStorage {
    /// Read the cached NIP-11 record for one canonical relay URL.
    pub fn get_relay_nip11(&self, relay_url: &str) -> StorageResult<Option<CachedRelayNip11>> {
        let conn = self.lock()?;
        if relay_url.is_empty() || relay_url.len() > RELAY_NIP11_MAX_URL_BYTES {
            return Ok(None);
        }
        let sql = format!("SELECT {SELECT_COLUMNS} FROM relay_nip11_cache WHERE relay_url = ?1");
        conn.query_row_cached(&sql, params![relay_url], decode_row)
            .optional()
            .storage()?
            .transpose()
    }

    /// Read cached NIP-11 records for a batch of canonical relay URLs in one
    /// consistent read snapshot. Duplicate input URLs are deduplicated and
    /// returned in deterministic `relay_url` order.
    pub fn get_relay_nip11_many(
        &self,
        relay_urls: &[String],
    ) -> StorageResult<Vec<CachedRelayNip11>> {
        let mut conn = self.lock()?;
        let unique: Vec<&str> = relay_urls
            .iter()
            .map(String::as_str)
            .filter(|url| !url.is_empty() && url.len() <= RELAY_NIP11_MAX_URL_BYTES)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if unique.is_empty() {
            return Ok(Vec::new());
        }
        let tx = conn.transaction().storage()?;
        let mut results = Vec::new();
        for chunk in unique.chunks(SQLITE_BIND_PARAMETER_CHUNK) {
            let placeholders = crate::in_placeholders(chunk.len());
            let sql = format!(
                "SELECT {SELECT_COLUMNS}
                 FROM relay_nip11_cache
                 WHERE relay_url IN ({placeholders})
                 ORDER BY relay_url"
            );
            // Varying IN-list lengths must not evict cached hot queries.
            let mut stmt = tx.prepare(&sql).storage()?;
            let rows = stmt
                .query_map(params_from_iter(chunk), decode_row)
                .storage()?;
            for row in rows {
                results.push(row.storage()??);
            }
        }
        tx.commit().storage()?;
        Ok(results)
    }

    /// Insert or update a relay's cached NIP-11 fetch outcome, normalizing and
    /// bounding untrusted fields and enforcing [`RELAY_NIP11_CACHE_MAX_ENTRIES`].
    ///
    /// When `record.learned_limits` leaves either runtime-learned bound as `None`,
    /// any existing persisted learned bound for that relay is preserved so a
    /// routine NIP-11 refresh does not erase recent `TooLarge` / `pow:` refusals.
    pub fn upsert_relay_nip11(&self, record: &CachedRelayNip11) -> StorageResult<()> {
        validate_relay_url(&record.relay_url)?;
        let (fetched_at_unix, fresh_until_unix) = match &record.status {
            RelayNip11Status::Unfetched => (0_i64, 0_i64),
            RelayNip11Status::Available(_)
            | RelayNip11Status::Unavailable
            | RelayNip11Status::Malformed => (
                saturate_u64_to_i64(record.fetched_at_unix),
                saturate_u64_to_i64(record.fresh_until_unix),
            ),
        };
        let (
            max_limit,
            negentropy,
            max_message_length,
            max_content_length,
            min_pow_difficulty,
            auth_required,
            payment_required,
            restricted_writes,
            max_event_tags,
            created_at_lower_limit,
            supported_nips_json,
            name,
            software,
            version,
        ) = match &record.status {
            RelayNip11Status::Available(doc) => {
                let nips = normalize_supported_nips(&doc.supported_nips);
                let nips_json = serde_json::to_string(&nips).map_err(|_| {
                    StorageError::Serialization("failed to encode relay supported_nips".into())
                })?;
                (
                    doc.max_limit.map(i64::from),
                    bool_i64(doc.negentropy),
                    doc.max_message_length.map(saturate_u64_to_i64),
                    doc.max_content_length.map(saturate_u64_to_i64),
                    doc.min_pow_difficulty.map(i64::from),
                    bool_i64(doc.auth_required),
                    bool_i64(doc.payment_required),
                    bool_i64(doc.restricted_writes),
                    doc.max_event_tags.map(i64::from),
                    doc.created_at_lower_limit.map(saturate_u64_to_i64),
                    nips_json,
                    normalize_display_field(doc.name.as_deref(), RELAY_NIP11_MAX_NAME_BYTES),
                    normalize_display_field(
                        doc.software.as_deref(),
                        RELAY_NIP11_MAX_SOFTWARE_BYTES,
                    ),
                    normalize_display_field(doc.version.as_deref(), RELAY_NIP11_MAX_VERSION_BYTES),
                )
            }
            RelayNip11Status::Unfetched
            | RelayNip11Status::Unavailable
            | RelayNip11Status::Malformed => (
                None,
                0,
                None,
                None,
                None,
                0,
                0,
                0,
                None,
                None,
                "[]".to_owned(),
                None,
                None,
                None,
            ),
        };
        let learned_max_event = record
            .learned_limits
            .max_event_bytes
            .filter(|limit| limit.max_event_bytes > 0);
        let learned_min_pow = record
            .learned_limits
            .min_pow_difficulty
            .filter(|limit| limit.min_pow_difficulty > 0);

        retry_on_busy(|| {
            let mut conn = self.lock()?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .storage()?;
            tx.execute_cached(
                "INSERT INTO relay_nip11_cache (
                    relay_url, status, fetched_at_unix, fresh_until_unix,
                    max_limit, negentropy, max_message_length, max_content_length,
                    min_pow_difficulty, auth_required, payment_required, restricted_writes,
                    max_event_tags, created_at_lower_limit, supported_nips_json,
                    name, software, version,
                    learned_max_event_bytes, learned_max_event_fresh_until_unix,
                    learned_min_pow_difficulty, learned_min_pow_fresh_until_unix
                 ) VALUES (
                    ?1, ?2, ?3, ?4,
                    ?5, ?6, ?7, ?8,
                    ?9, ?10, ?11, ?12,
                    ?13, ?14, ?15,
                    ?16, ?17, ?18,
                    ?19, ?20,
                    ?21, ?22
                 )
                 ON CONFLICT(relay_url) DO UPDATE SET
                    status = excluded.status,
                    fetched_at_unix = excluded.fetched_at_unix,
                    fresh_until_unix = excluded.fresh_until_unix,
                    max_limit = excluded.max_limit,
                    negentropy = excluded.negentropy,
                    max_message_length = excluded.max_message_length,
                    max_content_length = excluded.max_content_length,
                    min_pow_difficulty = excluded.min_pow_difficulty,
                    auth_required = excluded.auth_required,
                    payment_required = excluded.payment_required,
                    restricted_writes = excluded.restricted_writes,
                    max_event_tags = excluded.max_event_tags,
                    created_at_lower_limit = excluded.created_at_lower_limit,
                    supported_nips_json = excluded.supported_nips_json,
                    name = excluded.name,
                    software = excluded.software,
                    version = excluded.version,
                    learned_max_event_bytes = CASE
                        WHEN excluded.learned_max_event_bytes IS NOT NULL
                            THEN excluded.learned_max_event_bytes
                        ELSE relay_nip11_cache.learned_max_event_bytes
                    END,
                    learned_max_event_fresh_until_unix = CASE
                        WHEN excluded.learned_max_event_bytes IS NOT NULL
                            THEN excluded.learned_max_event_fresh_until_unix
                        ELSE relay_nip11_cache.learned_max_event_fresh_until_unix
                    END,
                    learned_min_pow_difficulty = CASE
                        WHEN excluded.learned_min_pow_difficulty IS NOT NULL
                            THEN excluded.learned_min_pow_difficulty
                        ELSE relay_nip11_cache.learned_min_pow_difficulty
                    END,
                    learned_min_pow_fresh_until_unix = CASE
                        WHEN excluded.learned_min_pow_difficulty IS NOT NULL
                            THEN excluded.learned_min_pow_fresh_until_unix
                        ELSE relay_nip11_cache.learned_min_pow_fresh_until_unix
                    END",
                params![
                    &record.relay_url,
                    record.status.as_str(),
                    fetched_at_unix,
                    fresh_until_unix,
                    max_limit,
                    negentropy,
                    max_message_length,
                    max_content_length,
                    min_pow_difficulty,
                    auth_required,
                    payment_required,
                    restricted_writes,
                    max_event_tags,
                    created_at_lower_limit,
                    &supported_nips_json,
                    &name,
                    &software,
                    &version,
                    learned_max_event.map(|l| saturate_u64_to_i64(l.max_event_bytes)),
                    learned_max_event.map(|l| saturate_u64_to_i64(l.fresh_until_unix)),
                    learned_min_pow.map(|l| i64::from(l.min_pow_difficulty)),
                    learned_min_pow.map(|l| saturate_u64_to_i64(l.fresh_until_unix)),
                ],
            )
            .storage()?;
            evict_overflow_tx(&tx, &record.relay_url, RELAY_NIP11_CACHE_MAX_ENTRIES)?;
            tx.commit().storage()
        })
    }

    /// Record runtime-learned `TooLarge` and/or `pow:` relay limits without
    /// clobbering any cached NIP-11 document for `relay_url`.
    ///
    /// While an existing learned bound is still fresh (`now_unix < fresh_until_unix`),
    /// the stricter bound wins (`min` for `max_event_bytes`, `max` for
    /// `min_pow_difficulty`) and its freshness extends to the later deadline.
    /// Once expired (`now_unix >= fresh_until_unix`), the new bound replaces it.
    /// Zero-valued limits are ignored; if neither limit is populated, this is a no-op.
    pub fn note_learned_relay_limits(
        &self,
        relay_url: &str,
        now_unix: u64,
        limits: &LearnedRelayLimits,
    ) -> StorageResult<()> {
        validate_relay_url(relay_url)?;
        let max_event = limits
            .max_event_bytes
            .filter(|limit| limit.max_event_bytes > 0);
        let min_pow = limits
            .min_pow_difficulty
            .filter(|limit| limit.min_pow_difficulty > 0);
        if max_event.is_none() && min_pow.is_none() {
            let _ = self.lock()?;
            return Ok(());
        }
        let now_i64 = saturate_u64_to_i64(now_unix);
        retry_on_busy(|| {
            let mut conn = self.lock()?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .storage()?;
            tx.execute_cached(
                "INSERT INTO relay_nip11_cache (
                    relay_url, status, fetched_at_unix, fresh_until_unix,
                    learned_max_event_bytes, learned_max_event_fresh_until_unix,
                    learned_min_pow_difficulty, learned_min_pow_fresh_until_unix
                 ) VALUES (?1, 'unfetched', 0, 0, ?2, ?3, ?4, ?5)
                 ON CONFLICT(relay_url) DO UPDATE SET
                    learned_max_event_bytes = CASE
                        WHEN excluded.learned_max_event_bytes IS NULL
                            THEN relay_nip11_cache.learned_max_event_bytes
                        WHEN relay_nip11_cache.learned_max_event_bytes IS NOT NULL
                         AND relay_nip11_cache.learned_max_event_fresh_until_unix > ?6
                            THEN MIN(
                                relay_nip11_cache.learned_max_event_bytes,
                                excluded.learned_max_event_bytes
                            )
                        ELSE excluded.learned_max_event_bytes
                    END,
                    learned_max_event_fresh_until_unix = CASE
                        WHEN excluded.learned_max_event_bytes IS NULL
                            THEN relay_nip11_cache.learned_max_event_fresh_until_unix
                        WHEN relay_nip11_cache.learned_max_event_bytes IS NOT NULL
                         AND relay_nip11_cache.learned_max_event_fresh_until_unix > ?6
                            THEN MAX(
                                relay_nip11_cache.learned_max_event_fresh_until_unix,
                                excluded.learned_max_event_fresh_until_unix
                            )
                        ELSE excluded.learned_max_event_fresh_until_unix
                    END,
                    learned_min_pow_difficulty = CASE
                        WHEN excluded.learned_min_pow_difficulty IS NULL
                            THEN relay_nip11_cache.learned_min_pow_difficulty
                        WHEN relay_nip11_cache.learned_min_pow_difficulty IS NOT NULL
                         AND relay_nip11_cache.learned_min_pow_fresh_until_unix > ?6
                            THEN MAX(
                                relay_nip11_cache.learned_min_pow_difficulty,
                                excluded.learned_min_pow_difficulty
                            )
                        ELSE excluded.learned_min_pow_difficulty
                    END,
                    learned_min_pow_fresh_until_unix = CASE
                        WHEN excluded.learned_min_pow_difficulty IS NULL
                            THEN relay_nip11_cache.learned_min_pow_fresh_until_unix
                        WHEN relay_nip11_cache.learned_min_pow_difficulty IS NOT NULL
                         AND relay_nip11_cache.learned_min_pow_fresh_until_unix > ?6
                            THEN MAX(
                                relay_nip11_cache.learned_min_pow_fresh_until_unix,
                                excluded.learned_min_pow_fresh_until_unix
                            )
                        ELSE excluded.learned_min_pow_fresh_until_unix
                    END",
                params![
                    relay_url,
                    max_event.map(|l| saturate_u64_to_i64(l.max_event_bytes)),
                    max_event.map(|l| saturate_u64_to_i64(l.fresh_until_unix)),
                    min_pow.map(|l| i64::from(l.min_pow_difficulty)),
                    min_pow.map(|l| saturate_u64_to_i64(l.fresh_until_unix)),
                    now_i64,
                ],
            )
            .storage()?;
            evict_overflow_tx(&tx, relay_url, RELAY_NIP11_CACHE_MAX_ENTRIES)?;
            tx.commit().storage()
        })
    }

    /// Clear expired learned bounds and delete rows whose NIP-11 entry and
    /// learned bounds have all expired (`fresh_until_unix <= now_unix`).
    /// Returns the number of deleted rows.
    pub fn prune_expired_relay_nip11(&self, now_unix: u64) -> StorageResult<usize> {
        let now_i64 = saturate_u64_to_i64(now_unix);
        retry_on_busy(|| {
            let mut conn = self.lock()?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .storage()?;
            tx.execute_cached(
                "UPDATE relay_nip11_cache
                 SET learned_max_event_bytes = NULL,
                     learned_max_event_fresh_until_unix = NULL
                 WHERE learned_max_event_fresh_until_unix IS NOT NULL
                   AND learned_max_event_fresh_until_unix <= ?1",
                params![now_i64],
            )
            .storage()?;
            tx.execute_cached(
                "UPDATE relay_nip11_cache
                 SET learned_min_pow_difficulty = NULL,
                     learned_min_pow_fresh_until_unix = NULL
                 WHERE learned_min_pow_fresh_until_unix IS NOT NULL
                   AND learned_min_pow_fresh_until_unix <= ?1",
                params![now_i64],
            )
            .storage()?;
            let deleted = tx
                .execute_cached(
                    "DELETE FROM relay_nip11_cache
                     WHERE fresh_until_unix <= ?1
                       AND learned_max_event_fresh_until_unix IS NULL
                       AND learned_min_pow_fresh_until_unix IS NULL",
                    params![now_i64],
                )
                .storage()?;
            tx.commit().storage()?;
            Ok(deleted)
        })
    }
}

fn validate_relay_url(relay_url: &str) -> StorageResult<()> {
    if relay_url.is_empty() || relay_url.len() > RELAY_NIP11_MAX_URL_BYTES {
        return Err(StorageError::Backend(
            "invalid relay url for nip11 cache".into(),
        ));
    }
    Ok(())
}

fn saturate_u64_to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn normalize_supported_nips(nips: &[u16]) -> Vec<u16> {
    let mut normalized = nips.to_vec();
    normalized.sort_unstable();
    normalized.dedup();
    normalized.truncate(RELAY_NIP11_MAX_SUPPORTED_NIPS);
    normalized
}

fn normalize_display_field(value: Option<&str>, max_bytes: usize) -> Option<String> {
    let trimmed = value?.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() <= max_bytes {
        return Some(trimmed.to_owned());
    }
    let end = trimmed.floor_char_boundary(max_bytes);
    let truncated = trimmed[..end].trim_end();
    if truncated.is_empty() {
        None
    } else {
        Some(truncated.to_owned())
    }
}

fn evict_overflow_tx(
    tx: &Transaction<'_>,
    keep_relay_url: &str,
    max_entries: usize,
) -> StorageResult<()> {
    let count: i64 = tx
        .query_row_cached("SELECT count(*) FROM relay_nip11_cache", [], |row| {
            row.get(0)
        })
        .storage()?;
    let cap = i64::try_from(max_entries).unwrap_or(i64::MAX);
    if count <= cap {
        return Ok(());
    }
    let keep_others = cap.saturating_sub(1);
    tx.execute_cached(
        "DELETE FROM relay_nip11_cache
         WHERE relay_url IN (
             SELECT relay_url
             FROM relay_nip11_cache
             WHERE relay_url <> ?1
             ORDER BY
                 MAX(
                     fresh_until_unix,
                     COALESCE(learned_max_event_fresh_until_unix, 0),
                     COALESCE(learned_min_pow_fresh_until_unix, 0)
                 ) DESC,
                 fetched_at_unix DESC,
                 relay_url DESC
             LIMIT -1 OFFSET ?2
         )",
        params![keep_relay_url, keep_others],
    )
    .storage()?;
    Ok(())
}

fn decode_optional_u64(value: Option<i64>) -> StorageResult<Option<u64>> {
    value
        .map(|raw| {
            u64::try_from(raw)
                .map_err(|_| StorageError::Serialization("shared store invalid u64 column".into()))
        })
        .transpose()
}

fn decode_optional_u32(value: Option<i64>) -> StorageResult<Option<u32>> {
    value
        .map(|raw| {
            u32::try_from(raw)
                .map_err(|_| StorageError::Serialization("shared store invalid u32 column".into()))
        })
        .transpose()
}

fn decode_optional_u8(value: Option<i64>) -> StorageResult<Option<u8>> {
    value
        .map(|raw| {
            u8::try_from(raw)
                .map_err(|_| StorageError::Serialization("shared store invalid u8 column".into()))
        })
        .transpose()
}

fn decode_row(row: &Row<'_>) -> rusqlite::Result<StorageResult<CachedRelayNip11>> {
    let relay_url: String = row.get(0)?;
    let status_raw: String = row.get(1)?;
    let fetched_at_raw: i64 = row.get(2)?;
    let fresh_until_raw: i64 = row.get(3)?;
    let max_limit_raw: Option<i64> = row.get(4)?;
    let negentropy_raw: i64 = row.get(5)?;
    let max_message_length_raw: Option<i64> = row.get(6)?;
    let max_content_length_raw: Option<i64> = row.get(7)?;
    let min_pow_raw: Option<i64> = row.get(8)?;
    let auth_required_raw: i64 = row.get(9)?;
    let payment_required_raw: i64 = row.get(10)?;
    let restricted_writes_raw: i64 = row.get(11)?;
    let max_event_tags_raw: Option<i64> = row.get(12)?;
    let created_at_lower_raw: Option<i64> = row.get(13)?;
    let supported_nips_json: String = row.get(14)?;
    let name: Option<String> = row.get(15)?;
    let software: Option<String> = row.get(16)?;
    let version: Option<String> = row.get(17)?;
    let learned_max_event_raw: Option<i64> = row.get(18)?;
    let learned_max_event_until_raw: Option<i64> = row.get(19)?;
    let learned_min_pow_raw: Option<i64> = row.get(20)?;
    let learned_min_pow_until_raw: Option<i64> = row.get(21)?;

    Ok((|| {
        let fetched_at_unix = u64::try_from(fetched_at_raw).map_err(|_| {
            StorageError::Serialization("shared store negative fetched_at_unix".into())
        })?;
        let fresh_until_unix = u64::try_from(fresh_until_raw).map_err(|_| {
            StorageError::Serialization("shared store negative fresh_until_unix".into())
        })?;
        let status = match status_raw.as_str() {
            "unfetched" => RelayNip11Status::Unfetched,
            "unavailable" => RelayNip11Status::Unavailable,
            "malformed" => RelayNip11Status::Malformed,
            "available" => {
                let supported_nips: Vec<u16> =
                    serde_json::from_str(&supported_nips_json).map_err(|_| {
                        StorageError::Serialization(
                            "shared store invalid relay supported_nips".into(),
                        )
                    })?;
                RelayNip11Status::Available(CachedRelayNip11Document {
                    max_limit: decode_optional_u32(max_limit_raw)?,
                    negentropy: negentropy_raw != 0,
                    max_message_length: decode_optional_u64(max_message_length_raw)?,
                    max_content_length: decode_optional_u64(max_content_length_raw)?,
                    min_pow_difficulty: decode_optional_u8(min_pow_raw)?,
                    auth_required: auth_required_raw != 0,
                    payment_required: payment_required_raw != 0,
                    restricted_writes: restricted_writes_raw != 0,
                    max_event_tags: decode_optional_u32(max_event_tags_raw)?,
                    created_at_lower_limit: decode_optional_u64(created_at_lower_raw)?,
                    supported_nips,
                    name,
                    software,
                    version,
                })
            }
            _ => {
                return Err(StorageError::Serialization(
                    "shared store unknown relay nip11 status".into(),
                ));
            }
        };
        let max_event_bytes = match (learned_max_event_raw, learned_max_event_until_raw) {
            (Some(bytes), Some(until)) => Some(LearnedRelayMaxEventBytes {
                max_event_bytes: u64::try_from(bytes).map_err(|_| {
                    StorageError::Serialization(
                        "shared store invalid learned_max_event_bytes".into(),
                    )
                })?,
                fresh_until_unix: u64::try_from(until).map_err(|_| {
                    StorageError::Serialization(
                        "shared store invalid learned_max_event_fresh_until_unix".into(),
                    )
                })?,
            }),
            (None, None) => None,
            _ => {
                return Err(StorageError::Serialization(
                    "shared store unpaired learned_max_event_bytes".into(),
                ));
            }
        };
        let min_pow_difficulty = match (learned_min_pow_raw, learned_min_pow_until_raw) {
            (Some(difficulty), Some(until)) => Some(LearnedRelayMinPowDifficulty {
                min_pow_difficulty: u8::try_from(difficulty).map_err(|_| {
                    StorageError::Serialization(
                        "shared store invalid learned_min_pow_difficulty".into(),
                    )
                })?,
                fresh_until_unix: u64::try_from(until).map_err(|_| {
                    StorageError::Serialization(
                        "shared store invalid learned_min_pow_fresh_until_unix".into(),
                    )
                })?,
            }),
            (None, None) => None,
            _ => {
                return Err(StorageError::Serialization(
                    "shared store unpaired learned_min_pow_difficulty".into(),
                ));
            }
        };
        Ok(CachedRelayNip11 {
            relay_url,
            status,
            fetched_at_unix,
            fresh_until_unix,
            learned_limits: LearnedRelayLimits {
                max_event_bytes,
                min_pow_difficulty,
            },
        })
    })())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_available(relay_url: &str, fetched_at: u64, fresh_until: u64) -> CachedRelayNip11 {
        CachedRelayNip11 {
            relay_url: relay_url.to_owned(),
            status: RelayNip11Status::Available(CachedRelayNip11Document {
                max_limit: Some(500),
                negentropy: true,
                max_message_length: Some(524_288),
                max_content_length: Some(131_072),
                min_pow_difficulty: Some(16),
                auth_required: true,
                payment_required: false,
                restricted_writes: true,
                max_event_tags: Some(2_000),
                created_at_lower_limit: Some(1_700_000_000),
                supported_nips: vec![77, 1, 42, 11, 59, 42, 70],
                name: Some("  Example Relay  ".to_owned()),
                software: Some("https://git.example/relay".to_owned()),
                version: Some("1.2.3".to_owned()),
            }),
            fetched_at_unix: fetched_at,
            fresh_until_unix: fresh_until,
            learned_limits: LearnedRelayLimits::default(),
        }
    }

    #[test]
    fn relay_nip11_round_trips_across_reopen_and_batch_lookup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shared.sqlite3");
        let store = SqliteSharedStorage::open(&path).unwrap();

        let mut full = sample_available("wss://relay-a.example", 1_700_001_000, 1_700_004_600);
        full.learned_limits = LearnedRelayLimits {
            max_event_bytes: Some(LearnedRelayMaxEventBytes {
                max_event_bytes: 98_304,
                fresh_until_unix: 1_700_005_000,
            }),
            min_pow_difficulty: Some(LearnedRelayMinPowDifficulty {
                min_pow_difficulty: 20,
                fresh_until_unix: 1_700_005_500,
            }),
        };
        let empty_doc = CachedRelayNip11 {
            relay_url: "wss://relay-b.example".to_owned(),
            status: RelayNip11Status::Available(CachedRelayNip11Document::default()),
            fetched_at_unix: 1_700_001_100,
            fresh_until_unix: 1_700_004_700,
            learned_limits: LearnedRelayLimits::default(),
        };
        store.upsert_relay_nip11(&full).unwrap();
        store.upsert_relay_nip11(&empty_doc).unwrap();
        store.close().unwrap();

        let reopened = SqliteSharedStorage::open(&path).unwrap();
        let got_a = reopened
            .get_relay_nip11("wss://relay-a.example")
            .unwrap()
            .unwrap();
        let mut expected_a = full;
        if let RelayNip11Status::Available(doc) = &mut expected_a.status {
            doc.supported_nips = vec![1, 11, 42, 59, 70, 77];
            doc.name = Some("Example Relay".to_owned());
        }
        assert_eq!(got_a, expected_a);

        // Batch read deduplicates, ignores missing URLs, and returns relay_url order.
        let batch = reopened
            .get_relay_nip11_many(&[
                "wss://relay-b.example".to_owned(),
                "wss://missing.example".to_owned(),
                "wss://relay-a.example".to_owned(),
                "wss://relay-b.example".to_owned(),
            ])
            .unwrap();
        assert_eq!(batch, vec![expected_a.clone(), empty_doc.clone()]);
        assert!(reopened.get_relay_nip11_many(&[]).unwrap().is_empty());

        // Multi-chunk batch (> SQLITE_BIND_PARAMETER_CHUNK) succeeds in one snapshot
        // and deduplicates across chunk boundaries.
        let mut many_urls: Vec<String> = (0..=SQLITE_BIND_PARAMETER_CHUNK + 20)
            .map(|i| format!("wss://absent-{i:04}.example"))
            .collect();
        many_urls.push("wss://relay-b.example".to_owned());
        many_urls.insert(0, "wss://relay-a.example".to_owned());
        many_urls.push("wss://relay-a.example".to_owned());
        let chunked = reopened.get_relay_nip11_many(&many_urls).unwrap();
        assert_eq!(chunked, vec![expected_a, empty_doc]);
    }

    #[test]
    fn relay_nip11_distinguishes_status_and_clears_stale_fields_on_failure() {
        let store = SqliteSharedStorage::in_memory().unwrap();
        let url = "wss://relay-status.example";

        // Available document with no limits advertised is distinct from Unavailable / Malformed.
        let empty_available = CachedRelayNip11 {
            relay_url: url.to_owned(),
            status: RelayNip11Status::Available(CachedRelayNip11Document::default()),
            fetched_at_unix: 1_000,
            fresh_until_unix: 4_600,
            learned_limits: LearnedRelayLimits::default(),
        };
        store.upsert_relay_nip11(&empty_available).unwrap();
        let loaded = store.get_relay_nip11(url).unwrap().unwrap();
        assert!(matches!(loaded.status, RelayNip11Status::Available(_)));
        assert_eq!(
            loaded.status.document(),
            Some(&CachedRelayNip11Document::default())
        );

        // Transitioning from rich Available -> Unavailable must clear stale NIP-11 fields.
        store
            .upsert_relay_nip11(&sample_available(url, 1_100, 4_700))
            .unwrap();
        let unavailable = CachedRelayNip11 {
            relay_url: url.to_owned(),
            status: RelayNip11Status::Unavailable,
            fetched_at_unix: 5_000,
            fresh_until_unix: 5_300,
            learned_limits: LearnedRelayLimits::default(),
        };
        store.upsert_relay_nip11(&unavailable).unwrap();
        let loaded = store.get_relay_nip11(url).unwrap().unwrap();
        assert_eq!(loaded.status, RelayNip11Status::Unavailable);
        assert!(loaded.status.document().is_none());

        // Transitioning to Malformed is also distinct from Unavailable.
        let malformed = CachedRelayNip11 {
            relay_url: url.to_owned(),
            status: RelayNip11Status::Malformed,
            fetched_at_unix: 5_400,
            fresh_until_unix: 5_700,
            learned_limits: LearnedRelayLimits::default(),
        };
        store.upsert_relay_nip11(&malformed).unwrap();
        let loaded = store.get_relay_nip11(url).unwrap().unwrap();
        assert_eq!(loaded.status, RelayNip11Status::Malformed);
        assert!(loaded.status.document().is_none());

        // DB CHECK constraint enforces non-available rows cannot carry document columns.
        let conn = store.lock().unwrap();
        assert!(
            conn.execute(
                "INSERT INTO relay_nip11_cache (relay_url, status, fetched_at_unix, fresh_until_unix, max_limit)
                 VALUES ('wss://bad.example', 'unavailable', 1, 2, 100)",
                [],
            )
            .is_err()
        );
    }

    #[test]
    fn relay_nip11_bounds_display_metadata_supported_nips_and_large_u64() {
        let store = SqliteSharedStorage::in_memory().unwrap();
        let url = "wss://untrusted.example";
        // Multi-byte UTF-8 ("🦀" is 4 bytes, "é" is 2 bytes) past each cap.
        let overlong_name = format!(" {} ", "🦀".repeat(40)); // 160 bytes trimmed -> capped <= 128
        let overlong_software = "é".repeat(150); // 300 bytes -> capped <= 256
        let overlong_version = "v".repeat(100); // 100 bytes -> capped <= 64
        // 100 unsorted NIPs with duplicates; ascending sort + dedup + cap keeps 0..64.
        let mut noisy_nips: Vec<u16> = (0..100).rev().collect();
        noisy_nips.extend([1, 11, 42, 77]);

        let record = CachedRelayNip11 {
            relay_url: url.to_owned(),
            status: RelayNip11Status::Available(CachedRelayNip11Document {
                max_limit: Some(u32::MAX),
                negentropy: false,
                max_message_length: Some(u64::MAX),
                max_content_length: Some(u64::MAX),
                min_pow_difficulty: Some(u8::MAX),
                auth_required: false,
                payment_required: true,
                restricted_writes: false,
                max_event_tags: Some(u32::MAX),
                created_at_lower_limit: Some(u64::MAX),
                supported_nips: noisy_nips,
                name: Some(overlong_name),
                software: Some(overlong_software),
                version: Some(overlong_version),
            }),
            fetched_at_unix: 100,
            fresh_until_unix: 200,
            learned_limits: LearnedRelayLimits::default(),
        };
        store.upsert_relay_nip11(&record).unwrap();

        let loaded = store.get_relay_nip11(url).unwrap().unwrap();
        let doc = loaded.status.document().unwrap();
        assert_eq!(doc.max_limit, Some(u32::MAX));
        assert_eq!(doc.max_event_tags, Some(u32::MAX));
        assert_eq!(doc.min_pow_difficulty, Some(u8::MAX));
        assert_eq!(doc.max_message_length, Some(i64::MAX as u64));
        assert_eq!(doc.max_content_length, Some(i64::MAX as u64));
        assert_eq!(doc.created_at_lower_limit, Some(i64::MAX as u64));
        assert_eq!(doc.supported_nips.len(), RELAY_NIP11_MAX_SUPPORTED_NIPS);
        assert_eq!(doc.supported_nips, (0..64_u16).collect::<Vec<_>>());

        let name = doc.name.as_deref().unwrap();
        assert!(name.len() <= RELAY_NIP11_MAX_NAME_BYTES);
        assert_eq!(name, "🦀".repeat(32));
        let software = doc.software.as_deref().unwrap();
        assert!(software.len() <= RELAY_NIP11_MAX_SOFTWARE_BYTES);
        assert_eq!(software, "é".repeat(128));
        let version = doc.version.as_deref().unwrap();
        assert_eq!(version.len(), RELAY_NIP11_MAX_VERSION_BYTES);
        assert_eq!(version, "v".repeat(64));

        // Whitespace-only display metadata normalizes to None.
        let blank_meta = CachedRelayNip11 {
            relay_url: "wss://blank.example".to_owned(),
            status: RelayNip11Status::Available(CachedRelayNip11Document {
                name: Some("   \t\n ".to_owned()),
                software: Some(String::new()),
                version: Some("  ".to_owned()),
                ..CachedRelayNip11Document::default()
            }),
            fetched_at_unix: 100,
            fresh_until_unix: 200,
            learned_limits: LearnedRelayLimits::default(),
        };
        store.upsert_relay_nip11(&blank_meta).unwrap();
        let loaded_blank = store
            .get_relay_nip11("wss://blank.example")
            .unwrap()
            .unwrap();
        let blank_doc = loaded_blank.status.document().unwrap();
        assert_eq!(blank_doc.name, None);
        assert_eq!(blank_doc.software, None);
        assert_eq!(blank_doc.version, None);

        // Empty and overlong relay URLs are rejected without echoing the URL.
        assert_eq!(
            store
                .upsert_relay_nip11(&sample_available("", 1, 2))
                .unwrap_err()
                .to_string(),
            "backend failure: invalid relay url for nip11 cache"
        );
        let huge_url = format!("wss://{}.example", "a".repeat(RELAY_NIP11_MAX_URL_BYTES));
        let err = store
            .upsert_relay_nip11(&sample_available(&huge_url, 1, 2))
            .unwrap_err()
            .to_string();
        assert_eq!(err, "backend failure: invalid relay url for nip11 cache");
        assert!(!err.contains("aaaa"));
    }

    #[test]
    fn note_learned_relay_limits_preserves_document_and_merges_stricter_bounds() {
        let store = SqliteSharedStorage::in_memory().unwrap();
        let url_unfetched = "wss://learned-first.example";

        // Zero / empty limits do not create a row.
        store
            .note_learned_relay_limits(
                url_unfetched,
                1_000,
                &LearnedRelayLimits {
                    max_event_bytes: Some(LearnedRelayMaxEventBytes {
                        max_event_bytes: 0,
                        fresh_until_unix: 2_000,
                    }),
                    min_pow_difficulty: Some(LearnedRelayMinPowDifficulty {
                        min_pow_difficulty: 0,
                        fresh_until_unix: 2_000,
                    }),
                },
            )
            .unwrap();
        assert!(store.get_relay_nip11(url_unfetched).unwrap().is_none());

        // Recording a TooLarge refusal before any NIP-11 fetch creates an Unfetched row.
        store
            .note_learned_relay_limits(
                url_unfetched,
                1_000,
                &LearnedRelayLimits {
                    max_event_bytes: Some(LearnedRelayMaxEventBytes {
                        max_event_bytes: 100_000,
                        fresh_until_unix: 4_600,
                    }),
                    min_pow_difficulty: None,
                },
            )
            .unwrap();
        let row = store.get_relay_nip11(url_unfetched).unwrap().unwrap();
        assert_eq!(row.status, RelayNip11Status::Unfetched);
        assert_eq!(row.fetched_at_unix, 0);
        assert_eq!(row.fresh_until_unix, 0);
        assert_eq!(
            row.learned_limits.max_event_bytes,
            Some(LearnedRelayMaxEventBytes {
                max_event_bytes: 100_000,
                fresh_until_unix: 4_600,
            })
        );
        assert_eq!(row.learned_limits.min_pow_difficulty, None);

        // A subsequent NIP-11 upsert with default learned_limits preserves the learned bound.
        store
            .upsert_relay_nip11(&sample_available(url_unfetched, 1_100, 4_700))
            .unwrap();
        let after_upsert = store.get_relay_nip11(url_unfetched).unwrap().unwrap();
        assert!(matches!(
            after_upsert.status,
            RelayNip11Status::Available(_)
        ));
        assert_eq!(
            after_upsert.learned_limits.max_event_bytes,
            Some(LearnedRelayMaxEventBytes {
                max_event_bytes: 100_000,
                fresh_until_unix: 4_600,
            })
        );

        // Recording a stricter (smaller) TooLarge while fresh lowers the cap and extends freshness,
        // without clobbering the NIP-11 document or timestamps.
        store
            .note_learned_relay_limits(
                url_unfetched,
                1_200,
                &LearnedRelayLimits {
                    max_event_bytes: Some(LearnedRelayMaxEventBytes {
                        max_event_bytes: 65_536,
                        fresh_until_unix: 4_800,
                    }),
                    min_pow_difficulty: None,
                },
            )
            .unwrap();
        let tighter = store.get_relay_nip11(url_unfetched).unwrap().unwrap();
        assert_eq!(tighter.status, after_upsert.status);
        assert_eq!(tighter.fetched_at_unix, 1_100);
        assert_eq!(tighter.fresh_until_unix, 4_700);
        assert_eq!(
            tighter.learned_limits.max_event_bytes,
            Some(LearnedRelayMaxEventBytes {
                max_event_bytes: 65_536,
                fresh_until_unix: 4_800,
            })
        );

        // Recording a looser (larger) TooLarge while fresh keeps the tighter cap,
        // and adding a PoW difficulty leaves the max_event_bytes bound intact.
        store
            .note_learned_relay_limits(
                url_unfetched,
                1_300,
                &LearnedRelayLimits {
                    max_event_bytes: Some(LearnedRelayMaxEventBytes {
                        max_event_bytes: 200_000,
                        fresh_until_unix: 4_900,
                    }),
                    min_pow_difficulty: Some(LearnedRelayMinPowDifficulty {
                        min_pow_difficulty: 18,
                        fresh_until_unix: 4_900,
                    }),
                },
            )
            .unwrap();
        let merged = store.get_relay_nip11(url_unfetched).unwrap().unwrap();
        assert_eq!(
            merged.learned_limits.max_event_bytes,
            Some(LearnedRelayMaxEventBytes {
                max_event_bytes: 65_536,
                fresh_until_unix: 4_900,
            })
        );
        assert_eq!(
            merged.learned_limits.min_pow_difficulty,
            Some(LearnedRelayMinPowDifficulty {
                min_pow_difficulty: 18,
                fresh_until_unix: 4_900,
            })
        );

        // While PoW is fresh, a higher difficulty wins and a lower one does not lower it.
        store
            .note_learned_relay_limits(
                url_unfetched,
                1_400,
                &LearnedRelayLimits {
                    max_event_bytes: None,
                    min_pow_difficulty: Some(LearnedRelayMinPowDifficulty {
                        min_pow_difficulty: 24,
                        fresh_until_unix: 5_000,
                    }),
                },
            )
            .unwrap();
        store
            .note_learned_relay_limits(
                url_unfetched,
                1_500,
                &LearnedRelayLimits {
                    max_event_bytes: None,
                    min_pow_difficulty: Some(LearnedRelayMinPowDifficulty {
                        min_pow_difficulty: 12,
                        fresh_until_unix: 5_100,
                    }),
                },
            )
            .unwrap();
        let pow_merged = store.get_relay_nip11(url_unfetched).unwrap().unwrap();
        assert_eq!(
            pow_merged.learned_limits.min_pow_difficulty,
            Some(LearnedRelayMinPowDifficulty {
                min_pow_difficulty: 24,
                fresh_until_unix: 5_100,
            })
        );

        // Once expired (now_unix >= fresh_until_unix), newer looser limits replace old ones.
        store
            .note_learned_relay_limits(
                url_unfetched,
                5_200,
                &LearnedRelayLimits {
                    max_event_bytes: Some(LearnedRelayMaxEventBytes {
                        max_event_bytes: 262_144,
                        fresh_until_unix: 8_800,
                    }),
                    min_pow_difficulty: Some(LearnedRelayMinPowDifficulty {
                        min_pow_difficulty: 10,
                        fresh_until_unix: 8_800,
                    }),
                },
            )
            .unwrap();
        let replaced = store.get_relay_nip11(url_unfetched).unwrap().unwrap();
        assert_eq!(
            replaced.learned_limits.max_event_bytes,
            Some(LearnedRelayMaxEventBytes {
                max_event_bytes: 262_144,
                fresh_until_unix: 8_800,
            })
        );
        assert_eq!(
            replaced.learned_limits.min_pow_difficulty,
            Some(LearnedRelayMinPowDifficulty {
                min_pow_difficulty: 10,
                fresh_until_unix: 8_800,
            })
        );
    }

    #[test]
    fn relay_nip11_bounded_eviction_and_expiration_pruning() {
        let store = SqliteSharedStorage::in_memory().unwrap();

        // Fill exactly to RELAY_NIP11_CACHE_MAX_ENTRIES with ascending fresh_until_unix.
        for i in 0..RELAY_NIP11_CACHE_MAX_ENTRIES {
            let url = format!("wss://relay-{i:04}.example");
            let fetched = 1_000 + i as u64;
            let fresh_until = 5_000 + i as u64;
            store
                .upsert_relay_nip11(&sample_available(&url, fetched, fresh_until))
                .unwrap();
        }
        // Protect relay-0000 with a far-future learned limit so relay-0001 becomes the oldest effective expiry.
        store
            .note_learned_relay_limits(
                "wss://relay-0000.example",
                1_500,
                &LearnedRelayLimits {
                    max_event_bytes: Some(LearnedRelayMaxEventBytes {
                        max_event_bytes: 65_536,
                        fresh_until_unix: 99_999,
                    }),
                    min_pow_difficulty: None,
                },
            )
            .unwrap();

        // Inserting one more relay (even a short-lived Unavailable negative cache entry)
        // must keep the just-written relay and evict relay-0001 (lowest effective expiry).
        let negative_new = CachedRelayNip11 {
            relay_url: "wss://relay-new.example".to_owned(),
            status: RelayNip11Status::Unavailable,
            fetched_at_unix: 2_000,
            fresh_until_unix: 2_300,
            learned_limits: LearnedRelayLimits::default(),
        };
        store.upsert_relay_nip11(&negative_new).unwrap();

        let count: i64 = store
            .lock()
            .unwrap()
            .query_row("SELECT count(*) FROM relay_nip11_cache", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count as usize, RELAY_NIP11_CACHE_MAX_ENTRIES);
        assert!(
            store
                .get_relay_nip11("wss://relay-new.example")
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .get_relay_nip11("wss://relay-0000.example")
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .get_relay_nip11("wss://relay-0001.example")
                .unwrap()
                .is_none()
        );

        // note_learned_relay_limits for a brand-new relay at cap also enforces the bound.
        store
            .note_learned_relay_limits(
                "wss://relay-learned-new.example",
                2_000,
                &LearnedRelayLimits {
                    max_event_bytes: None,
                    min_pow_difficulty: Some(LearnedRelayMinPowDifficulty {
                        min_pow_difficulty: 20,
                        fresh_until_unix: 90_000,
                    }),
                },
            )
            .unwrap();
        let count_after_learned: i64 = store
            .lock()
            .unwrap()
            .query_row("SELECT count(*) FROM relay_nip11_cache", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count_after_learned as usize, RELAY_NIP11_CACHE_MAX_ENTRIES);
        assert!(
            store
                .get_relay_nip11("wss://relay-learned-new.example")
                .unwrap()
                .is_some()
        );
        // relay-new had lowest effective expiry (2_300), so it was evicted next.
        assert!(
            store
                .get_relay_nip11("wss://relay-new.example")
                .unwrap()
                .is_none()
        );

        // Pruning at 5_010 deletes relay-0002..=relay-0010 (9 rows), while keeping
        // relay-0000 (learned until 99_999) and relay-learned-new (learned until 90_000).
        let pruned = store.prune_expired_relay_nip11(5_010).unwrap();
        assert_eq!(pruned, 9);
        assert!(
            store
                .get_relay_nip11("wss://relay-0010.example")
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get_relay_nip11("wss://relay-0011.example")
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .get_relay_nip11("wss://relay-0000.example")
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .get_relay_nip11("wss://relay-learned-new.example")
                .unwrap()
                .is_some()
        );

        // Pruning at 99_999 clears expired learned bounds and removes all remaining rows.
        let pruned_rest = store.prune_expired_relay_nip11(99_999).unwrap();
        assert_eq!(pruned_rest, RELAY_NIP11_CACHE_MAX_ENTRIES - 9);
        assert!(
            store
                .get_relay_nip11("wss://relay-0000.example")
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get_relay_nip11("wss://relay-learned-new.example")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn relay_nip11_prune_clears_expired_learned_limit_without_deleting_fresh_document() {
        let store = SqliteSharedStorage::in_memory().unwrap();
        let url = "wss://partial-expire.example";
        store
            .upsert_relay_nip11(&sample_available(url, 1_000, 10_000))
            .unwrap();
        store
            .note_learned_relay_limits(
                url,
                1_100,
                &LearnedRelayLimits {
                    max_event_bytes: Some(LearnedRelayMaxEventBytes {
                        max_event_bytes: 32_768,
                        fresh_until_unix: 2_000,
                    }),
                    min_pow_difficulty: Some(LearnedRelayMinPowDifficulty {
                        min_pow_difficulty: 20,
                        fresh_until_unix: 8_000,
                    }),
                },
            )
            .unwrap();

        assert_eq!(store.prune_expired_relay_nip11(3_000).unwrap(), 0);
        let row = store.get_relay_nip11(url).unwrap().unwrap();
        assert!(matches!(row.status, RelayNip11Status::Available(_)));
        assert_eq!(row.learned_limits.max_event_bytes, None);
        assert_eq!(
            row.learned_limits.min_pow_difficulty,
            Some(LearnedRelayMinPowDifficulty {
                min_pow_difficulty: 20,
                fresh_until_unix: 8_000,
            })
        );
    }

    #[test]
    fn relay_nip11_debug_and_sqlite_errors_redact_urls_and_display_metadata() {
        let secret_url = "wss://private-relay-secret.example:8443/path";
        let mut record = sample_available(secret_url, 1_000, 2_000);
        if let RelayNip11Status::Available(doc) = &mut record.status {
            doc.name = Some("SecretRelayName".to_owned());
            doc.software = Some("https://secret-software.example/repo".to_owned());
            doc.version = Some("9.9.9-secret-build".to_owned());
        }
        let debug_text = format!("{record:?}");
        for forbidden in [
            "private-relay-secret",
            "SecretRelayName",
            "secret-software",
            "9.9.9-secret-build",
        ] {
            assert!(!debug_text.contains(forbidden), "{debug_text}");
        }
        assert!(debug_text.contains("<redacted>"));
        assert!(debug_text.contains("max_message_length: Some(524288)"));

        let store = SqliteSharedStorage::in_memory().unwrap();
        store
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER reject_nip11 BEFORE INSERT ON relay_nip11_cache
                 BEGIN SELECT RAISE(ABORT, 'wss://private-relay-secret.example'); END",
            )
            .unwrap();
        let err = store.upsert_relay_nip11(&record).unwrap_err();
        let err_text = format!("{err} {err:?}");
        assert!(!err_text.contains("private-relay-secret"), "{err_text}");
        assert!(err_text.contains("1811"), "{err_text}");
    }
}
