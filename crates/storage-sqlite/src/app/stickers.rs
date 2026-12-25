use std::collections::HashSet;

use cgka_traits::storage::{StorageError, StorageResult};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::{SqliteAppStorage, SqliteResultExt, bool_i64, u64_to_i64, usize_to_i64};

/// Historical exact-hash rows retained per pack, including the current version.
/// Older hashes beyond this stop being recorded. Current-pack rows are never
/// dropped by the cap, and exact references held by retained messages are
/// neither dropped nor refused by it: they evict unreferenced history instead.
const MAX_STICKER_ASSET_HISTORY_ROWS: i64 = 400;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSticker {
    pub shortcode: String,
    pub url: String,
    pub sha256: String,
    pub mime: String,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub alt: Option<String>,
    pub emoji: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredStickerPackVersion {
    pub event_id_hex: String,
    pub created_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredStickerPack {
    pub coordinate: String,
    pub author_pubkey_hex: String,
    pub identifier: String,
    pub version: StoredStickerPackVersion,
    pub title: String,
    pub description: Option<String>,
    pub cover: Option<StoredSticker>,
    pub stickers: Vec<StoredSticker>,
    pub license: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredInstalledStickerState {
    pub version: Option<StoredStickerPackVersion>,
    pub packs: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredStickerInstallOperation {
    pub pack_coordinate: String,
    pub installed: bool,
    pub requested_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredStickerOutboxEvent {
    pub event_id_hex: String,
    pub kind: u64,
    pub event_json: String,
    pub created_at: u64,
}

impl SqliteAppStorage {
    /// Atomically replace one addressable pack only when the incoming NIP-01
    /// replacement wins. Newer `created_at` wins; equal timestamps choose the
    /// lowest event id. Pack metadata and items change in one transaction so a
    /// reader never observes a half-replaced pack.
    pub fn replace_sticker_pack_if_newer(&self, pack: &StoredStickerPack) -> StorageResult<bool> {
        require_canonical_event_id(&pack.version)?;
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            // Immutable message refs are (coordinate, shortcode, hash). Record
            // them even when this event loses NIP-01 replacement, so an older
            // version that arrives after the current pack can still render.
            let existing = sticker_pack_version_tx(&conn, &pack.coordinate)?;
            let wins = replacement_wins(existing.as_ref(), &pack.version);
            insert_sticker_assets_tx(&conn, pack, wins)?;
            if !wins {
                return Ok(false);
            }
            let cover_json = pack
                .cover
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .map_err(|err| StorageError::Serialization(err.to_string()))?;
            conn.execute(
                "INSERT INTO app_sticker_packs (
                    coordinate, author_pubkey_hex, identifier, event_id_hex,
                    created_at, title, description, cover_json, license
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(coordinate) DO UPDATE SET
                    author_pubkey_hex = excluded.author_pubkey_hex,
                    identifier = excluded.identifier,
                    event_id_hex = excluded.event_id_hex,
                    created_at = excluded.created_at,
                    title = excluded.title,
                    description = excluded.description,
                    cover_json = excluded.cover_json,
                    license = excluded.license",
                params![
                    &pack.coordinate,
                    &pack.author_pubkey_hex,
                    &pack.identifier,
                    &pack.version.event_id_hex,
                    u64_to_i64(pack.version.created_at)?,
                    &pack.title,
                    pack.description.as_deref(),
                    cover_json.as_deref(),
                    pack.license.as_deref(),
                ],
            )
            .storage()?;
            conn.execute(
                "DELETE FROM app_stickers WHERE pack_coordinate = ?1",
                params![&pack.coordinate],
            )
            .storage()?;
            for (position, sticker) in pack.stickers.iter().enumerate() {
                conn.execute(
                    "INSERT INTO app_stickers (
                        pack_coordinate, shortcode, url, sha256, mime, width,
                        height, alt, emoji, position
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        &pack.coordinate,
                        &sticker.shortcode,
                        &sticker.url,
                        &sticker.sha256,
                        &sticker.mime,
                        sticker.width.map(i64::from),
                        sticker.height.map(i64::from),
                        sticker.alt.as_deref(),
                        sticker.emoji.as_deref(),
                        usize_to_i64(position)?,
                    ],
                )
                .storage()?;
            }
            // Trim only after app_stickers identifies the incoming winner.
            // The cover is not in app_stickers, so pass it explicitly too.
            trim_sticker_asset_history_tx(&conn, pack)?;
            Ok(true)
        })
    }

    /// Drop the oldest uninstalled discovery packs once the durable projection
    /// exceeds `limit`. Installed packs, pending install operations, current
    /// versions, and assets referenced by retained messages stay.
    pub fn prune_uninstalled_sticker_discovery(
        &self,
        limit: usize,
        keep: &str,
    ) -> StorageResult<usize> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let mut candidates = conn
                .prepare(
                    "SELECT coordinate FROM app_sticker_packs
                     ORDER BY created_at ASC, event_id_hex ASC",
                )
                .storage()?;
            let coordinates = candidates
                .query_map([], |row| row.get::<_, String>(0))
                .storage()?
                .collect::<Result<Vec<_>, _>>()
                .storage()?;
            drop(candidates);
            let excess = coordinates.len().saturating_sub(limit);
            if excess == 0 {
                return Ok(0);
            }
            // Reads the whole message history, so only once a pack must go.
            let protected = protected_sticker_coordinates_tx(&conn)?;
            let mut removed = 0;
            for coordinate in coordinates {
                if removed == excess {
                    break;
                }
                if protected.contains(&coordinate) || coordinate == keep {
                    continue;
                }
                conn.execute(
                    "DELETE FROM app_sticker_packs WHERE coordinate = ?1",
                    params![coordinate],
                )
                .storage()?;
                removed += 1;
            }
            Ok(removed)
        })
    }

    pub fn sticker_pack(&self, coordinate: &str) -> StorageResult<Option<StoredStickerPack>> {
        self.connection
            .with_deferred_read_only(|conn| sticker_pack_tx(conn, coordinate))
    }

    /// Retained relay hints, or an empty list for an unknown pack.
    pub fn sticker_pack_relays(&self, coordinate: &str) -> StorageResult<Vec<String>> {
        let json: Option<String> = self
            .lock()?
            .query_row(
                "SELECT relays_json FROM app_sticker_packs WHERE coordinate = ?1",
                params![coordinate],
                |row| row.get(0),
            )
            .optional()
            .storage()?;
        json.map(|json| {
            serde_json::from_str(&json).map_err(|err| StorageError::Serialization(err.to_string()))
        })
        .transpose()
        .map(Option::unwrap_or_default)
    }

    /// Set relay hints on an existing pack without changing its replacement version.
    pub fn set_sticker_pack_relays(
        &self,
        coordinate: &str,
        relays: &[String],
    ) -> StorageResult<()> {
        let json = serde_json::to_string(relays)
            .map_err(|err| StorageError::Serialization(err.to_string()))?;
        self.lock()?
            .execute(
                "UPDATE app_sticker_packs SET relays_json = ?2 WHERE coordinate = ?1",
                params![coordinate, json],
            )
            .storage()?;
        Ok(())
    }

    /// Return pre-shaped packs. `installed_only` filters through the committed
    /// installed-list projection with pending local operations rebased over it;
    /// search is bounded and matches only non-secret public metadata.
    pub fn sticker_packs(
        &self,
        installed_only: bool,
        search: Option<&str>,
        limit: usize,
    ) -> StorageResult<Vec<StoredStickerPack>> {
        let limit = limit.clamp(1, 200);
        let search = search
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_ascii_lowercase);
        self.connection.with_deferred_read_only(|conn| {
            if installed_only {
                let mut packs = Vec::new();
                for coordinate in desired_installed_sticker_packs_tx(conn)? {
                    let Some(pack) = sticker_pack_tx(conn, &coordinate)? else {
                        continue;
                    };
                    if search.as_ref().is_some_and(|needle| {
                        !pack.title.to_ascii_lowercase().contains(needle)
                            && !pack
                                .description
                                .as_deref()
                                .unwrap_or_default()
                                .to_ascii_lowercase()
                                .contains(needle)
                    }) {
                        continue;
                    }
                    packs.push(pack);
                    if packs.len() == limit {
                        break;
                    }
                }
                return Ok(packs);
            }
            let coordinates = match search.as_deref() {
                Some(search) => {
                    let escaped = search
                        .replace('!', "!!")
                        .replace('%', "!%")
                        .replace('_', "!_");
                    let pattern = format!("%{escaped}%");
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT coordinate FROM app_sticker_packs
                             WHERE lower(title) LIKE ?1 ESCAPE '!'
                                OR lower(COALESCE(description, '')) LIKE ?1 ESCAPE '!'
                             ORDER BY created_at DESC, event_id_hex ASC
                             LIMIT ?2",
                        )
                        .storage()?;
                    stmt.query_map(params![pattern, usize_to_i64(limit)?], |row| row.get(0))
                        .storage()?
                        .collect::<Result<Vec<String>, _>>()
                        .storage()?
                }
                None => {
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT coordinate FROM app_sticker_packs
                             ORDER BY created_at DESC, event_id_hex ASC
                             LIMIT ?1",
                        )
                        .storage()?;
                    stmt.query_map(params![usize_to_i64(limit)?], |row| row.get(0))
                        .storage()?
                        .collect::<Result<Vec<String>, _>>()
                        .storage()?
                }
            };
            coordinates
                .into_iter()
                .map(|coordinate| sticker_pack_tx(conn, &coordinate)?.ok_or(StorageError::NotFound))
                .collect()
        })
    }

    /// Resolve a historical message reference against assets retained from
    /// validated addressable-pack versions. The plaintext hash is part of the
    /// lookup: replacing a shortcode with different bytes can never silently
    /// substitute the new sticker into an old message.
    pub fn sticker_for_ref(
        &self,
        coordinate: &str,
        shortcode: &str,
        plaintext_sha256: &str,
    ) -> StorageResult<Option<StoredSticker>> {
        self.connection.with_read_only(|conn| {
            conn.query_row(
                "SELECT shortcode, url, sha256, mime, width, height, alt, emoji
                 FROM app_sticker_assets
                 WHERE pack_coordinate = ?1 AND shortcode = ?2 AND sha256 = ?3",
                params![coordinate, shortcode, plaintext_sha256],
                sticker_from_row,
            )
            .optional()
            .storage()
        })
    }

    pub fn installed_sticker_state(&self) -> StorageResult<StoredInstalledStickerState> {
        self.connection
            .with_deferred_read_only(installed_sticker_state_tx)
    }

    /// Apply a remote kind-10031 winner while preserving local pending
    /// operations. The caller can then rebase those operations over this base
    /// with [`desired_installed_sticker_packs`](Self::desired_installed_sticker_packs).
    pub fn replace_installed_sticker_packs_if_newer(
        &self,
        version: &StoredStickerPackVersion,
        packs: &[String],
    ) -> StorageResult<bool> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            replace_installed_sticker_packs_tx(&conn, version, packs)
        })
    }

    /// Queue the user's latest intent for a pack. One row per coordinate makes
    /// repeated taps idempotent while `requested_at` preserves deterministic
    /// cross-pack ordering for rebase.
    pub fn enqueue_sticker_install_operation(
        &self,
        pack_coordinate: &str,
        installed: bool,
        requested_at: u64,
    ) -> StorageResult<()> {
        self.lock()?
            .execute(
                "INSERT INTO app_sticker_install_operations (
                    pack_coordinate, installed, requested_at
                 ) VALUES (?1, ?2, ?3)
                 ON CONFLICT(pack_coordinate) DO UPDATE SET
                    installed = excluded.installed,
                    requested_at = excluded.requested_at",
                params![
                    pack_coordinate,
                    bool_i64(installed),
                    u64_to_i64(requested_at)?
                ],
            )
            .storage()?;
        Ok(())
    }

    pub fn sticker_install_operations(&self) -> StorageResult<Vec<StoredStickerInstallOperation>> {
        let conn = self.lock()?;
        sticker_install_operations_tx(&conn)
    }

    /// Resolve a cross-device cap race by dropping the oldest pending local
    /// installs that add packs outside the refreshed remote base. Uninstalls
    /// and re-installs of base packs do not increase cardinality and are kept.
    pub fn trim_sticker_install_operations_to_capacity(
        &self,
        max_packs: usize,
    ) -> StorageResult<Vec<String>> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let base = installed_sticker_state_tx(&conn)?
                .packs
                .into_iter()
                .collect::<HashSet<_>>();
            let mut excess = desired_installed_sticker_packs_tx(&conn)?
                .len()
                .saturating_sub(max_packs);
            if excess == 0 {
                return Ok(Vec::new());
            }
            let mut dropped = Vec::with_capacity(excess);
            for operation in sticker_install_operations_tx(&conn)? {
                if excess == 0 {
                    break;
                }
                if !operation.installed || base.contains(&operation.pack_coordinate) {
                    continue;
                }
                conn.execute(
                    "DELETE FROM app_sticker_install_operations WHERE pack_coordinate = ?1",
                    params![&operation.pack_coordinate],
                )
                .storage()?;
                dropped.push(operation.pack_coordinate);
                excess -= 1;
            }
            if excess != 0 {
                return Err(StorageError::Backend(
                    "installed sticker base exceeds capacity".to_owned(),
                ));
            }
            Ok(dropped)
        })
    }

    pub fn desired_installed_sticker_packs(&self) -> StorageResult<Vec<String>> {
        let conn = self.lock()?;
        desired_installed_sticker_packs_tx(&conn)
    }

    /// Commit a successfully published installed-list event and clear the local
    /// operations it represents in the same SQL transaction.
    pub fn commit_installed_sticker_publication(
        &self,
        version: &StoredStickerPackVersion,
        packs: &[String],
    ) -> StorageResult<bool> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let replaced = replace_installed_sticker_packs_tx(&conn, version, packs)?;
            if replaced {
                // Clear only the intent this list carries: an install whose
                // pack it contains, or an uninstall whose pack it omits. Any
                // other operation stays pending for the next publication.
                let committed = packs.iter().collect::<HashSet<_>>();
                for operation in sticker_install_operations_tx(&conn)? {
                    if operation.installed == committed.contains(&operation.pack_coordinate) {
                        conn.execute(
                            "DELETE FROM app_sticker_install_operations
                             WHERE pack_coordinate = ?1",
                            params![&operation.pack_coordinate],
                        )
                        .storage()?;
                    }
                }
            }
            Ok(replaced)
        })
    }

    pub fn put_sticker_outbox_event(&self, event: &StoredStickerOutboxEvent) -> StorageResult<()> {
        self.lock()?
            .execute(
                "INSERT INTO app_sticker_outbox_events (
                    event_id_hex, kind, event_json, created_at
                 ) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(event_id_hex) DO UPDATE SET
                    kind = excluded.kind,
                    event_json = excluded.event_json,
                    created_at = excluded.created_at",
                params![
                    &event.event_id_hex,
                    u64_to_i64(event.kind)?,
                    &event.event_json,
                    u64_to_i64(event.created_at)?
                ],
            )
            .storage()?;
        Ok(())
    }

    pub fn sticker_outbox_events(&self) -> StorageResult<Vec<StoredStickerOutboxEvent>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT event_id_hex, kind, event_json, created_at
                 FROM app_sticker_outbox_events
                 ORDER BY created_at ASC, event_id_hex ASC",
            )
            .storage()?;
        stmt.query_map([], |row| {
            Ok(StoredStickerOutboxEvent {
                event_id_hex: row.get(0)?,
                kind: nonnegative_u64(row.get(1)?, 1)?,
                event_json: row.get(2)?,
                created_at: nonnegative_u64(row.get(3)?, 3)?,
            })
        })
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()
    }

    pub fn clear_sticker_outbox_event(&self, event_id_hex: &str) -> StorageResult<()> {
        self.lock()?
            .execute(
                "DELETE FROM app_sticker_outbox_events WHERE event_id_hex = ?1",
                params![event_id_hex],
            )
            .storage()?;
        Ok(())
    }
}

fn insert_sticker_assets_tx(
    conn: &Connection,
    pack: &StoredStickerPack,
    pack_wins_replacement: bool,
) -> StorageResult<()> {
    // Historical assets must not become the current pack version. A losing
    // event still needs a parent row for the foreign key, so create one only
    // when absent and leave an existing version untouched.
    conn.execute(
        "INSERT INTO app_sticker_packs (
            coordinate, author_pubkey_hex, identifier, event_id_hex,
            created_at, title, description, cover_json, license
         ) VALUES (?1, ?2, ?3, '', 0, ?4, NULL, NULL, NULL)
         ON CONFLICT(coordinate) DO NOTHING",
        params![
            &pack.coordinate,
            &pack.author_pubkey_hex,
            &pack.identifier,
            &pack.title,
        ],
    )
    .storage()?;
    // A cover sharing an exact key must not override the selectable sticker.
    let cover = pack.cover.as_ref().filter(|cover| {
        !pack
            .stickers
            .iter()
            .any(|sticker| sticker.shortcode == cover.shortcode && sticker.sha256 == cover.sha256)
    });
    // A losing event is only worth recording for the exact references that
    // retained messages still need. Those stay insertable at the cap: they are
    // bounded by the retained messages themselves, and the trim path already
    // keeps them past the cap. Make room by evicting unreferenced history that
    // is neither current nor the current cover, never by refusing the row.
    // Finding those references reads the whole message history, so do it only
    // once an asset is missing at the cap; an unchanged pack never gets there.
    let mut retained_and_protected = None;
    for sticker in pack.stickers.iter().chain(cover) {
        // History is exact-hash lookup, not an unbounded archive. Always record
        // the incoming pack's own assets. Refuse only an older hash once this
        // pack already holds the cap, so a losing event cannot grow the table.
        if !pack_wins_replacement {
            let key = (sticker.shortcode.clone(), sticker.sha256.clone());
            if sticker_asset_exists_tx(conn, &pack.coordinate, &key)? {
                continue;
            }
            let historical = sticker_asset_history_count_tx(conn, &pack.coordinate)?;
            if historical >= MAX_STICKER_ASSET_HISTORY_ROWS {
                let (retained, protected) = match &mut retained_and_protected {
                    Some(sets) => sets,
                    unread => {
                        let retained = retained_sticker_asset_refs_tx(conn, &pack.coordinate)?;
                        let mut protected = retained.clone();
                        protected.extend(current_sticker_cover_ref_tx(conn, &pack.coordinate)?);
                        unread.insert((retained, protected))
                    }
                };
                if !retained.contains(&key) {
                    continue;
                }
                evict_sticker_asset_history_tx(conn, &pack.coordinate, 1, protected)?;
            }
        }
        conn.execute(
            "INSERT INTO app_sticker_assets (
                pack_coordinate, shortcode, url, sha256, mime, width,
                height, alt, emoji
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(pack_coordinate, shortcode, sha256) DO UPDATE SET
                url = excluded.url,
                mime = excluded.mime,
                width = excluded.width,
                height = excluded.height,
                alt = excluded.alt,
                emoji = excluded.emoji
             WHERE ?10",
            params![
                &pack.coordinate,
                &sticker.shortcode,
                &sticker.url,
                &sticker.sha256,
                &sticker.mime,
                sticker.width.map(i64::from),
                sticker.height.map(i64::from),
                sticker.alt.as_deref(),
                sticker.emoji.as_deref(),
                bool_i64(pack_wins_replacement),
            ],
        )
        .storage()?;
    }
    Ok(())
}

fn trim_sticker_asset_history_tx(
    conn: &Connection,
    current_pack: &StoredStickerPack,
) -> StorageResult<()> {
    let coordinate = &current_pack.coordinate;
    let count = sticker_asset_history_count_tx(conn, coordinate)?;
    let excess = count - MAX_STICKER_ASSET_HISTORY_ROWS;
    if excess <= 0 {
        return Ok(());
    }
    let mut protected = retained_sticker_asset_refs_tx(conn, coordinate)?;
    if let Some(cover) = &current_pack.cover {
        protected.insert((cover.shortcode.clone(), cover.sha256.clone()));
    }
    evict_sticker_asset_history_tx(conn, coordinate, excess, &protected)?;
    Ok(())
}

fn sticker_asset_history_count_tx(conn: &Connection, coordinate: &str) -> StorageResult<i64> {
    conn.query_row(
        "SELECT COUNT(*) FROM app_sticker_assets WHERE pack_coordinate = ?1",
        params![coordinate],
        |row| row.get::<_, i64>(0),
    )
    .storage()
}

fn sticker_asset_exists_tx(
    conn: &Connection,
    coordinate: &str,
    (shortcode, sha256): &(String, String),
) -> StorageResult<bool> {
    conn.query_row(
        "SELECT 1 FROM app_sticker_assets
         WHERE pack_coordinate = ?1 AND shortcode = ?2 AND sha256 = ?3",
        params![coordinate, shortcode, sha256],
        |_| Ok(()),
    )
    .optional()
    .storage()
    .map(|row| row.is_some())
}

/// The current pack's cover is not in `app_stickers`, so eviction must learn
/// it from the stored pack row to keep the current version fully resolvable.
fn current_sticker_cover_ref_tx(
    conn: &Connection,
    coordinate: &str,
) -> StorageResult<Option<(String, String)>> {
    let cover_json = conn
        .query_row(
            "SELECT cover_json FROM app_sticker_packs WHERE coordinate = ?1",
            params![coordinate],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()
        .storage()?
        .flatten();
    Ok(cover_json
        .and_then(|json| serde_json::from_str::<StoredSticker>(&json).ok())
        .map(|cover| (cover.shortcode, cover.sha256)))
}

/// Delete up to `excess` oldest history rows that are neither part of the
/// current pack nor in `protected`. Returns how many rows were removed; fewer
/// than `excess` means every remaining row is still needed.
fn evict_sticker_asset_history_tx(
    conn: &Connection,
    coordinate: &str,
    excess: i64,
    protected: &HashSet<(String, String)>,
) -> StorageResult<i64> {
    let mut statement = conn
        .prepare(
            "SELECT rowid, shortcode, sha256 FROM app_sticker_assets
             WHERE pack_coordinate = ?1
               AND NOT EXISTS (
                   SELECT 1 FROM app_stickers AS current
                   WHERE current.pack_coordinate = app_sticker_assets.pack_coordinate
                     AND current.shortcode = app_sticker_assets.shortcode
                     AND current.sha256 = app_sticker_assets.sha256
               )
             ORDER BY rowid ASC",
        )
        .storage()?;
    let candidates = statement
        .query_map(params![coordinate], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()?;
    drop(statement);
    let mut removed = 0;
    for (rowid, shortcode, sha256) in candidates {
        if removed == excess {
            break;
        }
        if protected.contains(&(shortcode, sha256)) {
            continue;
        }
        conn.execute(
            "DELETE FROM app_sticker_assets WHERE rowid = ?1",
            params![rowid],
        )
        .storage()?;
        removed += 1;
    }
    Ok(removed)
}

fn retained_sticker_asset_refs_tx(
    conn: &Connection,
    coordinate: &str,
) -> StorageResult<HashSet<(String, String)>> {
    let mut referenced = conn
        .prepare(
            r#"SELECT tags_json FROM message_timeline
             WHERE kind = 9 AND deleted = 0 AND tags_json LIKE '%"sticker"%'"#,
        )
        .storage()?;
    let mut refs = HashSet::new();
    for tags_json in referenced
        .query_map([], |row| row.get::<_, String>(0))
        .storage()?
    {
        let tags =
            serde_json::from_str::<Vec<Vec<String>>>(&tags_json.storage()?).unwrap_or_default();
        for tag in tags {
            if tag.first().is_some_and(|name| name == "sticker")
                && tag.get(1).is_some_and(|pack| pack == coordinate)
                && let (Some(shortcode), Some(sha256)) = (tag.get(2), tag.get(3))
            {
                refs.insert((shortcode.clone(), sha256.clone()));
            }
        }
    }
    Ok(refs)
}

fn protected_sticker_coordinates_tx(conn: &Connection) -> StorageResult<HashSet<String>> {
    let mut protected = desired_installed_sticker_packs_tx(conn)?
        .into_iter()
        .collect::<HashSet<_>>();
    let mut operations = conn
        .prepare("SELECT pack_coordinate FROM app_sticker_install_operations")
        .storage()?;
    for coordinate in operations
        .query_map([], |row| row.get::<_, String>(0))
        .storage()?
    {
        protected.insert(coordinate.storage()?);
    }
    drop(operations);
    let mut referenced = conn
        .prepare(
            r#"SELECT tags_json FROM message_timeline
             WHERE kind = 9 AND deleted = 0 AND tags_json LIKE '%"sticker"%'"#,
        )
        .storage()?;
    for tags_json in referenced
        .query_map([], |row| row.get::<_, String>(0))
        .storage()?
    {
        let tags_json = tags_json.storage()?;
        let tags = serde_json::from_str::<Vec<Vec<String>>>(&tags_json).unwrap_or_default();
        for tag in tags {
            if tag.first().is_some_and(|name| name == "sticker")
                && let Some(coordinate) = tag.get(1)
            {
                protected.insert(coordinate.clone());
            }
        }
    }
    Ok(protected)
}

/// Replacement ordering needs a real NIP-01 event id. The empty id marks a
/// placeholder parent row and reads as "no stored version", so a version
/// carrying it could win a tie and then disable ordering for every later
/// event. Reject it, and any non-canonical id, before writing.
fn require_canonical_event_id(version: &StoredStickerPackVersion) -> StorageResult<()> {
    let id = version.event_id_hex.as_bytes();
    if id.len() == 64
        && id
            .iter()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        Ok(())
    } else {
        Err(StorageError::Backend(
            "sticker event id must be 64 lowercase hex characters".to_owned(),
        ))
    }
}

fn replacement_wins(
    existing: Option<&StoredStickerPackVersion>,
    incoming: &StoredStickerPackVersion,
) -> bool {
    match existing {
        None => true,
        Some(existing) if incoming.created_at != existing.created_at => {
            incoming.created_at > existing.created_at
        }
        Some(existing) => incoming.event_id_hex < existing.event_id_hex,
    }
}

fn sticker_pack_version_tx(
    conn: &Connection,
    coordinate: &str,
) -> StorageResult<Option<StoredStickerPackVersion>> {
    conn.query_row(
        "SELECT event_id_hex, created_at FROM app_sticker_packs
         WHERE coordinate = ?1 AND event_id_hex != ''",
        params![coordinate],
        |row| {
            Ok(StoredStickerPackVersion {
                event_id_hex: row.get(0)?,
                created_at: nonnegative_u64(row.get(1)?, 1)?,
            })
        },
    )
    .optional()
    .storage()
}

fn sticker_pack_tx(
    conn: &Connection,
    coordinate: &str,
) -> StorageResult<Option<StoredStickerPack>> {
    let row = conn
        .query_row(
            "SELECT coordinate, author_pubkey_hex, identifier, event_id_hex,
                    created_at, title, description, cover_json, license
             FROM app_sticker_packs WHERE coordinate = ?1",
            params![coordinate],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    nonnegative_u64(row.get(4)?, 4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, Option<String>>(6)?,
                    row.get::<_, Option<String>>(7)?,
                    row.get::<_, Option<String>>(8)?,
                ))
            },
        )
        .optional()
        .storage()?;
    let Some((
        coordinate,
        author_pubkey_hex,
        identifier,
        event_id_hex,
        created_at,
        title,
        description,
        cover_json,
        license,
    )) = row
    else {
        return Ok(None);
    };
    let cover = cover_json
        .map(|json| serde_json::from_str(&json))
        .transpose()
        .map_err(|err| StorageError::Serialization(err.to_string()))?;
    let mut stmt = conn
        .prepare_cached(
            "SELECT shortcode, url, sha256, mime, width, height, alt, emoji
             FROM app_stickers WHERE pack_coordinate = ?1
             ORDER BY position ASC, shortcode ASC",
        )
        .storage()?;
    let stickers = stmt
        .query_map(params![&coordinate], sticker_from_row)
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()?;
    Ok(Some(StoredStickerPack {
        coordinate,
        author_pubkey_hex,
        identifier,
        version: StoredStickerPackVersion {
            event_id_hex,
            created_at,
        },
        title,
        description,
        cover,
        stickers,
        license,
    }))
}

fn sticker_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredSticker> {
    Ok(StoredSticker {
        shortcode: row.get(0)?,
        url: row.get(1)?,
        sha256: row.get(2)?,
        mime: row.get(3)?,
        width: optional_u32(row.get(4)?, 4)?,
        height: optional_u32(row.get(5)?, 5)?,
        alt: row.get(6)?,
        emoji: row.get(7)?,
    })
}

fn installed_sticker_state_tx(conn: &Connection) -> StorageResult<StoredInstalledStickerState> {
    let version = conn
        .query_row(
            "SELECT source_event_id_hex, created_at
             FROM app_sticker_install_state WHERE singleton = 1",
            [],
            |row| {
                Ok(StoredStickerPackVersion {
                    event_id_hex: row.get(0)?,
                    created_at: nonnegative_u64(row.get(1)?, 1)?,
                })
            },
        )
        .optional()
        .storage()?;
    let mut stmt = conn
        .prepare_cached(
            "SELECT pack_coordinate FROM app_installed_sticker_packs
             ORDER BY position ASC, pack_coordinate ASC",
        )
        .storage()?;
    let packs = stmt
        .query_map([], |row| row.get(0))
        .storage()?
        .collect::<Result<Vec<String>, _>>()
        .storage()?;
    Ok(StoredInstalledStickerState { version, packs })
}

fn desired_installed_sticker_packs_tx(conn: &Connection) -> StorageResult<Vec<String>> {
    let mut packs = installed_sticker_state_tx(conn)?.packs;
    for operation in sticker_install_operations_tx(conn)? {
        packs.retain(|coordinate| coordinate != &operation.pack_coordinate);
        if operation.installed {
            packs.push(operation.pack_coordinate);
        }
    }
    Ok(deduplicated(packs))
}

fn replace_installed_sticker_packs_tx(
    conn: &Connection,
    version: &StoredStickerPackVersion,
    packs: &[String],
) -> StorageResult<bool> {
    require_canonical_event_id(version)?;
    let existing = installed_sticker_state_tx(conn)?.version;
    if !replacement_wins(existing.as_ref(), version) {
        return Ok(false);
    }
    conn.execute(
        "INSERT INTO app_sticker_install_state (
            singleton, source_event_id_hex, created_at
         ) VALUES (1, ?1, ?2)
         ON CONFLICT(singleton) DO UPDATE SET
            source_event_id_hex = excluded.source_event_id_hex,
            created_at = excluded.created_at",
        params![&version.event_id_hex, u64_to_i64(version.created_at)?],
    )
    .storage()?;
    conn.execute("DELETE FROM app_installed_sticker_packs", [])
        .storage()?;
    for (position, coordinate) in deduplicated(packs.to_vec()).iter().enumerate() {
        conn.execute(
            "INSERT INTO app_installed_sticker_packs (pack_coordinate, position)
             VALUES (?1, ?2)",
            params![coordinate, usize_to_i64(position)?],
        )
        .storage()?;
    }
    Ok(true)
}

fn sticker_install_operations_tx(
    conn: &Connection,
) -> StorageResult<Vec<StoredStickerInstallOperation>> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT pack_coordinate, installed, requested_at
             FROM app_sticker_install_operations
             ORDER BY requested_at ASC, pack_coordinate ASC",
        )
        .storage()?;
    stmt.query_map([], |row| {
        Ok(StoredStickerInstallOperation {
            pack_coordinate: row.get(0)?,
            installed: row.get::<_, i64>(1)? != 0,
            requested_at: nonnegative_u64(row.get(2)?, 2)?,
        })
    })
    .storage()?
    .collect::<Result<Vec<_>, _>>()
    .storage()
}

fn deduplicated(values: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    values
        .into_iter()
        .filter(|value| seen.insert(value.clone()))
        .collect()
}

fn nonnegative_u64(value: i64, column: usize) -> rusqlite::Result<u64> {
    value
        .try_into()
        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(column, value))
}

fn optional_u32(value: Option<i64>, column: usize) -> rusqlite::Result<Option<u32>> {
    value
        .map(|value| {
            value
                .try_into()
                .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(column, value))
        })
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqliteAccountStorage;

    fn version(id: &str, created_at: u64) -> StoredStickerPackVersion {
        StoredStickerPackVersion {
            event_id_hex: id.repeat(32),
            created_at,
        }
    }

    fn enqueue(store: &SqliteAppStorage, coordinate: &str, installed: bool, at: u64) {
        store
            .enqueue_sticker_install_operation(coordinate, installed, at)
            .unwrap();
    }

    fn asset_for(
        store: &SqliteAppStorage,
        coordinate: &str,
        shortcode: &str,
        hash: &str,
    ) -> Option<StoredSticker> {
        store.sticker_for_ref(coordinate, shortcode, hash).unwrap()
    }

    fn history_rows(store: &SqliteAppStorage, coordinate: &str) -> i64 {
        store
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM app_sticker_assets WHERE pack_coordinate = ?1",
                rusqlite::params![coordinate],
                |row| row.get(0),
            )
            .unwrap()
    }

    fn sticker(shortcode: &str, hash: &str) -> StoredSticker {
        StoredSticker {
            shortcode: shortcode.to_owned(),
            url: format!("https://example.com/{hash}.webp"),
            sha256: hash.to_owned(),
            mime: "image/webp".to_owned(),
            width: Some(512),
            height: Some(512),
            alt: Some(format!("{shortcode} sticker")),
            emoji: Some("🙂".to_owned()),
        }
    }

    fn pack(event_id: &str, created_at: u64, hash: &str) -> StoredStickerPack {
        StoredStickerPack {
            coordinate: format!("30031:{}:cats", "aa".repeat(32)),
            author_pubkey_hex: "aa".repeat(32),
            identifier: "cats".to_owned(),
            version: StoredStickerPackVersion {
                event_id_hex: event_id.to_owned(),
                created_at,
            },
            title: "Cats".to_owned(),
            description: Some("Cat stickers".to_owned()),
            cover: Some(sticker("cover", hash)),
            stickers: vec![sticker("wave", hash)],
            license: Some("CC0".to_owned()),
        }
    }

    #[test]
    fn relay_hints_keep_replacement() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let original = pack(&"cc".repeat(32), 10, &"aa".repeat(32));
        assert!(
            store
                .sticker_pack_relays(&original.coordinate)
                .unwrap()
                .is_empty()
        );
        store
            .set_sticker_pack_relays(&original.coordinate, &["wss://missing.example/".to_owned()])
            .unwrap();
        assert_eq!(store.sticker_pack(&original.coordinate).unwrap(), None);
        assert!(store.replace_sticker_pack_if_newer(&original).unwrap());
        assert!(
            store
                .sticker_pack_relays(&original.coordinate)
                .unwrap()
                .is_empty()
        );

        let relays = vec![
            "wss://one.example/".to_owned(),
            "wss://two.example/".to_owned(),
        ];
        store
            .set_sticker_pack_relays(&original.coordinate, &relays)
            .unwrap();
        assert_eq!(
            store.sticker_pack(&original.coordinate).unwrap(),
            Some(original.clone())
        );
        assert_eq!(
            store.sticker_pack_relays(&original.coordinate).unwrap(),
            relays
        );

        let losing = pack(&"dd".repeat(32), 10, &"bb".repeat(32));
        assert!(!store.replace_sticker_pack_if_newer(&losing).unwrap());
        assert_eq!(
            store.sticker_pack(&original.coordinate).unwrap(),
            Some(original)
        );
        let winner = pack(&"bb".repeat(32), 10, &"bb".repeat(32));
        assert!(store.replace_sticker_pack_if_newer(&winner).unwrap());
        assert_eq!(
            store.sticker_pack(&winner.coordinate).unwrap(),
            Some(winner.clone())
        );
        assert_eq!(
            store.sticker_pack_relays(&winner.coordinate).unwrap(),
            relays
        );
        store
            .set_sticker_pack_relays(&winner.coordinate, &[])
            .unwrap();
        assert!(
            store
                .sticker_pack_relays(&winner.coordinate)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store.sticker_pack(&winner.coordinate).unwrap(),
            Some(winner)
        );
    }

    #[test]
    fn pack_can_reuse_one_image_across_multiple_shortcodes() {
        // A pack where two different shortcodes reference the same sha256
        // (same image) must be ingestible. A UNIQUE constraint on
        // (pack_coordinate, sha256) would reject this.
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let shared_hash = "ab".repeat(32);
        let mut pack = pack(&"cc".repeat(32), 10, &shared_hash);
        pack.stickers = vec![
            sticker("wave", &shared_hash),
            sticker("dance", &shared_hash),
        ];

        assert!(
            store.replace_sticker_pack_if_newer(&pack).unwrap(),
            "pack with reused image hash must store successfully"
        );

        assert!(asset_for(&store, &pack.coordinate, "wave", &shared_hash).is_some());
        assert!(asset_for(&store, &pack.coordinate, "dance", &shared_hash).is_some());
    }

    #[test]
    fn uninstalled_discovery_is_pruned_without_dropping_protected_packs() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let installed = pack(&"11".repeat(32), 1, &"aa".repeat(32));
        assert!(store.replace_sticker_pack_if_newer(&installed).unwrap());
        enqueue(&store, &installed.coordinate, true, 1);
        for index in 2..6 {
            let mut extra = pack(
                &format!("{index:02x}").repeat(32),
                index,
                &format!("{index:02x}").repeat(32),
            );
            extra.coordinate = format!("30031:{}:pack-{index}", "bb".repeat(32));
            extra.identifier = format!("pack-{index}");
            assert!(store.replace_sticker_pack_if_newer(&extra).unwrap());
        }
        // The oldest uninstalled pack is protected only by a retained message;
        // the next one's only reference was deleted, which releases it.
        let referenced = format!("30031:{}:pack-2", "bb".repeat(32));
        let withdrawn = format!("30031:{}:pack-3", "bb".repeat(32));
        record_sticker_message(&store, "kept", &referenced, &"aa".repeat(32), false);
        record_sticker_message(&store, "gone", &withdrawn, &"aa".repeat(32), true);

        let removed = store.prune_uninstalled_sticker_discovery(2, "").unwrap();
        assert_eq!(removed, 3);
        assert!(store.sticker_pack(&installed.coordinate).unwrap().is_some());
        assert!(
            store.sticker_pack(&referenced).unwrap().is_some(),
            "a pack a retained message references must survive prune"
        );
        assert!(store.sticker_pack(&withdrawn).unwrap().is_none());
        assert_eq!(store.sticker_packs(false, None, 20).unwrap().len(), 2);
    }

    fn record_sticker_message(
        store: &SqliteAppStorage,
        message_id: &str,
        coordinate: &str,
        hash: &str,
        deleted: bool,
    ) {
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO message_timeline (
                    group_id_hex, message_id_hex, direction, sender, plaintext, kind,
                    tags_json, timeline_at, received_at, reactions_json, deleted
                 ) VALUES ('group', ?1, 'received', 'alice', '', 9, ?2, 1, 1, '{}', ?3)",
                rusqlite::params![
                    message_id,
                    serde_json::to_string(&[["sticker", coordinate, "wave", hash]]).unwrap(),
                    i64::from(deleted),
                ],
            )
            .unwrap();
    }

    /// An empty id is the placeholder-parent sentinel; accepting it as a real
    /// version would win a timestamp tie and then read as "no version", letting
    /// any later event replace the pack.
    #[test]
    fn non_canonical_event_ids_never_become_the_current_version() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let current = pack(&"cc".repeat(32), 10, &"11".repeat(32));
        assert!(store.replace_sticker_pack_if_newer(&current).unwrap());
        let refused = |result: StorageResult<bool>| {
            matches!(result, Err(StorageError::Backend(message))
                if message == "sticker event id must be 64 lowercase hex characters")
        };
        for bad in ["", "CC", &"CC".repeat(32), &"zz".repeat(32)] {
            assert!(
                refused(store.replace_sticker_pack_if_newer(&pack(bad, 10, &"22".repeat(32)))),
                "pack event id {bad:?} must be rejected"
            );
        }
        let stored = store.sticker_pack(&current.coordinate).unwrap().unwrap();
        assert_eq!(stored.version, current.version);
        let older = pack(&"00".repeat(32), 9, &"33".repeat(32));
        assert!(
            !store.replace_sticker_pack_if_newer(&older).unwrap(),
            "ordering still holds after the rejected writes"
        );

        let list = StoredStickerPackVersion {
            event_id_hex: "cc".repeat(32),
            created_at: 10,
        };
        assert!(
            store
                .replace_installed_sticker_packs_if_newer(&list, &["pack-a".to_owned()])
                .unwrap()
        );
        let empty = StoredStickerPackVersion {
            event_id_hex: String::new(),
            created_at: 10,
        };
        assert!(refused(
            store.replace_installed_sticker_packs_if_newer(&empty, &[])
        ));
        assert!(refused(
            store.commit_installed_sticker_publication(&empty, &[])
        ));
        let state = store.installed_sticker_state().unwrap();
        assert_eq!(state.version, Some(list));
        assert_eq!(state.packs, vec!["pack-a".to_owned()]);
    }

    #[test]
    fn pack_replacement_is_atomic_and_nip01_ordered() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let hash_a = "11".repeat(32);
        let hash_b = "22".repeat(32);
        let first = pack(&"bb".repeat(32), 10, &hash_a);
        assert!(store.replace_sticker_pack_if_newer(&first).unwrap());

        let older = pack(&"00".repeat(32), 9, &hash_b);
        assert!(!store.replace_sticker_pack_if_newer(&older).unwrap());
        assert!(asset_for(&store, &first.coordinate, "wave", &hash_a).is_some());
        assert!(
            asset_for(&store, &first.coordinate, "wave", &hash_b).is_some(),
            "a losing historical version must still resolve its exact asset"
        );
        let current = store.sticker_pack(&first.coordinate).unwrap().unwrap();
        assert_eq!(current.version.event_id_hex, first.version.event_id_hex);
        assert_eq!(current.stickers[0].sha256, hash_a);

        let tie_winner = pack(&"aa".repeat(32), 10, &hash_b);
        assert!(store.replace_sticker_pack_if_newer(&tie_winner).unwrap());
        assert_eq!(
            asset_for(&store, &first.coordinate, "wave", &hash_a)
                .unwrap()
                .sha256,
            hash_a
        );
        assert!(asset_for(&store, &first.coordinate, "wave", &hash_b).is_some());

        // A winner that fails while rewriting the pack's items leaves the
        // stored pack and its assets exactly as they were.
        store
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TEMP TRIGGER fail_sticker_items BEFORE INSERT ON app_stickers
                 BEGIN SELECT RAISE(ABORT, 'injected'); END;",
            )
            .unwrap();
        let hash_c = "33".repeat(32);
        assert!(matches!(
            store.replace_sticker_pack_if_newer(&pack(&"cc".repeat(32), 11, &hash_c)),
            Err(StorageError::Backend(message)) if message == "injected"
        ));
        assert_eq!(
            store.sticker_pack(&first.coordinate).unwrap().unwrap(),
            tie_winner
        );
        for shortcode in ["wave", "cover"] {
            assert!(
                asset_for(&store, &first.coordinate, shortcode, &hash_c).is_none(),
                "the failed winner's {shortcode} asset must roll back"
            );
        }
    }

    #[test]
    fn winning_pack_refreshes_assets() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let hash_a = "11".repeat(32);
        let hash_b = "22".repeat(32);
        let first = pack(&"bb".repeat(32), 10, &hash_a);
        assert!(store.replace_sticker_pack_if_newer(&first).unwrap());

        let mut moved = pack(&"aa".repeat(32), 10, &hash_a);
        moved.stickers[0].url = "https://example.com/moved.png".to_owned();
        moved.stickers[0].mime = "image/png".to_owned();
        moved.stickers[0].width = Some(256);
        moved.stickers[0].height = Some(128);
        moved.stickers[0].alt = None;
        moved.stickers[0].emoji = None;
        assert!(store.replace_sticker_pack_if_newer(&moved).unwrap());
        assert_eq!(
            asset_for(&store, &first.coordinate, "wave", &hash_a).unwrap(),
            moved.stickers[0]
        );
        assert_eq!(
            store.sticker_pack(&first.coordinate).unwrap().unwrap(),
            moved
        );

        let older = pack(&"00".repeat(32), 9, &hash_a);
        for losing in [&first, &older] {
            assert!(!store.replace_sticker_pack_if_newer(losing).unwrap());
            assert_eq!(
                asset_for(&store, &first.coordinate, "wave", &hash_a).unwrap(),
                moved.stickers[0]
            );
            assert_eq!(
                store.sticker_pack(&first.coordinate).unwrap().unwrap(),
                moved
            );
        }

        let changed = pack(&"cc".repeat(32), 11, &hash_b);
        assert!(store.replace_sticker_pack_if_newer(&changed).unwrap());
        assert!(!store.replace_sticker_pack_if_newer(&older).unwrap());
        assert_eq!(
            asset_for(&store, &first.coordinate, "wave", &hash_a).unwrap(),
            moved.stickers[0]
        );
        assert_eq!(
            asset_for(&store, &first.coordinate, "wave", &hash_b).unwrap(),
            changed.stickers[0]
        );
        assert_eq!(
            store.sticker_pack(&first.coordinate).unwrap().unwrap(),
            changed
        );
    }

    #[test]
    fn sticker_beats_matching_cover() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let hash = "11".repeat(32);
        let mut first = pack(&"bb".repeat(32), 10, &hash);
        first.stickers[0].shortcode = "cover".to_owned();
        assert!(store.replace_sticker_pack_if_newer(&first).unwrap());

        let mut moved = first.clone();
        moved.version.created_at = 11;
        moved.version.event_id_hex = "cc".repeat(32);
        moved.stickers[0].url = "https://example.com/moved.webp".to_owned();
        assert!(store.replace_sticker_pack_if_newer(&moved).unwrap());
        assert_eq!(
            asset_for(&store, &first.coordinate, "cover", &hash).unwrap(),
            moved.stickers[0]
        );
        assert!(!store.replace_sticker_pack_if_newer(&first).unwrap());
        assert_eq!(
            asset_for(&store, &first.coordinate, "cover", &hash).unwrap(),
            moved.stickers[0]
        );
    }

    #[test]
    fn history_trim_preserves_every_asset_of_a_large_winning_pack() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let coordinate = pack(&"11".repeat(32), 1, &"01".repeat(32)).coordinate;
        let large_pack = |event_byte: &str, created_at: u64, hash_offset: u64| {
            let mut value = pack(
                &event_byte.repeat(32),
                created_at,
                &format!("{hash_offset:064x}"),
            );
            value.coordinate = coordinate.clone();
            value.cover = Some(sticker("cover", &format!("{:064x}", hash_offset + 200)));
            value.stickers = (0_u64..200)
                .map(|index| {
                    sticker(
                        &format!("sticker_{index}"),
                        &format!("{:064x}", hash_offset + index),
                    )
                })
                .collect();
            value
        };
        let first = large_pack("11", 1, 1);
        assert!(store.replace_sticker_pack_if_newer(&first).unwrap());
        let winner = large_pack("22", 2, 1_000);
        assert!(store.replace_sticker_pack_if_newer(&winner).unwrap());

        for asset in winner.stickers.iter().chain(winner.cover.iter()) {
            assert!(
                asset_for(&store, &coordinate, &asset.shortcode, &asset.sha256).is_some(),
                "winning asset {} was evicted while trimming",
                asset.shortcode
            );
        }
    }

    #[test]
    fn installed_only_listing_reflects_pending_local_operations() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let stored_pack = pack(&"bb".repeat(32), 10, &"11".repeat(32));
        store.replace_sticker_pack_if_newer(&stored_pack).unwrap();

        enqueue(&store, &stored_pack.coordinate, true, 11);
        assert_eq!(
            store
                .sticker_packs(true, None, 100)
                .unwrap()
                .into_iter()
                .map(|pack| pack.coordinate)
                .collect::<Vec<_>>(),
            vec![stored_pack.coordinate.clone()]
        );

        enqueue(&store, &stored_pack.coordinate, false, 12);
        assert!(store.sticker_packs(true, None, 100).unwrap().is_empty());
    }

    #[test]
    fn sticker_pack_search_treats_like_metacharacters_literally() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let mut literal = pack(&"bb".repeat(32), 10, &"11".repeat(32));
        literal.identifier = "literal".to_owned();
        literal.coordinate = format!("30031:{}:literal", literal.author_pubkey_hex);
        literal.title = "100% cat_pack!".to_owned();
        let mut wildcard_only = pack(&"cc".repeat(32), 11, &"22".repeat(32));
        wildcard_only.identifier = "wildcard".to_owned();
        wildcard_only.coordinate = format!("30031:{}:wildcard", wildcard_only.author_pubkey_hex);
        wildcard_only.title = "100X cat-packX".to_owned();
        store.replace_sticker_pack_if_newer(&literal).unwrap();
        store.replace_sticker_pack_if_newer(&wildcard_only).unwrap();

        for needle in ["%", "_", "!"] {
            assert_eq!(
                store
                    .sticker_packs(false, Some(needle), 100)
                    .unwrap()
                    .into_iter()
                    .map(|pack| pack.coordinate)
                    .collect::<Vec<_>>(),
                vec![literal.coordinate.clone()]
            );
        }
    }

    #[test]
    fn stale_outbox_commit_cannot_clear_operations_rebased_over_newer_remote() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let base = version("cc", 5);
        store
            .replace_installed_sticker_packs_if_newer(&base, &["pack-a".to_owned()])
            .unwrap();
        enqueue(&store, "pack-b", true, 6);

        let remote = version("dd", 8);
        store
            .replace_installed_sticker_packs_if_newer(&remote, &["pack-c".to_owned()])
            .unwrap();

        let stale_outbox = version("ee", 7);
        assert!(
            !store
                .commit_installed_sticker_publication(
                    &stale_outbox,
                    &["pack-a".to_owned(), "pack-b".to_owned()],
                )
                .unwrap()
        );
        assert_eq!(
            store.desired_installed_sticker_packs().unwrap(),
            vec!["pack-c".to_owned(), "pack-b".to_owned()]
        );
        assert_eq!(store.sticker_install_operations().unwrap().len(), 1);
    }

    #[test]
    fn winning_commit_clears_only_the_operations_its_list_represents() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        store
            .replace_installed_sticker_packs_if_newer(&version("cc", 5), &["pack-d".to_owned()])
            .unwrap();
        // Represented by the committed list [pack-a]: install a, uninstall c.
        enqueue(&store, "pack-a", true, 6);
        enqueue(&store, "pack-c", false, 6);
        // Not represented: install b is missing, uninstall d is contradicted.
        enqueue(&store, "pack-b", true, 7);
        enqueue(&store, "pack-d", false, 7);

        assert!(
            store
                .commit_installed_sticker_publication(
                    &version("dd", 8),
                    &["pack-a".to_owned(), "pack-d".to_owned()],
                )
                .unwrap()
        );

        let pending = store
            .sticker_install_operations()
            .unwrap()
            .into_iter()
            .map(|operation| (operation.pack_coordinate, operation.installed))
            .collect::<Vec<_>>();
        assert_eq!(
            pending,
            vec![("pack-b".to_owned(), true), ("pack-d".to_owned(), false)]
        );
        assert_eq!(
            store.desired_installed_sticker_packs().unwrap(),
            vec!["pack-a".to_owned(), "pack-b".to_owned()]
        );
    }

    #[test]
    fn cross_device_capacity_race_drops_oldest_excess_local_install() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let initial = (0..98)
            .map(|index| format!("pack-{index}"))
            .collect::<Vec<_>>();
        store
            .replace_installed_sticker_packs_if_newer(&version("cc", 5), &initial)
            .unwrap();
        enqueue(&store, "local-pack", true, 6);
        enqueue(&store, "another-pack", true, 7);
        assert_eq!(store.desired_installed_sticker_packs().unwrap().len(), 100);

        let mut remote = (0..99)
            .map(|index| format!("remote-pack-{index}"))
            .collect::<Vec<_>>();
        store
            .replace_installed_sticker_packs_if_newer(&version("dd", 8), &remote)
            .unwrap();
        assert_eq!(store.desired_installed_sticker_packs().unwrap().len(), 101);

        assert_eq!(
            store
                .trim_sticker_install_operations_to_capacity(100)
                .unwrap(),
            vec!["local-pack".to_owned()]
        );
        assert_eq!(store.installed_sticker_state().unwrap().packs, remote);
        assert_eq!(
            store.sticker_install_operations().unwrap(),
            [StoredStickerInstallOperation {
                pack_coordinate: "another-pack".to_owned(),
                installed: true,
                requested_at: 7,
            }]
        );
        remote.push("another-pack".to_owned());
        assert_eq!(store.desired_installed_sticker_packs().unwrap(), remote);
    }

    #[test]
    fn retained_message_asset_survives_history_trim() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let coordinate = pack(&"11".repeat(32), 1, &"aa".repeat(32)).coordinate;
        let referenced_hash = format!("{:064x}", 7);
        record_sticker_message(&store, "message", &coordinate, &referenced_hash, false);
        for index in 0..=MAX_STICKER_ASSET_HISTORY_ROWS {
            let mut winner = pack(
                &format!("{index:064x}"),
                u64::try_from(index).unwrap() + 1,
                &format!("{:064x}", index + 1),
            );
            winner.coordinate = coordinate.clone();
            assert!(store.replace_sticker_pack_if_newer(&winner).unwrap());
        }
        assert_eq!(
            history_rows(&store, &coordinate),
            MAX_STICKER_ASSET_HISTORY_ROWS,
            "winning replacements trim history to exactly the cap"
        );
        assert!(
            asset_for(&store, &coordinate, "wave", &referenced_hash).is_some(),
            "a retained message must keep its exact historical sticker asset"
        );
    }

    #[test]
    fn retained_reference_lands_from_a_losing_pack_once_history_is_full() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let current = pack(&"ff".repeat(32), 1_000, &"aa".repeat(32));
        let coordinate = current.coordinate.clone();
        assert!(store.replace_sticker_pack_if_newer(&current).unwrap());
        for index in 0..MAX_STICKER_ASSET_HISTORY_ROWS {
            let older = pack(&format!("{index:064x}"), 10, &format!("{:064x}", index + 1));
            assert!(!store.replace_sticker_pack_if_newer(&older).unwrap());
        }
        assert_eq!(
            history_rows(&store, &coordinate),
            MAX_STICKER_ASSET_HISTORY_ROWS
        );

        // A retained message references a hash that no stored version holds.
        let referenced_hash = format!("{:064x}", 9_000);
        record_sticker_message(&store, "message", &coordinate, &referenced_hash, false);
        assert!(asset_for(&store, &coordinate, "wave", &referenced_hash).is_none());

        // Its authorizing pack event arrives late and loses NIP-01 ordering.
        let losing = pack(&"ee".repeat(32), 10, &referenced_hash);
        assert!(!store.replace_sticker_pack_if_newer(&losing).unwrap());

        assert!(
            asset_for(&store, &coordinate, "wave", &referenced_hash).is_some(),
            "a retained exact reference must land even when history is full"
        );
        assert!(
            asset_for(&store, &coordinate, "cover", &referenced_hash).is_none(),
            "unreferenced assets of a losing pack stay refused at the cap"
        );
        assert_eq!(
            history_rows(&store, &coordinate),
            MAX_STICKER_ASSET_HISTORY_ROWS,
            "the retained row replaces unreferenced history instead of growing it"
        );
        let stored = store.sticker_pack(&coordinate).unwrap().unwrap();
        assert_eq!(stored.version, current.version);
        assert_eq!(stored.stickers, current.stickers);
        assert_eq!(stored.cover, current.cover);
        for sticker in current.stickers.iter().chain(current.cover.iter()) {
            assert!(
                asset_for(&store, &coordinate, &sticker.shortcode, &sticker.sha256).is_some(),
                "current assets are never evicted for a losing event"
            );
        }
    }

    /// Runs `action` and counts the queries it made over the message history.
    fn history_queries<T>(store: &SqliteAccountStorage, action: impl FnOnce() -> T) -> (T, usize) {
        use rusqlite::trace::{TraceEvent, TraceEventCodes};
        use std::cell::Cell;
        thread_local! {
            static QUERIES: Cell<usize> = const { Cell::new(0) };
        }
        QUERIES.set(0);
        store
            .trace_queries_for_test(
                TraceEventCodes::SQLITE_TRACE_STMT,
                Some(|event| {
                    if let TraceEvent::Stmt(statement, _) = event
                        && statement.sql().contains("FROM message_timeline")
                    {
                        QUERIES.set(QUERIES.get() + 1);
                    }
                }),
            )
            .unwrap();
        let result = action();
        store
            .trace_queries_for_test(TraceEventCodes::empty(), None)
            .unwrap();
        (result, QUERIES.get())
    }

    /// Both history reads run inside a write transaction, so each one holds up
    /// every other write (mdk#4834).
    #[test]
    fn message_history_is_read_only_when_an_asset_or_pack_must_go() {
        let account = SqliteAccountStorage::in_memory().unwrap();
        let store = account.app_storage();
        let replace = |pack: &StoredStickerPack| {
            history_queries(&account, || {
                store.replace_sticker_pack_if_newer(pack).unwrap()
            })
        };
        let current = pack(&"ff".repeat(32), 1_000, &"aa".repeat(32));
        assert_eq!(replace(&current), (true, 0));
        assert_eq!(replace(&current), (false, 0), "an unchanged pack");
        let older = pack(&"ee".repeat(32), 10, &"aa".repeat(32));
        assert_eq!(replace(&older), (false, 0), "older, nothing missing");
        let missing = pack(&"dd".repeat(32), 10, &"bb".repeat(32));
        assert_eq!(replace(&missing), (false, 0), "missing, below the cap");

        for index in 0..MAX_STICKER_ASSET_HISTORY_ROWS {
            let older = pack(&format!("{index:064x}"), 10, &format!("{:064x}", index + 1));
            assert!(!store.replace_sticker_pack_if_newer(&older).unwrap());
        }
        assert_eq!(
            history_rows(&store, &current.coordinate),
            MAX_STICKER_ASSET_HISTORY_ROWS
        );
        assert_eq!(replace(&current), (false, 0), "unchanged, at the cap");
        let missing = pack(&"cc".repeat(32), 10, &format!("{:064x}", 9_000));
        assert_eq!(
            replace(&missing),
            (false, 1),
            "a sticker and a cover missing at the cap share one read"
        );

        let prune = |limit| {
            history_queries(&account, || {
                store
                    .prune_uninstalled_sticker_discovery(limit, "")
                    .unwrap()
            })
        };
        assert_eq!(prune(1), (0, 0), "within the pack limit");
        assert_eq!(prune(0), (1, 1), "over the pack limit");
    }

    #[test]
    fn outbox_lists_oldest_first_replaces_by_event_id_and_clears() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let event = StoredStickerOutboxEvent {
            event_id_hex: "aa".repeat(32),
            kind: 30_031,
            event_json: "{\"kind\":30031}".to_owned(),
            created_at: 12,
        };
        let earlier = StoredStickerOutboxEvent {
            event_id_hex: "bb".repeat(32),
            kind: 10_031,
            event_json: "{\"kind\":10031}".to_owned(),
            created_at: 5,
        };
        store.put_sticker_outbox_event(&event).unwrap();
        store.put_sticker_outbox_event(&earlier).unwrap();
        assert_eq!(
            store.sticker_outbox_events().unwrap(),
            vec![earlier.clone(), event.clone()]
        );
        let replaced = StoredStickerOutboxEvent {
            event_json: "{\"kind\":30031,\"content\":\"retry\"}".to_owned(),
            ..event.clone()
        };
        store.put_sticker_outbox_event(&replaced).unwrap();
        assert_eq!(
            store.sticker_outbox_events().unwrap(),
            vec![earlier.clone(), replaced]
        );
        store
            .clear_sticker_outbox_event(&event.event_id_hex)
            .unwrap();
        assert_eq!(store.sticker_outbox_events().unwrap(), vec![earlier]);
    }
}
