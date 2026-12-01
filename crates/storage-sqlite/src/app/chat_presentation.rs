//! Internal durable selected-presentation foundation. Runtime orchestration owns hydration.
//!
//! Before draining backfill, orchestration must persist authoritative two-person rosters for
//! named and unnamed groups via `set_chat_presentation_members`. Missing evidence deliberately
//! produces a typed fallback, not a retry loop; later roster hydration must call that same
//! setter, which requeues the row. P2 wires both lifecycle paths before enabling its worker.
mod maintenance;
pub(crate) mod row_contract;
use crate::base::connection::{CachedSql, canonical_group_id_hex, canonical_group_id_hex_opt};
use crate::{ChatListAvatar, SqliteAppStorage, SqliteResultExt, serialize, u64_to_i64};
use cgka_traits::app_components::GROUP_AVATAR_URL_COMPONENT_ID;
use cgka_traits::storage::{StorageError, StorageResult};
pub use maintenance::{
    ChatPresentationActivePeer, ChatPresentationCatchUp, ChatPresentationCheckpoint,
};
pub use row_contract::{
    CHAT_LIST_DRAFT_PREVIEW_CHARS, ChatListDraftPreview, ChatListRowActions, SelectedChatPreview,
};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

pub const CHAT_PRESENTATION_BATCH_LIMIT: usize = 50;
const FORMAT: u32 = 1;
const MAX_BYTES: usize = 65536;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PresentationText {
    Literal(String),
    UnnamedGroup { member_count: Option<u64> },
    UnavailableConversation,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PresentationSource {
    Group,
    PeerProfile,
    PeerFallback,
    GroupFallback,
    UnknownFallback,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PresentationResolution {
    Cached,
    LastKnown,
    Fallback,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SelectedAvatar {
    RemoteImage {
        url: String,
        cache_key: String,
    },
    EncryptedGroupImage {
        image: ChatListAvatar,
        cache_key: String,
    },
    Placeholder {
        stable_seed: String,
        source: PresentationSource,
    },
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationPresentation {
    pub title: PresentationText,
    pub avatar: SelectedAvatar,
    pub title_source: PresentationSource,
    pub avatar_source: PresentationSource,
    pub peer_id: Option<String>,
    pub resolution: PresentationResolution,
    /// The group's latest agent session title (mdk#3892), the value its chat-list
    /// row carries. Never stored with the cached presentation: it changes with
    /// agent items rather than with profile or group evidence, so each read
    /// takes it from the chat-list row.
    #[serde(skip)]
    pub agent_session: Option<crate::AgentSessionTitle>,
}
impl std::fmt::Debug for ConversationPresentation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConversationPresentation")
            .field("title_source", &self.title_source)
            .field("avatar_source", &self.avatar_source)
            .field("resolution", &self.resolution)
            .finish_non_exhaustive()
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredChatPresentation {
    pub presentation: ConversationPresentation,
    pub profile_version: Option<ChatPresentationVersion>,
}
impl std::fmt::Debug for StoredChatPresentation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredChatPresentation")
            .finish_non_exhaustive()
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatPresentationVersion {
    pub store_epoch: Vec<u8>,
    pub revision: u64,
}
impl std::fmt::Debug for ChatPresentationVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChatPresentationVersion")
            .field("revision", &self.revision)
            .finish_non_exhaustive()
    }
}
/// Captured under the account lock. Binds a prepared value to this store and source generation.
#[derive(Clone)]
pub struct ChatPresentationInput {
    pub group_id_hex: String,
    pub source_version: ChatPresentationVersion,
    pub row_epoch: Vec<u8>,
    pub group_name: String,
    pub member_count: Option<u64>,
    pub self_membership: crate::SelfMembership,
    pub members: Vec<String>,
    pub avatar_url: Option<String>,
    pub avatar: Option<ChatListAvatar>,
    /// The group's description, searchable with the title.
    pub group_description: String,
    /// The row's latest agent session title.
    pub agent_session: Option<crate::AgentSessionTitle>,
    /// Not captured: preparation sets the eligible peer's profile names
    /// (display name, name) from its cached profile, so a direct chat is
    /// found by them even when a group name is its title. Empty without a peer.
    pub search_peer_names: Vec<String>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChatPresentationRead {
    Missing,
    Pending,
    Ready(Box<StoredChatPresentation>),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChatPresentationWrite {
    /// Durable row/dependency/progress work committed; the selected value may be identical.
    /// Compare `chat_presentation_version()` to decide whether a notification is needed.
    Applied,
    /// The same value and source revision were already committed; no write was needed.
    Unchanged,
    /// The captured source/store/row or profile revision no longer permits this write.
    Stale,
}
#[derive(Serialize, Deserialize)]
struct Envelope {
    format: u32,
    value: StoredChatPresentation,
}
pub(crate) fn nonnegative(row: &rusqlite::Row<'_>, column: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(column)?;
    value
        .try_into()
        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(column, value))
}
fn decode_envelope(bytes: &[u8]) -> StorageResult<Envelope> {
    if bytes.len() > MAX_BYTES {
        return Err(invalid("oversized chat presentation"));
    }
    let envelope: Envelope =
        serde_json::from_slice(bytes).map_err(|_| invalid("invalid chat presentation encoding"))?;
    if envelope.format != FORMAT {
        return Err(invalid("unsupported chat presentation format"));
    }
    Ok(envelope)
}
// Preserve the absence of usable evidence while a fallback is dirty.
pub(crate) fn decode_retained(bytes: &[u8], dirty: bool) -> StorageResult<StoredChatPresentation> {
    let mut value = decode_envelope(bytes)?.value;
    if dirty && value.presentation.resolution == PresentationResolution::Cached {
        value.presentation.resolution = PresentationResolution::LastKnown;
    }
    Ok(value)
}
fn invalid(detail: &str) -> StorageError {
    StorageError::Serialization(detail.to_owned())
}

impl SqliteAppStorage {
    pub fn chat_presentation_version(&self) -> StorageResult<ChatPresentationVersion> {
        self.connection.with_read_only(|conn| {
            conn.query_row(
                "SELECT store_epoch, revision FROM chat_presentation_meta WHERE id = 1",
                [],
                |r| {
                    Ok(ChatPresentationVersion {
                        store_epoch: r.get(0)?,
                        revision: nonnegative(r, 1)?,
                    })
                },
            )
            .storage()
        })
    }
    /// Missing/pending are explicit; this read never writes or hydrates. Same-subject dirty
    /// values remain renderable as LastKnown. Membership changes erase old-subject evidence.
    pub fn chat_presentation(&self, group: &str) -> StorageResult<ChatPresentationRead> {
        let group = canonical_group_id_hex(group);
        let row: Option<(Option<Vec<u8>>, bool)> = self.connection.with_read_only(|conn| {
            conn.query_row(
                "SELECT presentation_json,
                        presentation_applied_source_revision != presentation_source_revision
                 FROM chat_list_rows WHERE group_id_hex = ?1",
                [group.as_ref()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .storage()
        })?;
        match row {
            None => Ok(ChatPresentationRead::Missing),
            Some((None, _)) => Ok(ChatPresentationRead::Pending),
            Some((Some(bytes), dirty)) => Ok(ChatPresentationRead::Ready(Box::new(
                decode_retained(&bytes, dirty)?,
            ))),
        }
    }
    /// Whether the presentation pass has rows left: a legacy row to
    /// initialize, or an input not yet applied. Reads only (mdk#2923).
    pub fn chat_presentation_work_pending(&self) -> StorageResult<bool> {
        self.connection.with_read_only(|conn| {
            conn.query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM chat_presentation_row_work)
                     OR EXISTS(SELECT 1 FROM chat_list_rows INDEXED BY chat_presentation_pending
                         WHERE presentation_json IS NULL
                            OR presentation_applied_source_revision != presentation_source_revision)",
                [],
                |row| row.get(0),
            )
            .storage()
        })
    }

    /// The pending partial index is the durable backfill worklist. Committed rows leave it;
    /// interruption or a later invalidation makes precisely that row available again.
    pub fn pending_chat_presentation_inputs(&self) -> StorageResult<Vec<ChatPresentationInput>> {
        // Every presentation pass asks, and an idle account has nothing
        // pending: answer that from the partial index without a writer
        // (mdk#2923).
        let pending: bool = self
            .lock()?
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM chat_list_rows INDEXED BY chat_presentation_pending
                 WHERE presentation_json IS NULL
                    OR presentation_applied_source_revision != presentation_source_revision)",
                [],
                |row| row.get(0),
            )
            .storage()?;
        if !pending {
            return Ok(Vec::new());
        }
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let mut query = conn
                .prepare_cached(
                    "SELECT group_id_hex FROM chat_list_rows INDEXED BY chat_presentation_pending
                 WHERE presentation_json IS NULL
                    OR presentation_applied_source_revision != presentation_source_revision
                 ORDER BY group_id_hex LIMIT ?1",
                )
                .storage()?;
            let groups = query
                .query_map([CHAT_PRESENTATION_BATCH_LIMIT as i64], |r| {
                    r.get::<_, String>(0)
                })
                .storage()?
                .collect::<rusqlite::Result<Vec<_>>>()
                .storage()?;
            drop(query);
            drop(conn);
            groups
                .iter()
                .map(|g| {
                    self.chat_presentation_input(g)?
                        .ok_or_else(|| invalid("presentation row disappeared"))
                })
                .collect()
        })
    }
    pub fn chat_presentation_input(
        &self,
        group: &str,
    ) -> StorageResult<Option<ChatPresentationInput>> {
        self.connection
            .with_deferred_read_only(|conn| presentation_input_tx(conn, group))
    }

    /// Account orchestration supplies the complete authoritative two-account roster, including named groups.
    /// Other roster sizes/unknown membership clear peer evidence. Does not alter direct-chat reuse policy.
    pub fn set_chat_presentation_members(
        &self,
        group: &str,
        members: &[String],
    ) -> StorageResult<()> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            replace_members_tx(&conn, group, members)
        })
    }
    /// Compare-and-store also makes batched backfill restart-safe. A failed write rolls back its dependencies.
    pub fn store_chat_presentation(
        &self,
        input: &ChatPresentationInput,
        value: &StoredChatPresentation,
    ) -> StorageResult<ChatPresentationWrite> {
        let bytes = serialize(&Envelope {
            format: FORMAT,
            value: value.clone(),
        })?;
        if bytes.len() > MAX_BYTES {
            return Err(invalid("oversized chat presentation"));
        }
        if let Some(peer) = &value.presentation.peer_id
            && (input.member_count != Some(2)
                || input.members.len() != 2
                || !valid_member_identity(peer)
                || !input.members.contains(peer))
        {
            return Err(invalid("presentation peer is not in captured roster"));
        }
        if value.presentation.peer_id.is_none() && !input.search_peer_names.is_empty() {
            return Err(invalid("presentation search names without a peer"));
        }
        // Localized fallback titles are chosen by the host, so only literal
        // titles are searchable.
        let title = match &value.presentation.title {
            PresentationText::Literal(title) => Some(title.as_str()),
            PresentationText::UnnamedGroup { .. } | PresentationText::UnavailableConversation => {
                None
            }
        };
        let search_text = crate::app::chat_list::search_text::chat_search_text(
            title
                .into_iter()
                .chain([input.group_name.as_str(), input.group_description.as_str()])
                .chain(input.search_peer_names.iter().map(String::as_str)),
        );
        self.connection.with_transaction(|| {
            let checkpoint = self.chat_presentation_checkpoint()?;
            if !checkpoint.state.shared_epoch.is_empty()
                && value
                    .profile_version
                    .as_ref()
                    .is_none_or(|v| v.store_epoch != checkpoint.state.shared_epoch)
            {
                return Ok(ChatPresentationWrite::Stale);
            }
            let group_id_hex = canonical_group_id_hex(&input.group_id_hex);
            let conn = self.lock()?;
            let existing: Option<(Option<Vec<u8>>, i64, String)> = conn
                .query_row(
                    "SELECT r.presentation_json, r.presentation_applied_source_revision, r.search_text
                 FROM chat_list_rows r CROSS JOIN chat_presentation_meta m
                 WHERE r.group_id_hex = ?1 AND r.presentation_source_revision = ?2
                   AND m.id = 1 AND m.store_epoch = ?3 AND r.presentation_row_epoch = ?4",
                    params![
                        group_id_hex.as_ref(),
                        u64_to_i64(input.source_version.revision)?,
                        input.source_version.store_epoch,
                        input.row_epoch,
                    ],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()
                .storage()?;
            let Some((existing, applied_revision, old_search_text)) = existing else {
                return Ok(ChatPresentationWrite::Stale);
            };
            if existing.as_ref() == Some(&bytes)
                && applied_revision == u64_to_i64(input.source_version.revision)?
            {
                return Ok(ChatPresentationWrite::Unchanged);
            }
            // Strict reads expose a redacted decode error, but a valid current-generation
            // write can repair this derived cache. Format transitions MUST advance the account
            // schema: its open-time compatibility gate prevents older binaries from reaching
            // newer-format rows. An unknown envelope within a supported schema is repairable.
            let old = existing
                .as_deref()
                .and_then(|bytes| decode_envelope(bytes).ok());
            // A deletion is versioned too. An absent cache read must not undo accepted evidence.
            if let Some(old_version) = old
                .as_ref()
                .and_then(|old| old.value.profile_version.as_ref())
            {
                let Some(new_version) = &value.profile_version else {
                    return Ok(ChatPresentationWrite::Stale);
                };
                if old_version.store_epoch == new_version.store_epoch
                    && old_version.revision > new_version.revision
                {
                    return Ok(ChatPresentationWrite::Stale);
                }
            }
            // A search-only change still bumps the revision, so live windows
            // filtering by text re-read.
            let changed = old
                .as_ref()
                .is_none_or(|old| old.value.presentation != value.presentation)
                || old_search_text != search_text;
            conn.execute_cached(
                "UPDATE chat_list_rows SET presentation_json = ?2,
                    presentation_applied_source_revision = presentation_source_revision,
                    search_text = ?3
                 WHERE group_id_hex = ?1",
                params![group_id_hex.as_ref(), bytes, search_text],
            )
            .storage()?;
            if changed {
                conn.execute_cached(
                    "UPDATE chat_presentation_meta SET revision = revision + 1 WHERE id = 1",
                    [],
                )
                .storage()?;
            }
            conn.execute_cached(
                "DELETE FROM chat_presentation_dependencies WHERE group_id_hex = ?1",
                [group_id_hex.as_ref()],
            )
            .storage()?;
            let presentation = &value.presentation;
            let title = matches!(
                presentation.title_source,
                PresentationSource::PeerProfile | PresentationSource::PeerFallback
            );
            let avatar = matches!(
                presentation.avatar_source,
                PresentationSource::PeerProfile | PresentationSource::PeerFallback
            );
            // Every eligible peer's profile names are searchable, so a peer
            // always carries the search role (4), even under a group name.
            if let Some(peer) = &presentation.peer_id {
                conn.execute_cached(
                    "INSERT INTO chat_presentation_dependencies(group_id_hex, member_id_hex, roles)
                     VALUES (?1, ?2, ?3)",
                    params![
                        group_id_hex.as_ref(),
                        peer,
                        i64::from(title) + 2 * i64::from(avatar) + 4
                    ],
                )
                .storage()?;
            }
            drop(conn);
            self.maintain_chat_avatar(
                &group_id_hex,
                old.as_ref().map(|old| &old.value.presentation.avatar),
                &value.presentation.avatar,
            )?;
            Ok(ChatPresentationWrite::Applied)
        })
    }
    pub fn chat_presentation_dependents(
        &self,
        member: &str,
        after: Option<&str>,
    ) -> StorageResult<Vec<String>> {
        let after = canonical_group_id_hex_opt(after);
        let conn = self.lock()?;
        let mut query = conn
            .prepare_cached(
                "SELECT group_id_hex FROM chat_presentation_dependencies
             WHERE member_id_hex = ?1 AND group_id_hex > ?2 ORDER BY group_id_hex LIMIT ?3",
            )
            .storage()?;
        query
            .query_map(
                params![
                    member,
                    after.as_deref().unwrap_or(""),
                    CHAT_PRESENTATION_BATCH_LIMIT as i64
                ],
                |r| r.get::<_, String>(0),
            )
            .storage()?
            .collect::<rusqlite::Result<Vec<_>>>()
            .storage()
    }
}

pub(crate) fn replace_members_tx(
    conn: &rusqlite::Connection,
    group: &str,
    members: &[String],
) -> StorageResult<()> {
    let group = canonical_group_id_hex(group);
    let mut normalized: Vec<_> = if members.len() == 2 {
        members
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .collect()
    } else {
        Vec::new()
    };
    normalized.sort();
    normalized.dedup();
    if normalized.len() != 2 || normalized.iter().any(|s| !valid_member_identity(s)) {
        normalized.clear();
    }
    let mut query = conn
        .prepare_cached(
            "SELECT member_id_hex FROM chat_presentation_members
                 WHERE group_id_hex = ?1 ORDER BY member_id_hex LIMIT 3",
        )
        .storage()?;
    let previous = query
        .query_map([group.as_ref()], |row| row.get::<_, String>(0))
        .storage()?
        .collect::<rusqlite::Result<Vec<_>>>()
        .storage()?;
    drop(query);
    if previous == normalized {
        return Ok(());
    }
    conn.execute_cached(
        "DELETE FROM chat_presentation_members WHERE group_id_hex = ?1",
        [group.as_ref()],
    )
    .storage()?;
    for member in normalized {
        conn.execute_cached(
            "INSERT INTO chat_presentation_members(group_id_hex, member_id_hex) VALUES (?1, ?2)",
            params![group.as_ref(), member],
        )
        .storage()?;
    }
    conn.execute_cached(
        "UPDATE chat_list_rows SET presentation_json = NULL,
                    presentation_source_revision = presentation_source_revision + 1
                 WHERE group_id_hex = ?1",
        [group.as_ref()],
    )
    .storage()?;
    conn.execute_cached(
        "DELETE FROM chat_presentation_dependencies WHERE group_id_hex = ?1",
        [group.as_ref()],
    )
    .storage()?;
    Ok(())
}

fn valid_member_identity(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests;

/// A complete existing row with MDK-selected display; callers need no peer lookup.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresentedChatRow {
    /// Opaque, account-store/group-scoped local draft version. Present even
    /// after draft deletion; compare through MessageDraftRevision only.
    #[serde(default)]
    pub draft_version: Option<crate::ChatListDraftVersion>,
    #[serde(default)]
    pub preview: SelectedChatPreview,
    #[serde(default)]
    pub actions: ChatListRowActions,
    #[serde(default)]
    pub avatar_asset: Option<crate::AvatarAssetPresentation>,
    pub row: crate::ChatListRow,
    pub presentation: ConversationPresentation,
}
impl std::fmt::Debug for PresentedChatRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PresentedChatRow")
            .field("presentation", &self.presentation)
            .finish_non_exhaustive()
    }
}
/// The version describes selected presentation only, not unread or other row fields.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresentedChatListSnapshot {
    pub rows: Vec<PresentedChatRow>,
    pub presentation_version: ChatPresentationVersion,
}
impl std::fmt::Debug for PresentedChatListSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PresentedChatListSnapshot")
            .field("row_count", &self.rows.len())
            .field("presentation_version", &self.presentation_version)
            .finish()
    }
}
impl SqliteAppStorage {
    /// Read existing row fields, selection and version in one local read transaction.
    /// `None` means preparation is required, never an empty successful cache miss.
    /// A keyed read with no group returns a ready snapshot with zero rows.
    pub fn read_presented_chat_list(
        &self,
        query: crate::ChatListQuery,
        group: Option<&str>,
    ) -> StorageResult<Option<PresentedChatListSnapshot>> {
        let group = canonical_group_id_hex_opt(group);
        let group = group.as_deref();
        let conn = self.lock()?;
        // Keep this guard until the read transaction ends and use only `tx` below:
        // never release/reacquire the account lock or call another storage method here.
        // A deferred read snapshot avoids with_transaction's BEGIN IMMEDIATE write
        // reservation, while the guard excludes interleaving users of this connection.
        let tx = conn.unchecked_transaction().storage()?;
        let pending: bool = match group {
            Some(group) => tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM chat_presentation_row_work WHERE group_id_hex = ?1)",
                [group], |r| r.get(0)).storage()?,
            None => tx.query_row("SELECT EXISTS(SELECT 1 FROM chat_presentation_row_work)", [], |r| r.get(0)).storage()?,
        };
        if pending {
            return Ok(None);
        }
        let rows = match group {
            Some(group) => crate::app::chat_list::chat_list_row_tx(&tx, group)?
                .into_iter()
                .collect(),
            None => crate::app::chat_list::chat_list_rows_tx(&tx, query.clone())?,
        };
        // One cached query for all selected envelopes; keyed reads retain an indexed lookup.
        let mut statement = tx.prepare_cached(match group {
            Some(_) => "SELECT group_id_hex, presentation_json, presentation_applied_source_revision != presentation_source_revision FROM chat_list_rows WHERE group_id_hex = ?1",
            None if query.include_archived => "SELECT group_id_hex, presentation_json, presentation_applied_source_revision != presentation_source_revision FROM chat_list_rows",
            None => "SELECT group_id_hex, presentation_json, presentation_applied_source_revision != presentation_source_revision FROM chat_list_rows WHERE archived = 0",
        }).storage()?;
        let parameters: Vec<&str> = group.into_iter().collect();
        let mut selections = statement
            .query_map(rusqlite::params_from_iter(parameters), |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    (r.get::<_, Option<Vec<u8>>>(1)?, r.get::<_, bool>(2)?),
                ))
            })
            .storage()?
            .collect::<rusqlite::Result<std::collections::HashMap<_, _>>>()
            .storage()?;
        drop(statement);
        let presentation_version = tx
            .query_row(
                "SELECT store_epoch, revision FROM chat_presentation_meta WHERE id = 1",
                [],
                |r| {
                    Ok(ChatPresentationVersion {
                        store_epoch: r.get(0)?,
                        revision: nonnegative(r, 1)?,
                    })
                },
            )
            .storage()?;
        let mut presented = Vec::with_capacity(rows.len());
        for row in rows {
            let Some((Some(bytes), dirty)) = selections.remove(&row.group_id_hex) else {
                return Ok(None);
            };
            let mut presentation = decode_retained(&bytes, dirty)?.presentation;
            presentation.agent_session.clone_from(&row.agent_session);
            let avatar_asset = crate::app::avatar_cache::access::target_presentation(
                &tx,
                &row.group_id_hex,
                None,
                &presentation.avatar,
                crate::base::codec::unix_now_seconds(),
            )?;
            presented.push(PresentedChatRow {
                draft_version: crate::app::message_drafts::revisioned::chat_list_version_tx(
                    &tx,
                    &row.group_id_hex,
                    &presentation_version.store_epoch,
                )?,
                preview: row_contract::selected_preview_tx(&tx, &row)?,
                actions: ChatListRowActions::for_row(&row),
                row,
                presentation,
                avatar_asset,
            });
        }
        tx.commit().storage()?;
        Ok(Some(PresentedChatListSnapshot {
            rows: presented,
            presentation_version,
        }))
    }
}

/// Shared by the keyed read and the atomic conversation capture.
pub(crate) fn presentation_input_tx(
    conn: &rusqlite::Connection,
    group: &str,
) -> StorageResult<Option<ChatPresentationInput>> {
    let group = canonical_group_id_hex(group);
    let input = conn
        .query_row(
            "SELECT m.store_epoch, r.presentation_source_revision, a.profile_name, a.member_count,
                a.image_hash_hex, a.image_key_hex, a.image_nonce_hex, a.image_upload_key_hex,
                a.image_media_type,
                (SELECT component_data_hex FROM account_group_app_components c
                 WHERE c.group_id_hex = a.group_id_hex AND c.component_id = ?2),
                r.presentation_row_epoch, a.self_membership, a.profile_description,
                CASE WHEN r.agent_session_agent_hex IN (SELECT public_key FROM user_blocks)
                     THEN NULL ELSE r.agent_session_title END,
                r.agent_session_at, r.agent_session_agent_hex
         FROM chat_list_rows r JOIN account_groups a ON a.group_id_hex = r.group_id_hex
         CROSS JOIN chat_presentation_meta m WHERE r.group_id_hex = ?1 AND m.id = 1",
            params![group.as_ref(), GROUP_AVATAR_URL_COMPONENT_ID],
            |row| {
                let hash: String = row.get(4)?;
                let avatar = if hash.is_empty() {
                    None
                } else {
                    Some(ChatListAvatar {
                        image_hash_hex: hash,
                        image_key_hex: row.get(5)?,
                        image_nonce_hex: row.get(6)?,
                        image_upload_key_hex: row.get(7)?,
                        media_type: row.get(8)?,
                    })
                };
                let component: Option<String> = row.get(9)?;
                Ok(ChatPresentationInput {
                    group_id_hex: group.as_ref().to_owned(),
                    row_epoch: row.get(10)?,
                    self_membership: crate::SelfMembership::from_storage(
                        &row.get::<_, String>(11)?,
                    ),
                    source_version: ChatPresentationVersion {
                        store_epoch: row.get(0)?,
                        revision: nonnegative(row, 1)?,
                    },
                    group_name: row.get(2)?,
                    member_count: row
                        .get::<_, Option<i64>>(3)?
                        .and_then(|count| u64::try_from(count).ok()),
                    members: Vec::new(),
                    avatar_url: crate::app::chat_list::decoded_avatar_url(component.as_deref()),
                    avatar,
                    group_description: row.get(12)?,
                    agent_session: match (
                        row.get::<_, Option<String>>(13)?,
                        row.get::<_, Option<i64>>(14)?,
                        row.get::<_, Option<String>>(15)?,
                    ) {
                        (Some(title), Some(at), Some(agent_pubkey_hex)) => {
                            Some(crate::AgentSessionTitle {
                                title,
                                started_at: at.try_into().unwrap_or_default(),
                                agent_pubkey_hex,
                            })
                        }
                        _ => None,
                    },
                    search_peer_names: Vec::new(),
                })
            },
        )
        .optional()
        .storage()?;
    let Some(mut input) = input else {
        return Ok(None);
    };
    let mut query = conn
        .prepare_cached(
            "SELECT member_id_hex FROM chat_presentation_members
         WHERE group_id_hex = ?1 ORDER BY member_id_hex LIMIT 3",
        )
        .storage()?;
    input.members = query
        .query_map([group.as_ref()], |row| row.get::<_, String>(0))
        .storage()?
        .collect::<rusqlite::Result<Vec<_>>>()
        .storage()?;
    Ok(Some(input))
}
