use crate::app::push::{
    registration::queue_push_registration_share_on_join_tx, retire_group_push_state_tx,
};
use crate::app::query_rows;
use crate::app::timeline::SecurePruneAppEventsMode;
use crate::base::connection::{
    CachedSql, ConnectionGuard, SharedConnection, canonical_group_id_hex,
    canonical_group_id_hex_opt,
};
use crate::{
    SQLITE_BIND_PARAMETER_CHUNK, SqliteAppStorage, SqliteResultExt,
    base::connection::retry_on_busy, bool_i64, i64_to_u64, in_placeholders, u64_to_i64,
    unix_now_ms, unix_now_seconds, unix_now_seconds_i64, usize_to_i64,
};
use cgka_traits::storage::{StorageError, StorageResult};
use cgka_traits::types::MessageId;
use rusqlite::{
    Connection, OptionalExtension, TransactionBehavior, params, params_from_iter,
    types::{Type, Value},
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;

const SECURE_DELETE_RETENTION_OPERATION: &str = "retention";
const SECURE_DELETE_SCRUB_OPERATION: &str = "deleted_app_event_scrub";
pub(crate) const SECURE_DELETE_LOCAL_GROUP_OPERATION: &str = "local_group";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteLocalGroupDataResult {
    /// Rows removed by every logical wipe accumulated in the durable
    /// checkpoint intent. If a group is re-created and wiped again before WAL
    /// truncation succeeds, this count spans those wipes.
    pub deleted_rows: usize,
    /// True when this call completed a WAL erasure checkpoint left pending by
    /// an earlier call whose logical deletion had already committed.
    pub completed_pending_checkpoint: bool,
    /// True when logical deletion committed but WAL truncation remains
    /// durably pending. A later local wipe call retries the checkpoint even
    /// when it finds no additional rows to delete.
    #[serde(default)]
    pub erasure_pending: bool,
}

impl DeleteLocalGroupDataResult {
    pub fn did_delete(&self) -> bool {
        self.deleted_rows > 0
    }
}

#[derive(Clone, Debug)]
struct SecureDeleteIntent {
    nonce: Vec<u8>,
    result_json: String,
}

pub(crate) trait MergeCheckpointResult: Sized {
    fn merge_from(&mut self, other: Self);
}

impl MergeCheckpointResult for DeleteLocalGroupDataResult {
    fn merge_from(&mut self, other: Self) {
        self.deleted_rows = self.deleted_rows.saturating_add(other.deleted_rows);
    }
}

impl MergeCheckpointResult for crate::app::timeline::SecurePruneAppEventsResult {
    fn merge_from(&mut self, other: Self) {
        self.pruned_messages = self.pruned_messages.saturating_add(other.pruned_messages);
        self.pruned_media_epoch_secrets = self
            .pruned_media_epoch_secrets
            .saturating_add(other.pruned_media_epoch_secrets);
        let mut hashes = self
            .media_ciphertext_sha256
            .drain(..)
            .collect::<std::collections::BTreeSet<_>>();
        hashes.extend(other.media_ciphertext_sha256);
        self.media_ciphertext_sha256 = hashes.into_iter().collect();
    }
}

#[derive(Clone, Debug)]
pub(crate) struct SecureDeleteCheckpointFinish<T> {
    pub(crate) result: Option<T>,
    pub(crate) erasure_pending: bool,
}

/// Record one chat-list input write for operations that rebuild or repair
/// `TableClass::Cache` tables directly without modifying a triggered durable
/// source table (mdk#4517).
pub(crate) fn bump_chat_list_write_epoch_tx(conn: &Connection) -> StorageResult<()> {
    crate::cross::group_writes::note_chat_list_input_write_tx(conn)
}

/// The local account's own membership in a projected group.
///
/// `Member` is the default and the fallback for unknown/forward-incompatible
/// state: uncertainty must never hide a conversation. `Left`, `Removed` and
/// `DeviceRemoved` are terminal "no longer a member on this device" states
/// that suppress the account's unread aggregate; they differ only in *why*
/// membership ended — `Left` is a voluntary self-removal (including declining
/// an invite), `Removed` is an eviction of the account by another member, and
/// `DeviceRemoved` is the removal of this device's leaf while the account
/// keeps another device in the group (mdk#2628 D62), which hosts do not show
/// as a removal from the group.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SelfMembership {
    #[default]
    Member,
    Left,
    Removed,
    DeviceRemoved,
}

impl SelfMembership {
    /// The persisted `account_groups.self_membership` text for this state.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            SelfMembership::Member => "member",
            SelfMembership::Left => "left",
            SelfMembership::Removed => "removed",
            SelfMembership::DeviceRemoved => "device_removed",
        }
    }

    /// Reads persisted membership text. Unknown values fall back to `Member` so
    /// a row written by a newer schema never suppresses its unread here.
    pub(crate) fn from_storage(value: &str) -> Self {
        match value {
            "left" => SelfMembership::Left,
            "removed" => SelfMembership::Removed,
            "device_removed" => SelfMembership::DeviceRemoved,
            _ => SelfMembership::Member,
        }
    }

    /// Whether this device is no longer a member, for whatever reason.
    pub fn departed(self) -> bool {
        self != SelfMembership::Member
    }
}

/// The saved-row facts a co-member read judges a group by (mdk#3273 PR 4),
/// read by [`SqliteAppStorage::group_standing`] from the group's
/// `account_groups` row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredGroupStanding {
    /// The stored self membership, which only
    /// [`SqliteAppStorage::set_group_self_membership`] writes.
    pub self_membership: SelfMembership,
    /// Whether the group's invite still awaits this device's confirmation.
    pub pending_confirmation: bool,
}

/// The `account_groups` columns whose changes move the saved group's
/// published standing/lifecycle state (`self_membership` and
/// `pending_confirmation` read by [`SqliteAppStorage::group_standing`], plus
/// `reinitialized` read by [`SqliteAppStorage::account_group_state`]).
/// `cross::group_writes` counts a change to any of them as a write to the
/// group's state.
pub(crate) const GROUP_STANDING_COLUMNS: [&str; 4] = [
    "self_membership",
    "pending_confirmation",
    "reinitialized",
    "reinit_dismissed",
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoredAccountState {
    pub label: String,
    pub seen_events: Vec<String>,
    pub last_transport_timestamp: Option<u64>,
    pub groups: Vec<StoredAccountGroup>,
}

/// Durable per-group evidence that an account-wide epoch-gap replay remains
/// required. Scheduling ordinals stay process-local; reopening coalesces these
/// rows into one fresh account-wide attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredEpochBackfillIntent {
    pub group_id_hex: String,
    pub stalled_epoch: u64,
}

/// Minimal outline of a group still pending the local device's join
/// confirmation, for invite-policy reconciliation. Deliberately carries no
/// profile/component payload: the policy decision needs only the group id and
/// the (optional) welcomer identity (mdk#1380).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredPendingGroupInvite {
    pub group_id_hex: String,
    /// Account id of the welcomer who authenticated the invite, when known.
    pub welcomer_account_id_hex: Option<String>,
}

/// `image_key_hex`/`image_upload_key_hex` are key material mirrored from the
/// blossom image component for chat-list projection. They are stored in
/// SQLCipher, but must not appear in `Debug` output. Nested
/// [`StoredAccountGroupComponent`] values redact in-band component bytes that
/// carry the same keys.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredAccountGroup {
    pub group_id_hex: String,
    pub endpoint: String,
    pub profile_name: String,
    pub profile_description: String,
    pub image_hash_hex: String,
    pub image_key_hex: String,
    pub image_nonce_hex: String,
    pub image_upload_key_hex: String,
    pub image_media_type: Option<String>,
    pub admin_keys_hex: String,
    pub archived: bool,
    pub pending_confirmation: bool,
    /// Number of member accounts in the locally observed MLS roster; an
    /// account with several devices counts once (migration 0120). `None` for
    /// legacy rows until a live group hydration persists the projection.
    pub member_count: Option<u64>,
    /// Hex account ids for a Direct conversation (empty name, two member accounts).
    /// Persisted in `direct_conversation_members` so reuse lookup can query by
    /// peer without scanning every unnamed two-member chat. `None` when the
    /// group is not currently classified as Direct.
    pub direct_member_ids_hex: Option<Vec<String>>,
    /// Current authoritative two-account roster, including explicitly named groups.
    pub presentation_member_ids_hex: Option<Vec<String>>,
    pub welcomer_account_id_hex: Option<String>,
    pub via_welcome_message_id_hex: Option<String>,
    pub nostr_routing_last_epoch: u64,
    /// Authenticated Nostr routes that preceded the current group component
    /// and still intersect a retained-history window.
    pub prior_nostr_routes: Vec<StoredNostrRoute>,
    /// The local account's membership in this group. Read-only on this struct:
    /// it is loaded from `account_groups` but owned exclusively by
    /// [`SqliteAppStorage::set_group_self_membership`], so the projection
    /// save deliberately ignores it (a routine resave must not clobber a
    /// membership change). New rows take the schema default `Member`.
    pub self_membership: SelfMembership,
    pub reinitialized: bool,
    pub components: Vec<StoredAccountGroupComponent>,
}

impl fmt::Debug for StoredAccountGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredAccountGroup")
            .field("group_id_hex", &self.group_id_hex)
            .field("endpoint", &self.endpoint)
            .field("profile_name", &self.profile_name)
            .field("profile_description", &self.profile_description)
            .field("image_hash_hex", &self.image_hash_hex)
            .field("image_key_hex", &"<redacted>")
            .field("image_nonce_hex", &self.image_nonce_hex)
            .field("image_upload_key_hex", &"<redacted>")
            .field("image_media_type", &self.image_media_type)
            .field("admin_keys_hex", &self.admin_keys_hex)
            .field("archived", &self.archived)
            .field("pending_confirmation", &self.pending_confirmation)
            .field("member_count", &self.member_count)
            .field("direct_member_ids_hex", &self.direct_member_ids_hex)
            .field("welcomer_account_id_hex", &self.welcomer_account_id_hex)
            .field(
                "via_welcome_message_id_hex",
                &self.via_welcome_message_id_hex,
            )
            .field("nostr_routing_last_epoch", &self.nostr_routing_last_epoch)
            .field("prior_nostr_routes", &self.prior_nostr_routes)
            .field("self_membership", &self.self_membership)
            .field("reinitialized", &self.reinitialized)
            .field("components", &self.components)
            .finish_non_exhaustive()
    }
}

/// A locally deleted chat's invitation standing, kept on its deletion frontier
/// for the row a newer message recreates (mdk#3555).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalGroupDeletionInvitation {
    pub pending_confirmation: bool,
    pub welcomer_account_id_hex: Option<String>,
    pub via_welcome_message_id_hex: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredNostrRoute {
    pub nostr_group_id_hex: String,
    pub relays: Vec<String>,
    pub last_epoch: u64,
    /// Unix seconds when the device saw this route replaced as the group's
    /// current route, which anchors its retained history floor. `None` on a
    /// route still current when recorded, and on routes stored before this
    /// field existed until [`SqliteAppStorage::stamp_unrecorded_prior_route_switches`]
    /// stamps them. Stored inside the route JSON, so no schema change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced_at: Option<u64>,
}

/// `component_data_hex` carries MLS-protected component bytes. Blossom image
/// payloads embed avatar decryption and Blossom upload keys; other components
/// may carry sensitive policy bytes. SQLCipher protects persistence, but
/// `Debug` must never render raw component bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredAccountGroupComponent {
    pub component_id: u16,
    pub component_name: String,
    pub component_data_hex: String,
}

impl fmt::Debug for StoredAccountGroupComponent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredAccountGroupComponent")
            .field("component_id", &self.component_id)
            .field("component_name", &self.component_name)
            .field("component_data_hex", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoredAppMessageQuery {
    pub group_id_hex: Option<String>,
    /// Restrict to these inner app-event kinds. `None` or an empty list
    /// applies no kind constraint.
    pub kinds: Option<Vec<u64>>,
    pub limit: Option<usize>,
}

#[derive(Clone, Copy)]
enum AppMessageRead {
    RawReplay,
    VisibleReplay,
    VisibleAfter(i64),
    /// `VisibleAfter` without imported history.
    LiveAfter(i64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredAppMessageRecord {
    /// Authenticated source-state evidence; absent for legacy/unresolved rows.
    pub authority: Option<cgka_traits::app_event::AppMessageAuthority>,
    pub message_id_hex: String,
    pub direction: String,
    pub group_id_hex: String,
    pub sender: String,
    pub plaintext: String,
    pub kind: u64,
    pub tags: Vec<Vec<String>>,
    pub source_epoch: Option<u64>,
    pub retention: Option<cgka_traits::app_event::AppMessageRetentionDecision>,
    pub recorded_at: u64,
    pub received_at: u64,
    /// True when convergence retained this raw row only as an invalidated
    /// losing-branch tombstone. Invalidated modifiers must never be replayed as
    /// effective agent events.
    pub invalidated: bool,
    /// Whether this delete carried an authenticated moderation grant when it
    /// was recorded. False for every non-delete event.
    pub moderation_grant: bool,
    /// Local `app_events` insert order (rowid). The final, LOCAL tiebreak of the
    /// raw-event replay ordering. Never used for cross-client display order
    /// (that is the materialized-timeline surface).
    pub insert_order: i64,
}

/// Column list for [`SqliteAppStorage::app_messages`], decoded by
/// `app_message_from_row` (including resolved source authority at indexes 15–16).
const APP_EVENT_REPLAY_COLUMNS: &str = "message_id_hex, direction, group_id_hex, sender, plaintext, \
     kind, tags_json, source_epoch, retention_seconds, retention_expires_at, recorded_at, \
     received_at, insert_order, moderation_grant, invalidated, authority_state, \
     authority_context";

/// The ONE ascending order for the raw-event replay surface, shared by every read of
/// [`SqliteAppStorage::app_messages`] (#630, #736 boundary contract 1). `insert_order` is a LOCAL
/// rowid; it decides between two groups' rows that share a second and an id, since
/// `message_id_hex` is unique only per group. This is the RAW-EVENT surface only: it is NOT the
/// materialized-timeline `(timeline_at, message_id_hex)` display order.
pub(crate) const APP_EVENT_REPLAY_ORDER_ASC: &str = "recorded_at, message_id_hex, insert_order";
/// Descending variant of [`APP_EVENT_REPLAY_ORDER_ASC`] for the newest-first
/// `LIMIT` window that a bounded replay materializes before re-sorting ascending.
pub(crate) const APP_EVENT_REPLAY_ORDER_DESC: &str =
    "recorded_at DESC, message_id_hex DESC, insert_order DESC";

struct RawStoredAccountGroup {
    group_id_hex: String,
    endpoint: String,
    profile_name: String,
    profile_description: String,
    image_hash_hex: String,
    image_key_hex: String,
    image_nonce_hex: String,
    image_upload_key_hex: String,
    image_media_type: Option<String>,
    admin_keys_hex: String,
    archived: bool,
    pending_confirmation: bool,
    member_count: Option<i64>,
    welcomer_account_id_hex: Option<String>,
    via_welcome_message_id_hex: Option<String>,
    nostr_routing_last_epoch: i64,
    prior_nostr_routes_json: String,
    self_membership: SelfMembership,
    reinitialized: bool,
}

impl SqliteAppStorage {
    pub fn ensure_account_projection(&self, label: &str) -> StorageResult<()> {
        self.lock()?
            .execute_cached(
                "INSERT INTO account_state (label, updated_at)
                 VALUES (?1, ?2)
                 ON CONFLICT(label) DO NOTHING",
                params![label, unix_now_seconds_i64()],
            )
            .storage()?;
        Ok(())
    }

    /// Ensure the projection root and durably bind it to this account's
    /// authenticated identity. The database is already scoped to one account
    /// device, so this becomes the stable identity source for read projections.
    pub fn ensure_account_projection_with_identity(
        &self,
        label: &str,
        local_account_id_hex: &str,
    ) -> StorageResult<()> {
        self.lock()?
            .execute_cached(
                "INSERT INTO account_state (label, updated_at, local_account_id_hex)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(label) DO UPDATE SET
                    updated_at = excluded.updated_at,
                    local_account_id_hex = excluded.local_account_id_hex",
                params![label, unix_now_seconds_i64(), local_account_id_hex],
            )
            .storage()?;
        Ok(())
    }

    /// Record recovery intent before its external full-history subscription.
    /// A concurrent older arm cannot regress a newer stalled epoch.
    pub fn arm_epoch_backfill_intents(
        &self,
        intents: &[StoredEpochBackfillIntent],
    ) -> StorageResult<()> {
        if intents.is_empty() {
            return Ok(());
        }
        let now = unix_now_seconds_i64();
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            for intent in intents {
                let group = hex::decode(&intent.group_id_hex).map_err(|error| {
                    StorageError::Serialization(format!("invalid epoch backfill group id: {error}"))
                })?;
                crate::app::recovery_epoch_gap::arm_epoch_tx(
                    &conn,
                    &group,
                    u64_to_i64(intent.stalled_epoch)?,
                    now,
                )?;
            }
            Ok(())
        })
    }

    /// Load every pending epoch-gap recovery marker for account-open re-arm.
    pub fn pending_epoch_backfill_intents(&self) -> StorageResult<Vec<StoredEpochBackfillIntent>> {
        let conn = self.lock()?;
        let rows = query_rows(
            &conn,
            "SELECT group_id, stalled_epoch
                 FROM account_recovery_epoch_gaps
                 WHERE retired = 0
                 ORDER BY updated_at_ms, group_id",
            [],
            |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?)),
        )?;
        rows.into_iter()
            .map(|(group_id, stalled_epoch)| {
                Ok(StoredEpochBackfillIntent {
                    group_id_hex: hex::encode(group_id),
                    stalled_epoch: i64_to_u64(stalled_epoch)?,
                })
            })
            .collect()
    }

    /// When unresolved epoch-gap recovery first said this group moved past
    /// `local_epoch` without this device (mdk#2258), in wall-clock
    /// milliseconds, or `None` when no such gap is open. Pending, parked and
    /// user-retired gaps all count: none of them has caught the device
    /// up, and retiring a "history may be incomplete" notice changes no MLS
    /// state. Only recovery that clears the gap, or a local epoch above the
    /// stalled one, closes it.
    ///
    /// The time is when the current gap episode was armed. Re-arming an active
    /// (`retired = 0 AND exhausted = 0`) gap at a higher stalled epoch or via a
    /// released-receipt revision does not restart it, so flooding or partial
    /// advances cannot extend an active hold. Reopening a previously parked
    /// (`exhausted = 1`) or dismissed (`retired = 1`) gap at a strictly higher
    /// stalled epoch starts a fresh episode window; each episode remains
    /// bounded (to `EPOCH_GAP_SELF_UPDATE_HOLD_MS`, lifting automatically on
    /// park or dismissal), and `acknowledge_group_catching_up` remains
    /// available to the user at any time during an active catch-up window.
    pub fn epoch_gap_recovery_open_since(
        &self,
        group_id: &[u8],
        local_epoch: u64,
    ) -> StorageResult<Option<u64>> {
        let since: Option<i64> = self
            .lock()?
            .query_row_cached(
                "SELECT opened_at_ms FROM account_recovery_epoch_gaps
                 WHERE group_id = ?1 AND stalled_epoch >= ?2",
                params![group_id, u64_to_i64(local_epoch)?],
                |row| row.get(0),
            )
            .optional()
            .storage()?;
        since.map(i64_to_u64).transpose()
    }

    /// Whether automatic recovery gave up on an epoch gap open at
    /// `local_epoch` or above in this group: its gap parked once its return
    /// visits ran out, or the user retired its notice. Nothing fetches the
    /// missing Commit again without new evidence or an explicit repair.
    pub fn epoch_gap_recovery_given_up(
        &self,
        group_id: &[u8],
        local_epoch: u64,
    ) -> StorageResult<bool> {
        self.lock()?
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM account_recovery_epoch_gaps
                 WHERE group_id = ?1 AND stalled_epoch >= ?2
                     AND (exhausted = 1 OR retired = 1))",
                params![group_id, u64_to_i64(local_epoch)?],
                |row| row.get(0),
            )
            .storage()
    }

    /// Consume only the exact epochs one completed replay served. A newer arm
    /// written concurrently remains pending.
    pub fn clear_epoch_backfill_intents(
        &self,
        intents: &[StoredEpochBackfillIntent],
    ) -> StorageResult<()> {
        if intents.is_empty() {
            return Ok(());
        }
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            for intent in intents {
                let group_id = hex::decode(&intent.group_id_hex).map_err(|error| {
                    StorageError::Serialization(format!("invalid epoch backfill group id: {error}"))
                })?;
                let stalled_epoch = u64_to_i64(intent.stalled_epoch)?;
                conn.execute_cached(
                    "DELETE FROM account_recovery_epoch_gaps
                     WHERE group_id = ?1 AND stalled_epoch = ?2",
                    params![group_id, stalled_epoch],
                )
                .storage()?;
            }
            Ok(())
        })
    }

    /// Read only the pending-confirmation, non-archived group outlines.
    ///
    /// Reconciliation policies (the agent connector's welcomer-allowlist
    /// invite policy, mdk#1380) need exactly these two columns. Unlike
    /// [`Self::load_account_projection_state`], this never scans the seen-event
    /// window, group components, or disband tables, so a periodic policy pass
    /// over an idle session reads O(pending invites) rows — typically zero —
    /// rather than the full account projection.
    pub fn pending_confirmation_group_invites(
        &self,
    ) -> StorageResult<Vec<StoredPendingGroupInvite>> {
        let conn = self.lock()?;
        query_rows(
            &conn,
            "SELECT group_id_hex, welcomer_account_id_hex
                 FROM account_groups
                 WHERE pending_confirmation = 1 AND archived = 0 AND reinitialized = 0
                   AND NOT EXISTS (
                       SELECT 1 FROM app_group_reinit_continuity c
                       WHERE c.predecessor_group_id_hex = account_groups.group_id_hex
                   )
                 ORDER BY group_id_hex",
            [],
            |row| {
                Ok(StoredPendingGroupInvite {
                    group_id_hex: row.get(0)?,
                    welcomer_account_id_hex: row.get(1)?,
                })
            },
        )
    }

    /// Read projected groups without loading the transport cursor or seen-event window.
    /// A supplied id restricts every projection query to that group.
    pub fn account_groups(
        &self,
        group_id_hex: Option<&str>,
    ) -> StorageResult<Vec<StoredAccountGroup>> {
        let conn = self.lock()?;
        load_account_groups(&conn, group_id_hex)
    }

    /// SQLite's `data_version` for this connection: it moves whenever another
    /// connection or process commits to the database, never for this
    /// connection's own commits. One cached pragma read, no transaction.
    pub fn foreign_commit_version(&self) -> StorageResult<i64> {
        self.lock()?
            .query_row_cached("PRAGMA data_version", [], |row| row.get(0))
            .storage()
    }

    /// Count of committed writes by *other* `SqliteAccountStorage` connections
    /// (same-process or independent MDK processes) to the app-projection /
    /// chat-list input tables, excluding this connection's own writes (even
    /// across rollbacks and savepoints).
    ///
    /// Protocol-only commits on sibling connections (such as the engine's
    /// connection writing `cgka_*` / `openmls_*` tables) move `PRAGMA
    /// data_version` without moving this epoch, while any foreign app write
    /// opened through `SqliteAccountStorage` (another runtime, engine-side app
    /// wipe, or independent MDK process) advances the durable
    /// `app_chat_list_write_epoch` even alongside concurrent local or
    /// protocol-only commits. Uninstrumented raw SQLite writers are not
    /// supported concurrent writers (and panic under test unless declared);
    /// `check_unexplained_commits` provides the same `PRAGMA data_version`
    /// fallback used by `group_writes` (mdk#4517).
    pub fn foreign_app_write_epoch(&self) -> Option<u64> {
        self.group_writes.foreign_chat_list_writes(&self.connection)
    }

    /// How many `media_files` and `attachment_partial` rows this connection
    /// has deleted since it opened: a delete can leave a file only the media
    /// sweep removes. A read of a TEMP row, no transaction (mdk#2923).
    pub fn media_cleanup_epoch(&self) -> StorageResult<i64> {
        self.lock()?
            .query_row_cached(
                "SELECT deleted FROM temp.media_cleanup_epoch WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .storage()
    }

    /// The persisted transport cursor alone, for a check that needs nothing
    /// else from the projection. One cached primary-key read in autocommit:
    /// it opens no transaction and takes no writer lock.
    pub fn stored_transport_cursor(&self, label: &str) -> StorageResult<Option<u64>> {
        Ok(self
            .lock()?
            .query_row_cached(
                "SELECT last_transport_timestamp FROM account_state WHERE label = ?1",
                params![label],
                |row| row.get::<_, Option<i64>>(0),
            )
            .optional()
            .storage()?
            .flatten()
            .and_then(|value| u64::try_from(value).ok()))
    }

    pub fn load_account_projection_state(
        &self,
        label: &str,
        max_seen_events: usize,
    ) -> StorageResult<StoredAccountState> {
        self.ensure_account_projection(label)?;
        let conn = self.lock()?;
        let last_transport_timestamp = conn
            .query_row_cached(
                "SELECT last_transport_timestamp FROM account_state WHERE label = ?1",
                params![label],
                |row| row.get::<_, Option<i64>>(0),
            )
            .storage()?
            .and_then(|value| u64::try_from(value).ok());

        let seen_events = query_rows(
            &conn,
            "SELECT event_id FROM (
                    SELECT event_id, seen_at, rowid FROM seen_events
                    ORDER BY seen_at DESC, rowid DESC
                    LIMIT ?1
                 )
                 ORDER BY seen_at, rowid",
            params![usize_to_i64(max_seen_events)?],
            |row| row.get::<_, String>(0),
        )?;

        let groups = load_account_groups(&conn, None)?;

        Ok(StoredAccountState {
            label: label.to_owned(),
            seen_events,
            last_transport_timestamp,
            groups,
        })
    }

    /// Persist one account-projection snapshot.
    ///
    /// # Cross-process semantics
    ///
    /// Multiple runtimes may save over the same account database concurrently
    /// (for example a main app process and a short-lived notification-wake
    /// process). The transaction is `BEGIN IMMEDIATE`, so everything below is
    /// atomic against concurrent writers, and the write is shaped so a stale
    /// or fresh writer can never regress durable delivery state:
    ///
    /// - `last_transport_timestamp` is merged, never overwritten: the stored
    ///   cursor is read back inside the transaction and folded with the
    ///   snapshot cursor via [`merged_transport_timestamp`]. When both sides
    ///   are present they are each clamped to `now + max_future_skew_secs` and
    ///   the max wins, so a stored value poisoned above the ceiling comes out
    ///   healed instead of winning the max forever. A snapshot that never
    ///   learned a cursor (`None`) is cursor-neutral and preserves the stored
    ///   value unchanged; a fresh store adopts the snapshot side clamped to the
    ///   same ceiling. Known residual: a skew-inflated but still within-clamp
    ///   value persists until wall clock passes it (bounded by
    ///   `max_future_skew_secs`). Any future deliberate cursor reset must be a
    ///   dedicated, named API — a raw save cannot lower the merged value.
    /// - `seen_events` is a `seen_at`-refreshing union pruned to the newest
    ///   `max_seen_events` rows, so a re-seen event outlives rows whose only
    ///   sighting is old. It only narrows cross-restart redelivery;
    ///   engine-level dedup stays the authoritative duplicate guard.
    /// - Group and component rows are snapshot-replaced (last writer wins),
    ///   except that a durable local-deletion frontier wins over stale snapshot
    ///   writers, and a group row remains while it owns an unsent draft so
    ///   pruning re-derivable metadata cannot cascade-delete user-authored content.
    ///   Consequently, a stale draft-owning group remains visible in the
    ///   projection/chat list until its draft is removed and a later save can
    ///   prune the group. Full multi-writer reconciliation is an explicit
    ///   non-goal.
    ///
    /// `max_future_skew_secs` is caller policy (the app layer passes its
    /// transport-cursor skew); this crate only enforces the column merge rule.
    pub fn save_account_projection_state(
        &self,
        state: &StoredAccountState,
        max_seen_events: usize,
        max_future_skew_secs: u64,
    ) -> StorageResult<()> {
        self.save_account_projection_state_clearing_local_group_deletion_frontiers(
            state,
            max_seen_events,
            max_future_skew_secs,
            &[],
        )
    }

    /// Persist the account snapshot while atomically clearing only the
    /// local-deletion markers whose insertion-order frontier still matches the
    /// caller's batch-start observation. A concurrent repeated delete advances
    /// the frontier and therefore keeps both its marker and projection filter.
    pub fn save_account_projection_state_clearing_local_group_deletion_frontiers(
        &self,
        state: &StoredAccountState,
        max_seen_events: usize,
        max_future_skew_secs: u64,
        frontiers_to_clear: &[(String, u64)],
    ) -> StorageResult<()> {
        self.save_account_projection_state_clearing_local_group_deletion_frontiers_and_acking_application_events(
            state,
            max_seen_events,
            max_future_skew_secs,
            frontiers_to_clear,
            &[],
        )
    }

    /// Persist the account projection, clear matched local-delete frontiers,
    /// and acknowledge authenticated application deliveries in one transaction.
    /// A crash can therefore leave the outbox pending or the full projection
    /// committed, but never strand the engine ahead of the app.
    pub fn save_account_projection_state_clearing_local_group_deletion_frontiers_and_acking_application_events(
        &self,
        state: &StoredAccountState,
        max_seen_events: usize,
        max_future_skew_secs: u64,
        frontiers_to_clear: &[(String, u64)],
        application_event_ids_to_ack: &[MessageId],
    ) -> StorageResult<()> {
        self.save_account_projection(
            state,
            max_seen_events,
            max_future_skew_secs,
            frontiers_to_clear,
            application_event_ids_to_ack,
            true,
        )
    }

    /// Apply an exact account-projection delta.
    ///
    /// Unlike [`Self::save_account_projection_state`], this does not interpret
    /// `groups` as the complete retained group snapshot and therefore never
    /// deletes groups absent from `state.groups`. Each supplied group is a full
    /// replacement for that one group's projection/component set, while
    /// `seen_events` contains only event ids observed since the last successful
    /// checkpoint. Cursor merge, local-deletion frontier clears, group updates,
    /// seen-event observations, and application-event acknowledgements remain
    /// atomic in the same transaction.
    pub fn save_account_projection_delta_clearing_local_group_deletion_frontiers_and_acking_application_events(
        &self,
        state: &StoredAccountState,
        max_seen_events: usize,
        max_future_skew_secs: u64,
        frontiers_to_clear: &[(String, u64)],
        application_event_ids_to_ack: &[MessageId],
    ) -> StorageResult<()> {
        self.save_account_projection(
            state,
            max_seen_events,
            max_future_skew_secs,
            frontiers_to_clear,
            application_event_ids_to_ack,
            false,
        )
    }

    fn save_account_projection(
        &self,
        state: &StoredAccountState,
        max_seen_events: usize,
        max_future_skew_secs: u64,
        frontiers_to_clear: &[(String, u64)],
        application_event_ids_to_ack: &[MessageId],
        replace_group_snapshot: bool,
    ) -> StorageResult<()> {
        let now = unix_now_seconds();
        let now_i64 = i64::try_from(now).unwrap_or(i64::MAX);
        self.connection.with_savepoint(|| {
            let conn = self.lock()?;
            for (group_id_hex, expected_frontier) in frontiers_to_clear {
                let group_id_hex = canonical_group_id_hex(group_id_hex);
                conn.execute_cached(
                    "DELETE FROM local_group_deletion_frontiers
                     WHERE group_id_hex = ?1 AND message_insert_order = ?2",
                    params![
                        group_id_hex.as_ref(),
                        i64::try_from(*expected_frontier).unwrap_or(i64::MAX)
                    ],
                )
                .storage()?;
            }
            let stored_cursor = conn
                .query_row_cached(
                    "SELECT last_transport_timestamp FROM account_state WHERE label = ?1",
                    params![&state.label],
                    |row| row.get::<_, Option<i64>>(0),
                )
                .optional()
                .storage()?
                .flatten()
                .and_then(|value| u64::try_from(value).ok());
            let last_transport_timestamp = merged_transport_timestamp(
                stored_cursor,
                state.last_transport_timestamp,
                now,
                max_future_skew_secs,
            );
            conn.execute_cached(
                "INSERT INTO account_state (label, updated_at, last_transport_timestamp)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(label) DO UPDATE SET
                    updated_at = excluded.updated_at,
                    last_transport_timestamp = excluded.last_transport_timestamp",
                params![
                    &state.label,
                    now_i64,
                    last_transport_timestamp.and_then(|value| i64::try_from(value).ok()),
                ],
            )
            .storage()?;

            let retained_start = state.seen_events.len().saturating_sub(max_seen_events);
            let mut inserted_seen_event = false;
            for event_id in &state.seen_events[retained_start..] {
                let inserted = conn.execute_cached(
                    "INSERT OR IGNORE INTO seen_events (event_id, seen_at)
                     VALUES (?1, ?2)",
                    params![event_id, now_i64],
                )
                .storage()?;
                if inserted == 0 {
                    conn.execute_cached(
                        "UPDATE seen_events SET seen_at = ?2 WHERE event_id = ?1",
                        params![event_id, now_i64],
                    )
                    .storage()?;
                } else {
                    inserted_seen_event = true;
                }
            }
            // A delta containing only refreshes cannot grow the table, so it
            // needs no prune. Full snapshot writes retain the historical
            // max-bound enforcement even when the supplied snapshot is empty.
            if replace_group_snapshot || inserted_seen_event {
                conn.execute_cached(
                    "DELETE FROM seen_events
                     WHERE rowid IN (
                        SELECT rowid FROM seen_events
                        ORDER BY seen_at DESC, rowid DESC
                        LIMIT -1 OFFSET ?1
                     )",
                    params![usize_to_i64(max_seen_events)?],
                )
                .storage()?;
            }

            let mut locally_deleted_group_ids = if state.groups.is_empty() {
                std::collections::HashSet::new()
            } else {
                let mut statement = conn
                    .prepare_cached("SELECT group_id_hex FROM local_group_deletion_frontiers")
                    .storage()?;
                statement
                    .query_map([], |row| row.get::<_, String>(0))
                    .storage()?
                    .collect::<Result<std::collections::HashSet<_>, _>>()
                    .storage()?
            };
            let canonical_groups = state
                .groups
                .iter()
                .map(|group| (canonical_group_id_hex(&group.group_id_hex), group))
                .collect::<Vec<_>>();
            // Probe only groups in this write, not the lifetime collection of
            // forgotten ids. Ordinary delta checkpoints usually contain one.
            if !canonical_groups.is_empty() {
                for (group_id_hex, _group) in &canonical_groups {
                    if let Ok(id) = hex::decode(group_id_hex.as_ref())
                        && crate::cross::projection::group_awaits_welcome(&conn, &id)?
                    {
                        locally_deleted_group_ids.insert(group_id_hex.as_ref().to_owned());
                    }
                }
            }
            let retained_group_ids = canonical_groups
                .iter()
                .filter(|(group_id_hex, _)| !locally_deleted_group_ids.contains(group_id_hex.as_ref()))
                .map(|(group_id_hex, _)| group_id_hex.as_ref())
                .collect::<std::collections::HashSet<_>>();
            // Draft text and attachment plaintext are user-authored durable data,
            // unlike this re-derivable projection. Exclude their owning groups
            // from stale candidates so the account_groups FK cascade cannot
            // destroy them. This intentionally keeps that stale group visible in
            // projection/chat-list reads while its draft exists. Once the draft
            // is deleted, the next save selects the group as a candidate and
            // cleans it up normally.
            if replace_group_snapshot {
                delete_stale_text_keys(
                    &conn,
                    "SELECT group_id_hex
                     FROM account_groups
                     WHERE NOT EXISTS (
                        SELECT 1 FROM message_drafts
                        WHERE message_drafts.group_id_hex = account_groups.group_id_hex
                     )
                       AND NOT EXISTS (
                        SELECT 1 FROM app_group_reinit_continuity
                        WHERE app_group_reinit_continuity.predecessor_group_id_hex = account_groups.group_id_hex
                     )",
                    &[],
                    "DELETE FROM account_groups WHERE group_id_hex IN",
                    &[],
                    &retained_group_ids,
                )?;
            }

            for (group_id_hex, group) in canonical_groups
                .iter()
                .filter(|(group_id_hex, _)| !locally_deleted_group_ids.contains(group_id_hex.as_ref()))
            {
                let group_id_hex = group_id_hex.as_ref();
                // The stored row's Welcome, `kind = 1210` group-system
                // eligibility, and blocked-pending-invite visibility, or `None`
                // when the group has no row.
                let eligible_expr =
                    crate::app::chat_list::group_system_activity_eligible_sql("ag");
                let stored_row_sql = format!(
                    "SELECT ag.via_welcome_message_id_hex,
                            {eligible_expr},
                            EXISTS(
                                SELECT 1 FROM blocked_pending_invites AS bpi
                                WHERE bpi.group_id_hex = ag.group_id_hex
                            )
                     FROM account_groups AS ag
                     WHERE ag.group_id_hex = ?1"
                );
                let stored_row = conn
                    .query_row_cached(&stored_row_sql, params![group_id_hex], |row| {
                        Ok((
                            row.get::<_, Option<String>>(0)?,
                            row.get::<_, i64>(1)? != 0,
                            row.get::<_, i64>(2)? != 0,
                        ))
                    })
                    .optional()
                    .storage()?;
                let group_was_new = stored_row.is_none();
                let old_unread_visibility = stored_row
                    .as_ref()
                    .map(|(_, eligible, blocked)| (*eligible, *blocked));
                let stored_welcome = stored_row.map(|(welcome, _, _)| welcome);
                let stored_member_count =
                    group.member_count.and_then(|count| i64::try_from(count).ok());
                let nostr_routing_last_epoch =
                    i64::try_from(group.nostr_routing_last_epoch).unwrap_or(i64::MAX);
                let prior_nostr_routes_json = serde_json::to_string(&group.prior_nostr_routes)
                    .map_err(|err| StorageError::Serialization(err.to_string()))?;
                conn.execute_cached(
                    "INSERT INTO account_groups (
                        group_id_hex, endpoint, profile_name, profile_description,
                        image_hash_hex, image_key_hex, image_nonce_hex,
                        image_upload_key_hex, image_media_type, admin_keys_hex, archived,
                        pending_confirmation, welcomer_account_id_hex, via_welcome_message_id_hex,
                        nostr_routing_last_epoch, prior_nostr_routes_json,
                        conversation_created_at, updated_at, member_count, reinitialized
                     )
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)
                     ON CONFLICT(group_id_hex) DO UPDATE SET
                        endpoint = excluded.endpoint,
                        profile_name = excluded.profile_name,
                        profile_description = excluded.profile_description,
                        image_hash_hex = excluded.image_hash_hex,
                        image_key_hex = excluded.image_key_hex,
                        image_nonce_hex = excluded.image_nonce_hex,
                        image_upload_key_hex = excluded.image_upload_key_hex,
                        image_media_type = excluded.image_media_type,
                        admin_keys_hex = excluded.admin_keys_hex,
                        archived = excluded.archived,
                        pending_confirmation = excluded.pending_confirmation,
                        welcomer_account_id_hex = excluded.welcomer_account_id_hex,
                        via_welcome_message_id_hex = excluded.via_welcome_message_id_hex,
                        nostr_routing_last_epoch = excluded.nostr_routing_last_epoch,
                        prior_nostr_routes_json = excluded.prior_nostr_routes_json,
                        member_count = excluded.member_count,
                        reinitialized = MAX(account_groups.reinitialized, excluded.reinitialized),
                        updated_at = excluded.updated_at
                     WHERE account_groups.endpoint IS NOT excluded.endpoint
                        OR account_groups.profile_name IS NOT excluded.profile_name
                        OR account_groups.profile_description IS NOT excluded.profile_description
                        OR account_groups.image_hash_hex IS NOT excluded.image_hash_hex
                        OR account_groups.image_key_hex IS NOT excluded.image_key_hex
                        OR account_groups.image_nonce_hex IS NOT excluded.image_nonce_hex
                        OR account_groups.image_upload_key_hex IS NOT excluded.image_upload_key_hex
                        OR account_groups.image_media_type IS NOT excluded.image_media_type
                        OR account_groups.admin_keys_hex IS NOT excluded.admin_keys_hex
                        OR account_groups.archived IS NOT excluded.archived
                        OR account_groups.pending_confirmation IS NOT excluded.pending_confirmation
                        OR account_groups.welcomer_account_id_hex IS NOT excluded.welcomer_account_id_hex
                        OR account_groups.via_welcome_message_id_hex IS NOT excluded.via_welcome_message_id_hex
                        OR account_groups.nostr_routing_last_epoch IS NOT excluded.nostr_routing_last_epoch
                        OR account_groups.prior_nostr_routes_json IS NOT excluded.prior_nostr_routes_json
                        OR account_groups.member_count IS NOT excluded.member_count
                        OR account_groups.reinitialized < excluded.reinitialized",
                    params![
                        group_id_hex,
                        &group.endpoint,
                        &group.profile_name,
                        &group.profile_description,
                        &group.image_hash_hex,
                        &group.image_key_hex,
                        &group.image_nonce_hex,
                        &group.image_upload_key_hex,
                        &group.image_media_type,
                        &group.admin_keys_hex,
                        bool_i64(group.archived),
                        bool_i64(group.pending_confirmation),
                        &group.welcomer_account_id_hex,
                        &group.via_welcome_message_id_hex,
                        nostr_routing_last_epoch,
                        prior_nostr_routes_json,
                        now_i64,
                        now_i64,
                        stored_member_count,
                        bool_i64(group.reinitialized),
                    ],
                )
                .storage()?;

                // Invalidate the resolved head's unread readiness whenever a
                // group is new, its `kind = 1210` group-system eligibility
                // flipped, or its `blocked_pending_invites` visibility changed
                // (for example, `pending_confirmation` or `welcomer_account_id_hex`
                // updated by `block_invite_updated`), so neither delta unread
                // reuse nor `chat_list_projection_complete_tx` can retain stale
                // unread membership across any writer (mdk#4517, mdk#4624).
                let new_unread_visibility = conn
                    .query_row_cached(&stored_row_sql, params![group_id_hex], |row| {
                        Ok((row.get::<_, i64>(1)? != 0, row.get::<_, i64>(2)? != 0))
                    })
                    .optional()
                    .storage()?;
                if old_unread_visibility != new_unread_visibility {
                    let head_hex = crate::app::reinit_lineage::resolve_reinit_head_hex_tx(
                        &conn,
                        group_id_hex,
                    )?;
                    conn.execute_cached(
                        "DELETE FROM chat_list_unread_ready_groups WHERE group_id_hex = ?1",
                        params![&head_hex],
                    )
                    .storage()?;
                }

                if group_was_new && !group.reinitialized {
                    queue_push_registration_share_on_join_tx(&conn, group_id_hex)?;
                }
                // A Welcome that installs or replaces this device's copy opens
                // its push join window in the group, with the group's row. A
                // group this device created has no window.
                if group.via_welcome_message_id_hex.is_some()
                    && !group.reinitialized
                    && stored_welcome.as_ref() != Some(&group.via_welcome_message_id_hex)
                {
                    conn.execute_cached(
                        "INSERT INTO group_push_gossip_state (group_id_hex, joining_since_ms)
                         SELECT group_id_hex, ?2 FROM account_groups
                         WHERE group_id_hex = ?1 AND self_membership = 'member' AND reinitialized = 0
                         ON CONFLICT(group_id_hex) DO UPDATE SET
                            joining_since_ms = excluded.joining_since_ms,
                            joined_at_ms = NULL,
                            join_window_counted_ms = 0,
                            announce_owed_at_ms = NULL,
                            join_window_jitter_draw = NULL,
                            announce_retry_count = 0,
                            announce_retry_after_ms = NULL",
                        params![group_id_hex, unix_now_ms()],
                    )
                    .storage()?;
                    conn.execute_cached(
                        "DELETE FROM group_push_repair_asks WHERE group_id_hex = ?1",
                        params![group_id_hex],
                    )
                    .storage()?;
                    conn.execute_cached(
                        "DELETE FROM group_push_repair_replies WHERE group_id_hex = ?1",
                        params![group_id_hex],
                    )
                    .storage()?;
                }

                // These child tables cannot contain rows before their parent.
                if !group_was_new {
                    delete_stale_group_components(&conn, group_id_hex, &group.components)?;
                }
                for component in &group.components {
                    upsert_group_component(&conn, group_id_hex, component, now_i64)?;
                }
                let direct = persist_direct_conversation_members(group);
                if !group_was_new || direct {
                    replace_direct_conversation_members_tx(
                        &conn,
                        group_id_hex,
                        group.direct_member_ids_hex.as_deref(),
                        direct,
                    )?;
                }
                let members = group.presentation_member_ids_hex.as_deref().unwrap_or(&[]);
                if !group_was_new || members.len() == 2 {
                    crate::app::chat_presentation::replace_members_tx(&conn, group_id_hex, members)?;
                }
            }
            for message_id in application_event_ids_to_ack {
                crate::cross::projection::acknowledge_outbox(&conn, message_id)?;
            }
            Ok(())
        })
    }

    /// Replace the peer-keyed Direct-conversation member index for one group.
    ///
    /// Authoritative writes from a current projection save. The transaction
    /// inserts only an exact two-member slice; any other length clears the
    /// index for that group.
    pub fn replace_direct_conversation_members(
        &self,
        group_id_hex: &str,
        member_ids_hex: &[String],
    ) -> StorageResult<()> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            replace_direct_conversation_members_tx(
                &conn,
                group_id_hex,
                Some(member_ids_hex),
                member_ids_hex.len() == 2,
            )
        })
    }

    /// Write index rows only while the group is still unindexed.
    ///
    /// Used by the once-per-open upgrade backfill so a stale roster cannot
    /// overwrite a newer projection save that already populated the index.
    /// Returns `true` when this call inserted rows.
    pub fn fill_unindexed_direct_conversation_members(
        &self,
        group_id_hex: &str,
        member_ids_hex: &[String],
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let already_indexed = conn
                .query_row_cached(
                    "SELECT EXISTS(
                        SELECT 1 FROM direct_conversation_members WHERE group_id_hex = ?1
                     )",
                    params![group_id_hex.as_ref()],
                    |row| row.get::<_, bool>(0),
                )
                .storage()?;
            if already_indexed {
                return Ok(false);
            }
            replace_direct_conversation_members_tx(
                &conn,
                &group_id_hex,
                Some(member_ids_hex),
                member_ids_hex.len() == 2,
            )?;
            Ok(true)
        })
    }

    /// Empty the peer index and clear its completion marker.
    ///
    /// Used by upgrade-race tests to recreate the first open after migration
    /// 50: Direct groups exist, but `direct_conversation_members` is empty and
    /// the once-only backfill has not been recorded.
    pub fn reset_direct_conversation_members_backfill(
        &self,
        marker_name: &str,
    ) -> StorageResult<()> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            conn.execute_cached("DELETE FROM direct_conversation_members", [])
                .storage()?;
            conn.execute_cached(
                "DELETE FROM account_import_markers WHERE name = ?1",
                params![marker_name],
            )
            .storage()?;
            Ok(())
        })
    }

    /// Return the durable message-ingress frontier recorded by a deliberate
    /// local group deletion. Its presence distinguishes an intentionally absent
    /// app projection from a torn projection write while the MLS group remains
    /// live, without trusting a remote sender's timestamp.
    pub fn local_group_deletion_frontier(&self, group_id_hex: &str) -> StorageResult<Option<u64>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.lock()?
            .query_row_cached(
                "SELECT message_insert_order
                 FROM local_group_deletion_frontiers
                 WHERE group_id_hex = ?1",
                params![group_id_hex.as_ref()],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .storage()?
            .map(|value| {
                u64::try_from(value).map_err(|_| {
                    StorageError::Serialization("negative local group deletion frontier".to_owned())
                })
            })
            .transpose()
    }

    /// Return the exact Nostr route/relay pairs retained by a deliberate local
    /// deletion. The current signed routing component remains engine-owned; this
    /// durable history preserves routes observed before and while the group was
    /// hidden.
    pub fn local_group_deletion_prior_nostr_routes(
        &self,
        group_id_hex: &str,
    ) -> StorageResult<Vec<StoredNostrRoute>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let routes_json = self
            .lock()?
            .query_row_cached(
                "SELECT prior_nostr_routes_json
                 FROM local_group_deletion_frontiers
                 WHERE group_id_hex = ?1",
                params![group_id_hex.as_ref()],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .storage()?;
        routes_json
            .map(|routes| {
                serde_json::from_str(&routes)
                    .map_err(|error| StorageError::Serialization(error.to_string()))
            })
            .unwrap_or_else(|| Ok(Vec::new()))
    }

    /// Return the invitation standing a deliberate local deletion recorded:
    /// whether the chat's invitation still awaited acceptance, who sent it and
    /// which Welcome it came by. `None` when there is no frontier, or when it
    /// predates this record or had no row to read it from.
    pub fn local_group_deletion_invitation(
        &self,
        group_id_hex: &str,
    ) -> StorageResult<Option<LocalGroupDeletionInvitation>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        Ok(self
            .lock()?
            .query_row_cached(
                "SELECT pending_confirmation, welcomer_account_id_hex, via_welcome_message_id_hex
                 FROM local_group_deletion_frontiers
                 WHERE group_id_hex = ?1",
                params![group_id_hex.as_ref()],
                |row| {
                    let pending_confirmation = row.get::<_, Option<bool>>(0)?;
                    let welcomer_account_id_hex = row.get(1)?;
                    let via_welcome_message_id_hex = row.get(2)?;
                    Ok(pending_confirmation.map(|pending_confirmation| {
                        LocalGroupDeletionInvitation {
                            pending_confirmation,
                            welcomer_account_id_hex,
                            via_welcome_message_id_hex,
                        }
                    }))
                },
            )
            .optional()
            .storage()?
            .flatten())
    }

    /// Retain exact routing coordinates observed while a locally deleted MLS
    /// group remains live. A hidden group may rotate more than once before the
    /// app restarts, so every route that was current must remain reconstructible
    /// without borrowing relay endpoints from a later route id.
    pub fn retain_local_group_deletion_nostr_routes(
        &self,
        group_id_hex: &str,
        routes: &[StoredNostrRoute],
    ) -> StorageResult<()> {
        if routes.is_empty() {
            return Ok(());
        }
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let Some(routes_json) = conn
                .query_row_cached(
                    "SELECT prior_nostr_routes_json
                     FROM local_group_deletion_frontiers
                     WHERE group_id_hex = ?1",
                    params![group_id_hex.as_ref()],
                    |row| row.get::<_, String>(0),
                )
                .optional()
                .storage()?
            else {
                return Ok(());
            };
            let mut retained = serde_json::from_str::<Vec<StoredNostrRoute>>(&routes_json)
                .map_err(|error| StorageError::Serialization(error.to_string()))?;
            for route in routes {
                if let Some(existing) = retained.iter_mut().find(|existing| {
                    existing.nostr_group_id_hex == route.nostr_group_id_hex
                        && existing.relays == route.relays
                }) {
                    existing.last_epoch = existing.last_epoch.max(route.last_epoch);
                    // Keep the earliest known switch: it reaches furthest back.
                    existing.replaced_at = match (existing.replaced_at, route.replaced_at) {
                        (Some(kept), Some(new)) => Some(kept.min(new)),
                        (kept, new) => kept.or(new),
                    };
                } else {
                    retained.push(route.clone());
                }
            }
            let group_id = hex::decode(group_id_hex.as_ref()).map_err(|error| {
                StorageError::Serialization(format!("invalid local group id: {error}"))
            })?;
            let active_route_ids = {
                let mut statement = conn
                    .prepare_cached(crate::cross::views::GROUP_ROUTE_IDS_SQL)
                    .storage()?;
                statement
                    .query_map(params![group_id], |row| row.get::<_, Vec<u8>>(0))
                    .storage()?
                    .collect::<Result<std::collections::HashSet<_>, _>>()
                    .storage()?
            };
            // Hydrated live groups always have an engine-owned route index. An
            // empty set can still occur while upgrading a legacy database before
            // hydration backfills migration 0043, so retain its exact history
            // until the engine supplies an authoritative overlap window.
            if !active_route_ids.is_empty() {
                retained.retain(|route| {
                    hex::decode(&route.nostr_group_id_hex)
                        .is_ok_and(|route_id| active_route_ids.contains(&route_id))
                });
            }
            retained.sort_by(|left, right| {
                left.last_epoch
                    .cmp(&right.last_epoch)
                    .then_with(|| left.nostr_group_id_hex.cmp(&right.nostr_group_id_hex))
                    .then_with(|| left.relays.cmp(&right.relays))
            });
            let retained_json = serde_json::to_string(&retained)
                .map_err(|error| StorageError::Serialization(error.to_string()))?;
            if retained_json == routes_json {
                return Ok(());
            }
            conn.execute_cached(
                "UPDATE local_group_deletion_frontiers
                 SET prior_nostr_routes_json = ?2
                 WHERE group_id_hex = ?1",
                params![group_id_hex.as_ref(), retained_json],
            )
            .storage()?;
            Ok(())
        })
    }

    /// Stamp each retained route in `account_groups` that has no recorded
    /// switch time with `now_secs`, and persist the stamp at once. Returns how
    /// many routes were stamped.
    ///
    /// Routes stored before switch times were kept carry none, so the first
    /// load that finds one anchors its relay history floor there. Writing the
    /// stamp back immediately keeps that anchor fixed across later loads and
    /// restarts instead of moving it forward with each launch. The
    /// local-deletion frontier is left alone. A malformed row is skipped; the
    /// projection loader reports it.
    pub fn stamp_unrecorded_prior_route_switches(&self, now_secs: u64) -> StorageResult<usize> {
        let unstamped = |conn: &rusqlite::Connection| -> StorageResult<Vec<_>> {
            let rows = query_rows(
                conn,
                "SELECT group_id_hex, prior_nostr_routes_json
                     FROM account_groups
                     WHERE prior_nostr_routes_json <> '[]'",
                [],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )?;
            Ok(rows
                .into_iter()
                .filter_map(|(group_id_hex, routes_json)| {
                    let routes =
                        serde_json::from_str::<Vec<StoredNostrRoute>>(&routes_json).ok()?;
                    routes
                        .iter()
                        .any(|route| route.replaced_at.is_none())
                        .then_some((group_id_hex, routes))
                })
                .collect())
        };
        // Loads find nothing to stamp once the first one has, so only that
        // one takes the write lock.
        if unstamped(&*self.lock()?)?.is_empty() {
            return Ok(0);
        }
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let mut stamped = 0;
            // Read again under the write lock: another process may have
            // stamped these routes since.
            for (group_id_hex, mut routes) in unstamped(&conn)? {
                for route in routes
                    .iter_mut()
                    .filter(|route| route.replaced_at.is_none())
                {
                    route.replaced_at = Some(now_secs);
                    stamped += 1;
                }
                let routes_json = serde_json::to_string(&routes)
                    .map_err(|error| StorageError::Serialization(error.to_string()))?;
                conn.execute_cached(
                    "UPDATE account_groups
                     SET prior_nostr_routes_json = ?2
                     WHERE group_id_hex = ?1",
                    params![group_id_hex, routes_json],
                )
                .storage()?;
            }
            Ok(stamped)
        })
    }

    /// Return whether `message_id` belongs to `group_id_hex` and was durably
    /// inserted after the supplied batch-start local-deletion frontier. This
    /// intentionally does not clear the marker: the caller persists the
    /// crossing projection and clears the expected frontier in one transaction.
    pub fn local_group_deletion_message_is_newer_than(
        &self,
        group_id_hex: &str,
        message_id: &MessageId,
        frontier: u64,
    ) -> StorageResult<bool> {
        let group_id = hex::decode(group_id_hex).map_err(|error| {
            StorageError::Serialization(format!("invalid local group id: {error}"))
        })?;
        self.lock()?
            .query_row_cached(
                crate::cross::views::MESSAGE_NEWER_THAN_FRONTIER_SQL,
                params![
                    message_id.as_slice(),
                    group_id,
                    i64::try_from(frontier).unwrap_or(i64::MAX)
                ],
                |row| row.get::<_, bool>(0),
            )
            .storage()
    }

    /// Remove a local-delete marker once the protocol group reaches a terminal
    /// state. Terminal engine state is the anti-resurrection authority, so the
    /// app-only marker no longer serves a purpose.
    pub fn clear_local_group_deletion_frontier(&self, group_id_hex: &str) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        Ok(self
            .lock()?
            .execute_cached(
                "DELETE FROM local_group_deletion_frontiers WHERE group_id_hex = ?1",
                params![group_id_hex.as_ref()],
            )
            .storage()?
            > 0)
    }

    /// Apply an authoritative self-arrival. A departed conversation returns to Chats
    /// even if it was archived before leaving. Ordinary member activity preserves archive.
    /// Returns whether this transitioned an existing departed projection back to Member.
    pub fn restore_group_self_membership(&self, group_id_hex: &str) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.connection.with_transaction(|| {
            let departed = self
                .group_self_membership(&group_id_hex)?
                .is_some_and(SelfMembership::departed);
            if departed {
                self.lock()?
                    .execute_cached(
                        "UPDATE account_groups SET archived=0 WHERE group_id_hex=?1",
                        [group_id_hex.as_ref()],
                    )
                    .storage()?;
            }
            // Preserve push-share admission and every existing membership side effect.
            self.set_group_self_membership(&group_id_hex, SelfMembership::Member)?;
            Ok(departed)
        })
    }

    /// Record the local account's own membership in `group_id_hex` so the
    /// chat list and removed-group-suppressed unread aggregate reflect whether
    /// the account is still in the group and, if not, how it left. Every
    /// departed state suppresses the group's unread; `Member` re-affirms it
    /// (preserve / un-suppress on re-add). No-op when the group has no
    /// `account_groups` row yet, so this never resurrects pruned projection
    /// state.
    pub fn set_group_self_membership(
        &self,
        group_id_hex: &str,
        membership: SelfMembership,
    ) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let updated = conn
                .execute_cached(
                    "UPDATE account_groups
                     SET self_membership = ?2
                     WHERE group_id_hex = ?1",
                    params![group_id_hex.as_ref(), membership.as_str()],
                )
                .storage()?;
            if updated == 0 {
                return Ok(());
            }
            match membership {
                SelfMembership::Member => {
                    queue_push_registration_share_on_join_tx(&conn, group_id_hex.as_ref())?;
                }
                SelfMembership::Left | SelfMembership::Removed | SelfMembership::DeviceRemoved => {
                    conn.execute_cached(
                        "DELETE FROM pending_push_registration_shares
                         WHERE group_id_hex = ?1",
                        params![group_id_hex.as_ref()],
                    )
                    .storage()?;
                    // Gossip state covers one membership; a later join starts afresh.
                    conn.execute_cached(
                        "DELETE FROM group_push_gossip_state WHERE group_id_hex = ?1",
                        params![group_id_hex.as_ref()],
                    )
                    .storage()?;
                    conn.execute_cached(
                        "DELETE FROM group_push_repair_asks WHERE group_id_hex = ?1",
                        params![group_id_hex.as_ref()],
                    )
                    .storage()?;
                    conn.execute_cached(
                        "DELETE FROM group_push_repair_replies WHERE group_id_hex = ?1",
                        params![group_id_hex.as_ref()],
                    )
                    .storage()?;
                }
            }
            Ok(())
        })
    }

    /// Atomically mark `group_id_hex` as `reinitialized = 1` and purge any
    /// queued push shares, removals, gossip state, and per-group token rows.
    ///
    /// Returns whether `account_groups.reinitialized` transitioned from `0` to `1`.
    pub fn mark_group_reinitialized_and_retire_push(
        &self,
        group_id_hex: &str,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let updated = conn
                .execute_cached(
                    "UPDATE account_groups
                     SET reinitialized = 1
                     WHERE group_id_hex = ?1 AND reinitialized = 0",
                    params![group_id_hex.as_ref()],
                )
                .storage()?
                > 0;
            retire_group_push_state_tx(&conn, group_id_hex.as_ref())?;
            Ok(updated)
        })
    }

    /// Persist `reinit_dismissed = 1` (and `reinitialized = 1`) for a
    /// reinitialized group whose "successor group not received" notice the
    /// user explicitly dismissed, moving its chat-list row into `Left`
    /// (`list_scope = 2`).
    pub fn mark_group_reinit_dismissed(&self, group_id_hex: &str) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let updated = conn
                .execute_cached(
                    "UPDATE account_groups
                     SET reinitialized = 1, reinit_dismissed = 1
                     WHERE group_id_hex = ?1 AND reinit_dismissed = 0",
                    params![group_id_hex.as_ref()],
                )
                .storage()?
                > 0;
            Ok(updated)
        })
    }

    /// `group_id_hex` of every `account_groups` row whose `self_membership` is
    /// `'member'`. Used only while the account-wide migration marker is absent.
    ///
    /// The column cannot distinguish its legacy preserving default from an
    /// explicit `Member` write. The account-open caller therefore reads the
    /// whole candidate set before writing any classification and records the
    /// marker only after every candidate roster was readable; steady-state
    /// membership events run after startup hydration and own later changes.
    pub fn account_group_ids_defaulting_to_member(&self) -> StorageResult<Vec<String>> {
        let conn = self.lock()?;
        query_rows(
            &conn,
            "SELECT group_id_hex
                 FROM account_groups
                 WHERE self_membership = 'member'
                 ORDER BY group_id_hex",
            [],
            |row| row.get::<_, String>(0),
        )
    }

    /// Authoritative `account_groups.self_membership` for one group row.
    pub fn group_self_membership(
        &self,
        group_id_hex: &str,
    ) -> StorageResult<Option<SelfMembership>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let conn = self.lock()?;
        let value = conn
            .query_row_cached(
                "SELECT self_membership FROM account_groups WHERE group_id_hex = ?1",
                params![group_id_hex.as_ref()],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .storage()?;
        Ok(value.map(|stored| SelfMembership::from_storage(&stored)))
    }

    /// The group's [`StoredGroupStanding`], or `None` when it has no
    /// `account_groups` row.
    pub fn group_standing(&self, group_id_hex: &str) -> StorageResult<Option<StoredGroupStanding>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let conn = self.lock()?;
        conn.query_row_cached(
            "SELECT self_membership, pending_confirmation FROM account_groups
             WHERE group_id_hex = ?1",
            params![group_id_hex.as_ref()],
            |row| {
                Ok(StoredGroupStanding {
                    self_membership: SelfMembership::from_storage(&row.get::<_, String>(0)?),
                    pending_confirmation: row.get::<_, i64>(1)? != 0,
                })
            },
        )
        .optional()
        .storage()
    }

    /// App presentation query; visibility is applied before its limit.
    pub fn visible_app_messages(
        &self,
        query: StoredAppMessageQuery,
    ) -> StorageResult<Vec<StoredAppMessageRecord>> {
        self.read_app_messages(query, AppMessageRead::VisibleReplay)
    }

    /// Matching visible, unexpired source rows after the exclusive device-local
    /// cursor. Apply the limit in ascending insertion order.
    pub fn visible_app_messages_after_insert_order(
        &self,
        query: StoredAppMessageQuery,
        after: i64,
    ) -> StorageResult<Vec<StoredAppMessageRecord>> {
        self.read_app_messages(query, AppMessageRead::VisibleAfter(after))
    }

    /// [`Self::visible_app_messages_after_insert_order`] without the history that was imported
    /// from another device or a backup, which is stored late but is not new.
    pub fn live_app_messages_after_insert_order(
        &self,
        query: StoredAppMessageQuery,
        after: i64,
    ) -> StorageResult<Vec<StoredAppMessageRecord>> {
        self.read_app_messages(query, AppMessageRead::LiveAfter(after))
    }

    /// The insert position of the newest stored source row in the group, or in the whole
    /// account; zero when there is none. Every row stored later has a greater position, so
    /// [`Self::visible_app_messages_after_insert_order`] from it returns only those.
    pub fn latest_app_message_insert_order(
        &self,
        group_id_hex: Option<&str>,
    ) -> StorageResult<i64> {
        let group_id_hex = canonical_group_id_hex_opt(group_id_hex);
        let conn = self.lock()?;
        match group_id_hex.as_deref() {
            Some(group_id_hex) => {
                let chain =
                    crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(&conn, group_id_hex)?;
                if chain.len() <= 1 {
                    conn.query_row_cached(
                        "SELECT COALESCE(MAX(insert_order), 0) FROM app_events WHERE group_id_hex = ?1",
                        params![group_id_hex],
                        |row| row.get(0),
                    )
                } else {
                    let placeholders = in_placeholders(chain.len());
                    conn.prepare_cached(&format!(
                        "SELECT COALESCE(MAX(insert_order), 0) FROM app_events WHERE group_id_hex IN ({placeholders})"
                    ))
                    .storage()?
                    .query_row(params_from_iter(chain.iter().map(String::as_str)), |row| {
                        row.get(0)
                    })
                }
            }
            None => conn.query_row_cached(
                "SELECT COALESCE(MAX(insert_order), 0) FROM app_events",
                [],
                |row| row.get(0),
            ),
        }
        .storage()
    }

    /// Raw event access for recovery and forensic consumers.
    pub fn app_messages(
        &self,
        query: StoredAppMessageQuery,
    ) -> StorageResult<Vec<StoredAppMessageRecord>> {
        self.read_app_messages(query, AppMessageRead::RawReplay)
    }

    fn read_app_messages(
        &self,
        query: StoredAppMessageQuery,
        read: AppMessageRead,
    ) -> StorageResult<Vec<StoredAppMessageRecord>> {
        let cols = APP_EVENT_REPLAY_COLUMNS;
        let mut conditions: Vec<String> = Vec::new();
        if !matches!(read, AppMessageRead::RawReplay) {
            conditions.push("sender NOT IN (SELECT public_key FROM user_blocks)".into());
            conditions.push(
                "group_id_hex NOT IN (SELECT group_id_hex FROM blocked_pending_invites)".into(),
            );
            // Retired agent stream starts are never shown, so they must not
            // take a slot in a limited page either. Raw access keeps them.
            conditions.push(format!(
                "kind <> {}",
                cgka_traits::app_event::MARMOT_APP_EVENT_KIND_AGENT_STREAM_START
            ));
        }
        let conn = self.lock()?;
        let mut values: Vec<Value> = Vec::new();
        if let AppMessageRead::VisibleAfter(after) | AppMessageRead::LiveAfter(after) = read {
            conditions.push("insert_order > ?".into());
            values.push(Value::Integer(after));
            conditions.push(
                "(retention_expires_at IS NULL OR retention_expires_at > unixepoch())".into(),
            );
        }
        if matches!(read, AppMessageRead::LiveAfter(_)) {
            conditions.push(
                "NOT EXISTS (
                     SELECT 1 FROM app_event_imports AS imported
                     WHERE imported.group_id_hex = app_events.group_id_hex
                       AND imported.message_id_hex = app_events.message_id_hex
                 )"
                .into(),
            );
        }
        let mut resolved_head = None::<String>;
        if let Some(group_id_hex) = &query.group_id_hex {
            let canonical = canonical_group_id_hex(group_id_hex).into_owned();
            let chain = if matches!(read, AppMessageRead::RawReplay) {
                Vec::new()
            } else {
                crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(&conn, &canonical)?
            };
            if chain.len() > 1 {
                resolved_head = chain.last().cloned();
                let placeholders = in_placeholders(chain.len());
                conditions.push(format!("group_id_hex IN ({placeholders})"));
                for hop in chain {
                    values.push(Value::Text(hop));
                }
            } else {
                conditions.push("group_id_hex = ?".to_owned());
                values.push(Value::Text(canonical));
            }
        }
        if let Some(kinds) = query.kinds.as_deref().filter(|kinds| !kinds.is_empty()) {
            let placeholders = in_placeholders(kinds.len());
            conditions.push(format!("kind IN ({placeholders})"));
            for kind in kinds {
                values.push(Value::Integer(u64_to_i64(*kind)?));
            }
        }
        let where_sql = if conditions.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conditions.join(" AND "))
        };
        // A limited replay selects the newest window first.
        let (order, reverse_page) = match (read, query.limit) {
            (AppMessageRead::VisibleAfter(_) | AppMessageRead::LiveAfter(_), _) => {
                ("insert_order", false)
            }
            (_, Some(_)) => (APP_EVENT_REPLAY_ORDER_DESC, true),
            (_, None) => (APP_EVENT_REPLAY_ORDER_ASC, false),
        };
        let mut sql = format!("SELECT {cols} FROM app_events {where_sql} ORDER BY {order}");
        if let Some(limit) = query.limit {
            sql.push_str(" LIMIT ?");
            values.push(Value::Integer(usize_to_i64(limit)?));
        }
        let mut records = query_rows(
            &conn,
            &sql,
            params_from_iter(values.iter()),
            app_message_from_row,
        )?;
        if reverse_page {
            // DESC reverses every component of the unique replay key. Reversing
            // the selected page avoids copying wide rows through a SQL sorter.
            records.reverse();
        }
        if !matches!(read, AppMessageRead::RawReplay) {
            if let Some(head_hex) = resolved_head {
                for record in &mut records {
                    record.group_id_hex.clone_from(&head_hex);
                }
            } else if query.group_id_hex.is_none()
                && crate::app::reinit_lineage::has_any_continuity_tx(&conn)?
            {
                let mut heads = HashMap::<String, String>::new();
                for record in &mut records {
                    if let Some(head) = heads.get(&record.group_id_hex) {
                        record.group_id_hex.clone_from(head);
                    } else {
                        let head = crate::app::reinit_lineage::resolve_reinit_head_hex_tx(
                            &conn,
                            &record.group_id_hex,
                        )?;
                        heads.insert(record.group_id_hex.clone(), head.clone());
                        record.group_id_hex = head;
                    }
                }
            }
        }
        Ok(records)
    }

    /// Resolve one durable raw app event without scanning group history.
    pub fn app_message(
        &self,
        group_id_hex: &str,
        message_id_hex: &str,
    ) -> StorageResult<Option<StoredAppMessageRecord>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let cols = APP_EVENT_REPLAY_COLUMNS;
        self.lock()?
            .query_row_cached(
                &format!(
                    "SELECT {cols} FROM app_events
                     WHERE group_id_hex = ?1 AND message_id_hex = ?2
                     LIMIT 1"
                ),
                params![group_id_hex.as_ref(), message_id_hex],
                app_message_from_row,
            )
            .optional()
            .storage()
    }

    /// When the group last received a message of `source_epoch`, among those
    /// dated `since_seconds` or later. A date ahead of the message's arrival,
    /// from a sender whose clock is fast, counts as its arrival.
    pub fn latest_received_app_event_since(
        &self,
        group_id_hex: &str,
        source_epoch: u64,
        since_seconds: u64,
    ) -> StorageResult<Option<u64>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let at: Option<i64> = self
            .lock()?
            .query_row_cached(
                "SELECT MAX(MIN(recorded_at, received_at)) FROM app_events
                 WHERE group_id_hex = ?1 AND recorded_at >= ?2
                   AND source_epoch = ?3 AND direction = 'received'",
                params![
                    group_id_hex.as_ref(),
                    u64_to_i64(since_seconds)?,
                    u64_to_i64(source_epoch)?
                ],
                |row| row.get(0),
            )
            .storage()?;
        at.map(i64_to_u64).transpose()
    }

    pub fn app_message_count(&self) -> StorageResult<usize> {
        let count = self
            .lock()?
            .query_row_cached("SELECT count(*) FROM app_events", [], |row| {
                row.get::<_, i64>(0)
            })
            .storage()?;
        Ok(count.try_into().unwrap_or_default())
    }

    pub fn prune_app_events_before(
        &self,
        group_id_hex: &str,
        cutoff_recorded_at: u64,
        local_account_id_hex: &str,
        mention_classifier: &crate::app::chat_list::MentionClassifier<'_>,
    ) -> StorageResult<usize> {
        self.secure_prune_app_events_before(
            group_id_hex,
            cutoff_recorded_at,
            local_account_id_hex,
            mention_classifier,
        )
        .map(|outcome| outcome.pruned_messages)
    }

    pub fn secure_prune_app_events_before(
        &self,
        group_id_hex: &str,
        cutoff_recorded_at: u64,
        local_account_id_hex: &str,
        mention_classifier: &crate::app::chat_list::MentionClassifier<'_>,
    ) -> StorageResult<crate::app::timeline::SecurePruneAppEventsResult> {
        self.secure_prune_app_events(
            group_id_hex,
            SecurePruneAppEventsMode::RecordedBefore(cutoff_recorded_at),
            local_account_id_hex,
            mention_classifier,
            || {},
        )
    }

    /// Delete only app events whose durable source-epoch retention decision
    /// has expired at or before `now`. Logical deletion and its result commit
    /// with a durable checkpoint intent. Checkpoint contention is reported as
    /// `erasure_pending`, and a retry can complete erasure without losing
    /// counts or media hashes.
    pub fn secure_prune_expired_app_events(
        &self,
        group_id_hex: &str,
        now: u64,
        local_account_id_hex: &str,
        mention_classifier: &crate::app::chat_list::MentionClassifier<'_>,
    ) -> StorageResult<crate::app::timeline::SecurePruneAppEventsResult> {
        self.secure_prune_expired_app_events_with_commit(
            group_id_hex,
            now,
            local_account_id_hex,
            mention_classifier,
            || {},
        )
    }

    /// Like [`Self::secure_prune_expired_app_events`], but calls `on_commit`
    /// as soon as a transaction that pruned messages commits, before restoring
    /// `secure_delete` or checkpointing the WAL. The callback runs while the
    /// storage connection is locked and must not call back into storage.
    pub fn secure_prune_expired_app_events_with_commit(
        &self,
        group_id_hex: &str,
        now: u64,
        local_account_id_hex: &str,
        mention_classifier: &crate::app::chat_list::MentionClassifier<'_>,
        on_commit: impl Fn(),
    ) -> StorageResult<crate::app::timeline::SecurePruneAppEventsResult> {
        self.secure_prune_app_events(
            group_id_hex,
            SecurePruneAppEventsMode::ExpiredAt(now),
            local_account_id_hex,
            mention_classifier,
            on_commit,
        )
    }

    /// Delete expired app events at or before `now` while preserving any row
    /// still protected as unread (and its `kind IN (7, 1009, 1018)` modifiers).
    pub fn secure_prune_read_expired_app_events(
        &self,
        group_id_hex: &str,
        now: u64,
        local_account_id_hex: &str,
        mention_classifier: &crate::app::chat_list::MentionClassifier<'_>,
    ) -> StorageResult<crate::app::timeline::SecurePruneAppEventsResult> {
        self.secure_prune_read_expired_app_events_with_commit(
            group_id_hex,
            now,
            local_account_id_hex,
            mention_classifier,
            || {},
        )
    }

    /// Like [`Self::secure_prune_read_expired_app_events`], invoking
    /// `on_commit` as soon as a pruning transaction commits.
    pub fn secure_prune_read_expired_app_events_with_commit(
        &self,
        group_id_hex: &str,
        now: u64,
        local_account_id_hex: &str,
        mention_classifier: &crate::app::chat_list::MentionClassifier<'_>,
        on_commit: impl Fn(),
    ) -> StorageResult<crate::app::timeline::SecurePruneAppEventsResult> {
        self.secure_prune_app_events(
            group_id_hex,
            SecurePruneAppEventsMode::ReadExpiredAt(now),
            local_account_id_hex,
            mention_classifier,
            on_commit,
        )
    }

    /// Scrub deleted `app_events` rows (and dependent edits/media references)
    /// whose authorizing `kind: 5` delete or `kind: 4891` removal has settled
    /// strictly before `settled_before_epoch`, and retire unreferenced
    /// `retention_managed = 1` media epoch secrets strictly before
    /// `retire_media_before_epoch`.
    ///
    /// Takes a read-only fast path when no unscrubbed targets, retireable
    /// secrets, or pending WAL checkpoint intents exist.
    pub fn scrub_settled_deleted_app_events(
        &self,
        group_id_hex: &str,
        settled_before_epoch: Option<u64>,
        retire_media_before_epoch: Option<u64>,
    ) -> StorageResult<crate::app::timeline::ScrubDeletedAppEventsResult> {
        self.scrub_deleted_app_events_with(
            group_id_hex,
            "scrub_settled_deleted_app_events",
            |tx| {
                crate::app::timeline::scrub::has_settled_scrub_work_tx(
                    tx,
                    group_id_hex,
                    settled_before_epoch,
                    retire_media_before_epoch,
                )
            },
            |tx| {
                crate::app::timeline::scrub::scrub_settled_deleted_app_events_tx(
                    tx,
                    group_id_hex,
                    settled_before_epoch,
                    retire_media_before_epoch,
                )
            },
        )
    }

    /// Immediately scrub the authorized targets (and dependent edits/media
    /// references) of a specific `kind: 5` or `kind: 4891` control, used when
    /// the local user publishes a delete/removal. Media epoch secrets are only
    /// retired for epochs strictly before `retire_media_before_epoch`.
    pub fn scrub_deleted_app_events_by_control(
        &self,
        group_id_hex: &str,
        control_message_id_hex: &str,
        retire_media_before_epoch: Option<u64>,
    ) -> StorageResult<crate::app::timeline::ScrubDeletedAppEventsResult> {
        self.scrub_deleted_app_events_with(
            group_id_hex,
            "scrub_deleted_app_events_by_control",
            |tx| {
                crate::app::timeline::scrub::has_control_scrub_work_tx(
                    tx,
                    group_id_hex,
                    control_message_id_hex,
                    retire_media_before_epoch,
                )
            },
            |tx| {
                crate::app::timeline::scrub::scrub_deleted_app_events_by_control_tx(
                    tx,
                    group_id_hex,
                    control_message_id_hex,
                    retire_media_before_epoch,
                )
            },
        )
    }

    /// Cheap PK lookup returning `true` when `(group_id_hex, message_id_hex)`
    /// stores a non-invalidated `kind: 5` delete or `kind: 4891` admin removal.
    pub fn is_delete_or_remove_app_event(
        &self,
        group_id_hex: &str,
        message_id_hex: &str,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.lock()?
            .query_row_cached(
                "SELECT EXISTS(
                    SELECT 1 FROM app_events
                    WHERE group_id_hex = ?1
                      AND message_id_hex = ?2
                      AND kind IN (5, 4891)
                      AND invalidated = 0
                 )",
                params![group_id_hex.as_ref(), message_id_hex],
                |row| row.get(0),
            )
            .storage()
    }

    fn scrub_deleted_app_events_with(
        &self,
        group_id_hex: &str,
        method: &'static str,
        has_work: impl Fn(&rusqlite::Connection) -> StorageResult<bool>,
        scrub: impl Fn(
            &rusqlite::Connection,
        ) -> StorageResult<crate::app::timeline::ScrubDeletedAppEventsResult>,
    ) -> StorageResult<crate::app::timeline::ScrubDeletedAppEventsResult> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let (work_needed, pending_intent) = self.connection.with_deferred_read_only(|conn| {
            let work = has_work(conn)?;
            let pending =
                secure_delete_intent(conn, SECURE_DELETE_SCRUB_OPERATION, &group_id_hex)?.is_some();
            Ok((work, pending))
        })?;
        if !work_needed && !pending_intent {
            return Ok(crate::app::timeline::ScrubDeletedAppEventsResult::default());
        }
        let mut outcome = if work_needed {
            run_with_secure_delete_immediate_tx_with_commit(
                &self.connection,
                |tx| {
                    let outcome = scrub(tx)?;
                    if outcome.did_work() {
                        merge_checkpoint_intent_tx(
                            tx,
                            SECURE_DELETE_SCRUB_OPERATION,
                            &group_id_hex,
                            &outcome,
                            |merged, other| {
                                merged.merge_from(other);
                                merged.erasure_pending = false;
                            },
                        )?;
                    }
                    Ok(outcome)
                },
                |_| {},
            )?
        } else {
            crate::app::timeline::ScrubDeletedAppEventsResult::default()
        };
        let released_media_files = std::mem::take(&mut outcome.released_media_files);
        let finish = finish_secure_delete_checkpoint_intent::<
            crate::app::timeline::ScrubDeletedAppEventsResult,
        >(self, SECURE_DELETE_SCRUB_OPERATION, &group_id_hex)?;
        let mut final_outcome = finish.result.unwrap_or(outcome);
        final_outcome.released_media_files = released_media_files;
        final_outcome.erasure_pending = finish.erasure_pending;
        if final_outcome.did_work() {
            tracing::debug!(
                target: "storage_sqlite::app::account_projection",
                method = method,
                scrubbed_events = final_outcome.scrubbed_events,
                pruned_media_epoch_secrets = final_outcome.pruned_media_epoch_secrets,
                "scrubbed deleted app events"
            );
        }
        Ok(final_outcome)
    }

    /// Drop one own send that reached no one, at the user's request: its
    /// source row, edits, media references and timeline row, securely, as
    /// retention drops an expired message. Nothing is published. `None` when
    /// the row is not a failed own send (delivered, pending, confirmed by a
    /// peer's reaction, or gone); nothing changes then. Whether the engine
    /// still holds the send is the caller's question: this store cannot see it.
    pub fn discard_failed_send(
        &self,
        group_id_hex: &str,
        message_id_hex: &str,
        local_account_id_hex: &str,
        mention_classifier: &crate::app::chat_list::MentionClassifier<'_>,
    ) -> StorageResult<
        Option<(
            crate::app::timeline::SecurePruneAppEventsResult,
            crate::app::timeline::TimelineProjectionUpdate,
        )>,
    > {
        let (outcome, update) = self.secure_prune_with(
            group_id_hex,
            "discard_failed_send",
            || {},
            |tx| {
                Ok(
                    match crate::app::timeline::discard_failed_send_tx(
                        tx,
                        group_id_hex,
                        message_id_hex,
                        local_account_id_hex,
                        mention_classifier,
                    )? {
                        Some((outcome, update)) => (outcome, Some(update)),
                        None => (Default::default(), None),
                    },
                )
            },
        )?;
        Ok(update.map(|update| (outcome, update)))
    }

    /// Groups whose last retention prune committed but whose secure WAL
    /// checkpoint is still pending (`erasure_pending`). A later secure prune
    /// of the group retries the checkpoint even when no expired rows remain,
    /// so retention scheduling must keep these groups due (mdk#4708).
    pub fn groups_with_pending_retention_erasure(&self) -> StorageResult<Vec<String>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT scope FROM secure_delete_checkpoint_intents
                 WHERE operation_kind = ?1 ORDER BY scope",
            )
            .storage()?;
        stmt.query_map([SECURE_DELETE_RETENTION_OPERATION], |row| row.get(0))
            .storage()?
            .collect::<Result<Vec<String>, _>>()
            .storage()
    }

    /// Retry only the secure WAL checkpoint for a group's pending
    /// retention erasure, without pruning any rows. Preserves the
    /// caller's sweep deferral gates (clock skew, unread) while still
    /// recovering the eviction hashes the original prune reported.
    pub fn retry_pending_retention_erasure(
        &self,
        group_id_hex: &str,
    ) -> StorageResult<crate::app::timeline::SecurePruneAppEventsResult> {
        let finish = finish_secure_delete_checkpoint_intent::<
            crate::app::timeline::SecurePruneAppEventsResult,
        >(self, SECURE_DELETE_RETENTION_OPERATION, group_id_hex)?;
        let mut outcome = finish.result.unwrap_or_default();
        outcome.erasure_pending = finish.erasure_pending;
        Ok(outcome)
    }

    fn secure_prune_app_events(
        &self,
        group_id_hex: &str,
        mode: SecurePruneAppEventsMode,
        local_account_id_hex: &str,
        mention_classifier: &crate::app::chat_list::MentionClassifier<'_>,
        on_commit: impl Fn(),
    ) -> StorageResult<crate::app::timeline::SecurePruneAppEventsResult> {
        self.secure_prune_with(group_id_hex, mode.trace_method(), on_commit, |tx| {
            let outcome = crate::app::timeline::secure_prune_app_events_tx(
                tx,
                group_id_hex,
                mode,
                local_account_id_hex,
                mention_classifier,
            )?;
            Ok((outcome, ()))
        })
        .map(|(outcome, ())| outcome)
    }

    /// Run one secure prune transaction and its durable checkpoint intent.
    /// `prune` may run more than once when the database is busy.
    fn secure_prune_with<T>(
        &self,
        group_id_hex: &str,
        method: &'static str,
        on_commit: impl Fn(),
        prune: impl Fn(
            &rusqlite::Connection,
        ) -> StorageResult<(crate::app::timeline::SecurePruneAppEventsResult, T)>,
    ) -> StorageResult<(crate::app::timeline::SecurePruneAppEventsResult, T)> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let (outcome, value) = run_with_secure_delete_immediate_tx_with_commit(
            &self.connection,
            |tx| {
                let (outcome, value) = prune(tx)?;
                if outcome.pruned_messages > 0 || outcome.pruned_media_epoch_secrets > 0 {
                    merge_checkpoint_intent_tx(
                        tx,
                        SECURE_DELETE_RETENTION_OPERATION,
                        &group_id_hex,
                        &outcome,
                        MergeCheckpointResult::merge_from,
                    )?;
                }
                Ok((outcome, value))
            },
            |(outcome, _)| {
                if outcome.pruned_messages != 0 {
                    on_commit();
                }
            },
        )?;
        let finish = finish_secure_delete_checkpoint_intent::<
            crate::app::timeline::SecurePruneAppEventsResult,
        >(self, SECURE_DELETE_RETENTION_OPERATION, &group_id_hex)?;
        let mut outcome = finish.result.unwrap_or(outcome);
        outcome.erasure_pending = finish.erasure_pending;
        if outcome.pruned_media_epoch_secrets > 0 {
            tracing::debug!(
                target: "storage_sqlite::app::account_projection",
                method = method,
                pruned_media_epoch_secrets = outcome.pruned_media_epoch_secrets,
                "retired encrypted-media epoch secrets after final retained references expired"
            );
        }
        Ok((outcome, value))
    }

    pub fn account_import_marker(&self, name: &str) -> StorageResult<bool> {
        let exists = self
            .lock()?
            .query_row_cached(
                "SELECT 1 FROM account_import_markers WHERE name = ?1",
                params![name],
                |_| Ok(()),
            )
            .optional()
            .storage()?
            .is_some();
        Ok(exists)
    }

    pub fn mark_account_import_complete(&self, name: &str) -> StorageResult<()> {
        self.lock()?
            .execute_cached(
                "INSERT INTO account_import_markers (name, completed_at_unix_seconds)
                 VALUES (?1, ?2)
                 ON CONFLICT(name) DO UPDATE SET
                    completed_at_unix_seconds = excluded.completed_at_unix_seconds",
                params![name, unix_now_seconds_i64()],
            )
            .storage()?;
        Ok(())
    }
}

/// Clamp a cursor timestamp to `now + max_future_skew_secs`.
///
/// This is the single definition of the future-skew clamp for the persisted
/// `last_transport_timestamp` column: the app layer applies it at ingest time
/// (marmot-app's `clamped_transport_cursor`) and
/// [`merged_transport_timestamp`] applies it to both sides of the save-time
/// merge. The bound is caller policy; this crate only enforces the arithmetic.
pub fn clamp_to_max_future_skew(timestamp: u64, now: u64, max_future_skew_secs: u64) -> u64 {
    timestamp.min(now.saturating_add(max_future_skew_secs))
}

/// Merge the stored and snapshot `last_transport_timestamp` into the value a
/// save may persist. Every arm is deliberate:
///
/// - `(None, None)` — nothing to persist; stays `None`.
/// - `(None, Some(snapshot))` — a fresh store adopts the snapshot cursor,
///   clamped to `now + max_future_skew_secs`, so a cursor poisoned above the
///   ceiling (mdk#182) is never persisted.
/// - `(Some(stored), None)` — a save that never learned a cursor is
///   cursor-neutral: the stored value passes through unchanged, never clamped
///   or otherwise moved. Healing a poisoned stored value is the job of a save
///   that *did* learn a cursor (the arm below); a cursor-less save must not
///   move durable state at all.
/// - `(Some(stored), Some(snapshot))` — both sides are clamped to
///   `now + max_future_skew_secs` via [`clamp_to_max_future_skew`], then the
///   max wins. Clamping the *stored* side at save-time `now` is what heals a
///   cursor poisoned above the ceiling instead of letting it win the max
///   forever.
fn merged_transport_timestamp(
    stored: Option<u64>,
    snapshot: Option<u64>,
    now: u64,
    max_future_skew_secs: u64,
) -> Option<u64> {
    match (stored, snapshot) {
        (None, None) => None,
        (None, Some(snapshot)) => Some(clamp_to_max_future_skew(
            snapshot,
            now,
            max_future_skew_secs,
        )),
        (Some(stored), None) => Some(stored),
        (Some(stored), Some(snapshot)) => Some(
            clamp_to_max_future_skew(stored, now, max_future_skew_secs).max(
                clamp_to_max_future_skew(snapshot, now, max_future_skew_secs),
            ),
        ),
    }
}

/// Run `op` inside an `IMMEDIATE` transaction with `PRAGMA secure_delete = ON`
/// enabled beforehand, retrying on `SQLITE_BUSY` and restoring the previous
/// pragma value under the same connection lock.
///
/// `secure_delete` must be ON *before* the transaction begins: SQLite does not
/// guarantee zero-on-free for pages freed in the same transaction that toggles
/// the pragma. Holding the connection mutex across save/set/commit/restore
/// keeps concurrent operations from observing a temporary `ON` value.
///
/// When called inside an enclosing `with_secure_delete_transaction` on the same
/// thread, this helper verifies `PRAGMA secure_delete` is already ON and joins
/// the enclosing transaction via a savepoint. Any caller that joins an
/// enclosing transaction MUST defer WAL checkpoint truncation via
/// `SharedConnection::after_commit` rather than checkpointing inline while the
/// outer write transaction is still open.
pub(crate) fn run_with_secure_delete_immediate_tx<T>(
    connection: &SharedConnection,
    op: impl Fn(&rusqlite::Connection) -> StorageResult<T>,
) -> StorageResult<T> {
    if connection.is_current_thread_transaction_owner() {
        return connection.with_savepoint(|| {
            let conn = connection.lock()?;
            if secure_delete_pragma(&conn)? == 0 {
                return Err(StorageError::Backend(
                    "secure-delete wipe requires PRAGMA secure_delete = ON before BEGIN".into(),
                ));
            }
            op(&conn)
        });
    }
    run_with_secure_delete_immediate_tx_with_commit(connection, |tx| op(tx), |_| {})
}

fn run_with_secure_delete_immediate_tx_with_commit<T>(
    connection: &SharedConnection,
    op: impl Fn(&rusqlite::Transaction<'_>) -> StorageResult<T>,
    after_commit: impl Fn(&T),
) -> StorageResult<T> {
    retry_on_busy(|| {
        let mut conn = connection.lock()?;
        let original = secure_delete_pragma(&conn)?;
        conn.execute_batch("PRAGMA secure_delete = ON;").storage()?;
        let outcome = (|| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .storage()?;
            let value = op(&tx)?;
            tx.commit().storage()?;
            after_commit(&value);
            Ok(value)
        })();
        let restore = restore_secure_delete_pragma(&conn, original);
        combine_secure_delete_operation_and_restore(outcome, restore)
    })
}

fn secure_delete_pragma(conn: &Connection) -> StorageResult<i64> {
    conn.query_row_cached("PRAGMA secure_delete", [], |row| row.get(0))
        .storage()
}

fn restore_secure_delete_pragma(conn: &Connection, original: i64) -> StorageResult<()> {
    conn.execute_batch(&format!("PRAGMA secure_delete = {original};"))
        .storage()
}

fn combine_secure_delete_operation_and_restore<T>(
    operation: StorageResult<T>,
    restore: StorageResult<()>,
) -> StorageResult<T> {
    match operation {
        Ok(value) => {
            if restore.is_err() {
                // The transaction has already committed. Leaving secure_delete
                // enabled on this connection is fail-safe; surfacing an error
                // here would falsely tell callers that the deletion did not
                // happen and could make them restore stale projection state.
                tracing::warn!(
                    target: "storage_sqlite::app::account_projection",
                    method = "combine_secure_delete_operation_and_restore",
                    "secure-delete pragma restoration failed after committed operation"
                );
            }
            Ok(value)
        }
        Err(error) => {
            let _ = restore;
            Err(error)
        }
    }
}

fn secure_delete_intent(
    conn: &Connection,
    operation_kind: &str,
    scope: &str,
) -> StorageResult<Option<SecureDeleteIntent>> {
    let scope = canonical_group_id_hex(scope);
    conn.query_row_cached(
        "SELECT intent_nonce, result_json
         FROM secure_delete_checkpoint_intents
         WHERE operation_kind = ?1 AND scope = ?2",
        params![operation_kind, scope.as_ref()],
        |row| {
            Ok(SecureDeleteIntent {
                nonce: row.get(0)?,
                result_json: row.get(1)?,
            })
        },
    )
    .optional()
    .storage()
}

fn upsert_secure_delete_intent_tx(
    tx: &Connection,
    operation_kind: &str,
    scope: &str,
    result_json: &str,
) -> StorageResult<()> {
    let scope = canonical_group_id_hex(scope);
    tx.execute_cached(
        "INSERT INTO secure_delete_checkpoint_intents (
            operation_kind, scope, intent_nonce, result_json
         ) VALUES (?1, ?2, randomblob(16), ?3)
         ON CONFLICT(operation_kind, scope) DO UPDATE SET
            intent_nonce = randomblob(16),
            result_json = excluded.result_json",
        params![operation_kind, scope.as_ref(), result_json],
    )
    .storage()?;
    Ok(())
}

fn merge_checkpoint_intent_tx<T>(
    tx: &Connection,
    operation: &str,
    group_id_hex: &str,
    new_result: &T,
    merge: impl Fn(&mut T, T),
) -> StorageResult<()>
where
    T: Clone + Default + Serialize + serde::de::DeserializeOwned,
{
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    let mut merged = T::default();
    if let Some(intent) = secure_delete_intent(tx, operation, &group_id_hex)? {
        let existing = serde_json::from_str(&intent.result_json)
            .map_err(|error| StorageError::Serialization(error.to_string()))?;
        merge(&mut merged, existing);
    }
    merge(&mut merged, new_result.clone());
    let result_json = serde_json::to_string(&merged)
        .map_err(|error| StorageError::Serialization(error.to_string()))?;
    upsert_secure_delete_intent_tx(tx, operation, &group_id_hex, &result_json)
}

pub(crate) fn merge_local_group_delete_intent_tx(
    tx: &Connection,
    group_id_hex: &str,
    deleted_rows: usize,
) -> StorageResult<()> {
    merge_checkpoint_intent_tx(
        tx,
        SECURE_DELETE_LOCAL_GROUP_OPERATION,
        group_id_hex,
        &DeleteLocalGroupDataResult {
            deleted_rows,
            ..Default::default()
        },
        MergeCheckpointResult::merge_from,
    )
}

pub(crate) fn finish_secure_delete_checkpoint_intent<T>(
    storage: &SqliteAppStorage,
    operation_kind: &str,
    scope: &str,
) -> StorageResult<SecureDeleteCheckpointFinish<T>>
where
    T: serde::de::DeserializeOwned,
{
    let scope = canonical_group_id_hex(scope);
    let mut last_result = None;
    for _ in 0..8 {
        let mut conn = storage.lock()?;
        let Some(intent) = secure_delete_intent(&conn, operation_kind, &scope)? else {
            return Ok(SecureDeleteCheckpointFinish {
                result: None,
                erasure_pending: false,
            });
        };
        let result = serde_json::from_str::<T>(&intent.result_json)
            .map_err(|error| StorageError::Serialization(error.to_string()))?;
        match checkpoint_wal_truncate_after_secure_delete(&conn) {
            Ok(()) => {}
            Err(StorageError::Busy(_)) => {
                return Ok(SecureDeleteCheckpointFinish {
                    result: Some(result),
                    erasure_pending: true,
                });
            }
            Err(error) => return Err(error),
        }
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .storage()?;
        let deleted = tx
            .execute_cached(
                "DELETE FROM secure_delete_checkpoint_intents
                 WHERE operation_kind = ?1 AND scope = ?2
                   AND intent_nonce = ?3",
                params![operation_kind, scope.as_ref(), &intent.nonce],
            )
            .storage()?;
        if deleted == 0 {
            last_result = Some(result);
            continue;
        }
        tx.commit().storage()?;
        return Ok(SecureDeleteCheckpointFinish {
            result: Some(result),
            erasure_pending: false,
        });
    }
    Ok(SecureDeleteCheckpointFinish {
        result: last_result,
        erasure_pending: true,
    })
}

fn checkpoint_wal_truncate_after_secure_delete(conn: &ConnectionGuard<'_>) -> StorageResult<()> {
    retry_on_busy(|| {
        let (busy, _log_frames, _checkpointed_frames) = conn.checkpoint_truncate().storage()?;
        if busy == 0 {
            Ok(())
        } else {
            Err(StorageError::Busy(
                "secure-delete WAL checkpoint could not truncate while readers are active"
                    .to_owned(),
            ))
        }
    })
}

/// #762: load ALL account-group components in one ordered query, bucketed by
/// group in Rust, instead of an N+1 per-group query during full-projection load.
/// Ordered by `(group_id_hex, component_id)` so each group's components keep
/// `component_id` order (matching the prior per-group `ORDER BY component_id`).
fn all_account_group_components(
    conn: &rusqlite::Connection,
    group_id_hex: Option<&str>,
) -> StorageResult<std::collections::HashMap<String, Vec<StoredAccountGroupComponent>>> {
    let mut statement = conn
        .prepare_cached(&format!(
            "SELECT group_id_hex, component_id, component_name, component_data_hex
             FROM account_group_app_components
             {}
             ORDER BY group_id_hex, component_id",
            group_filter(group_id_hex),
        ))
        .storage()?;
    let rows = statement
        .query_map(params_from_iter(group_id_hex), |row| {
            Ok((
                row.get::<_, String>(0)?,
                StoredAccountGroupComponent {
                    component_id: i64_to_u16(row.get(1)?, 1)?,
                    component_name: row.get(2)?,
                    component_data_hex: row.get(3)?,
                },
            ))
        })
        .storage()?;
    let mut by_group: std::collections::HashMap<String, Vec<StoredAccountGroupComponent>> =
        std::collections::HashMap::new();
    for row in rows {
        let (group_id_hex, component) = row.storage()?;
        by_group.entry(group_id_hex).or_default().push(component);
    }
    Ok(by_group)
}

/// Deletes text keys that exist in a scoped query but are absent from
/// `retained_keys`.
///
/// The retained set is never bound into SQL: `NOT IN` cannot be safely split
/// into chunks because each partial statement would delete keys retained by a
/// later chunk. Instead, this queries existing keys, computes the stale set in
/// Rust, and chunk-deletes that stale set with positive `IN` predicates.
pub(super) fn delete_stale_text_keys(
    conn: &Connection,
    existing_keys_sql: &str,
    existing_keys_params: &[Value],
    delete_sql_prefix: &str,
    delete_prefix_params: &[Value],
    retained_keys: &std::collections::HashSet<&str>,
) -> StorageResult<usize> {
    let existing_keys = query_rows(
        conn,
        existing_keys_sql,
        params_from_iter(existing_keys_params),
        |row| row.get::<_, String>(0),
    )?;

    let stale_keys = existing_keys
        .into_iter()
        .filter(|key| !retained_keys.contains(key.as_str()))
        .collect::<Vec<_>>();
    let mut deleted = 0;
    let key_chunk_size = SQLITE_BIND_PARAMETER_CHUNK
        .checked_sub(delete_prefix_params.len())
        .filter(|size| *size > 0)
        .ok_or_else(|| {
            StorageError::Backend(
                "stale-key delete prefix exceeds SQLite bind-parameter budget".to_owned(),
            )
        })?;
    for chunk in stale_keys.chunks(key_chunk_size) {
        let placeholders = std::iter::repeat_n("?", chunk.len())
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!("{delete_sql_prefix} ({placeholders})");
        let values = delete_prefix_params
            .iter()
            .map(|value| value as &dyn rusqlite::ToSql)
            .chain(chunk.iter().map(|key| key as &dyn rusqlite::ToSql));
        deleted += conn
            .execute_cached(&sql, params_from_iter(values))
            .storage()?;
    }
    Ok(deleted)
}

fn delete_stale_group_components(
    tx: &Connection,
    group_id_hex: &str,
    components: &[StoredAccountGroupComponent],
) -> StorageResult<()> {
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    if components.is_empty() {
        tx.execute_cached(
            "DELETE FROM account_group_app_components WHERE group_id_hex = ?1",
            params![group_id_hex.as_ref()],
        )
        .storage()?;
        return Ok(());
    }
    let existing_ids = query_rows(
        tx,
        "SELECT component_id FROM account_group_app_components WHERE group_id_hex = ?1",
        params![group_id_hex.as_ref()],
        |row| row.get::<_, i64>(0),
    )?;
    let retained_ids = components
        .iter()
        .map(|component| i64::from(component.component_id))
        .collect::<std::collections::HashSet<_>>();
    let stale_ids = existing_ids
        .into_iter()
        .filter(|id| !retained_ids.contains(id))
        .collect::<Vec<_>>();
    for chunk in stale_ids.chunks(SQLITE_BIND_PARAMETER_CHUNK - 1) {
        let placeholders = std::iter::repeat_n("?", chunk.len())
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "DELETE FROM account_group_app_components
             WHERE group_id_hex = ?
               AND component_id IN ({placeholders})"
        );
        let group = group_id_hex.as_ref();
        let values = std::iter::once(&group as &dyn rusqlite::ToSql)
            .chain(chunk.iter().map(|id| id as &dyn rusqlite::ToSql));
        tx.execute_cached(&sql, params_from_iter(values))
            .storage()?;
    }
    Ok(())
}

fn upsert_group_component(
    tx: &Connection,
    group_id_hex: &str,
    component: &StoredAccountGroupComponent,
    now: i64,
) -> StorageResult<()> {
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    tx.execute_cached(
        "INSERT INTO account_group_app_components (
            group_id_hex, component_id, component_name, component_data_hex, updated_at
         )
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(group_id_hex, component_id) DO UPDATE SET
            component_name = excluded.component_name,
            component_data_hex = excluded.component_data_hex,
            updated_at = excluded.updated_at
         WHERE account_group_app_components.component_name IS NOT excluded.component_name
            OR account_group_app_components.component_data_hex IS NOT excluded.component_data_hex",
        params![
            group_id_hex.as_ref(),
            i64::from(component.component_id),
            &component.component_name,
            &component.component_data_hex,
            now
        ],
    )
    .storage()?;
    Ok(())
}

fn app_message_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredAppMessageRecord> {
    let retention_seconds = row
        .get::<_, Option<i64>>(8)?
        .and_then(|seconds| seconds.try_into().ok());
    let retention_expires_at = row
        .get::<_, Option<i64>>(9)?
        .and_then(|expires_at| expires_at.try_into().ok());
    let authority = if row.get::<_, i64>(15)? == 2 {
        let context = row.get::<_, Vec<u8>>(16)?;
        let source_context = context.try_into().map_err(|_| {
            rusqlite::Error::FromSqlConversionFailure(
                16,
                Type::Blob,
                Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "invalid source authority context length",
                )),
            )
        })?;
        Some(cgka_traits::app_event::AppMessageAuthority {
            source_context,
            moderation_grant: row.get::<_, i64>(13)? != 0,
        })
    } else {
        None
    };
    Ok(StoredAppMessageRecord {
        authority,
        message_id_hex: row.get(0)?,
        direction: row.get(1)?,
        group_id_hex: row.get(2)?,
        sender: row.get(3)?,
        plaintext: row.get(4)?,
        kind: row.get::<_, i64>(5)?.try_into().unwrap_or_default(),
        tags: crate::app::timeline::app_event_tags(row, 6)?,
        source_epoch: row
            .get::<_, Option<i64>>(7)?
            .and_then(|value| value.try_into().ok()),
        retention: retention_seconds.map(|retention_seconds| {
            cgka_traits::app_event::AppMessageRetentionDecision {
                retention_seconds,
                expires_at: retention_expires_at,
            }
        }),
        recorded_at: row.get::<_, i64>(10)?.try_into().unwrap_or_default(),
        received_at: row.get::<_, i64>(11)?.try_into().unwrap_or_default(),
        insert_order: row.get::<_, i64>(12)?,
        moderation_grant: row.get::<_, i64>(13)? != 0,
        invalidated: row.get::<_, i64>(14)? != 0,
    })
}

fn i64_to_u16(value: i64, column: usize) -> rusqlite::Result<u16> {
    u16::try_from(value).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(column, Type::Integer, Box::new(err))
    })
}

fn members_by_group(
    conn: &Connection,
    table: &str,
    group_id_hex: Option<&str>,
) -> StorageResult<HashMap<String, Vec<String>>> {
    let mut statement = conn
        .prepare_cached(&format!(
            "SELECT group_id_hex, member_id_hex
             FROM {table}
             {}
             ORDER BY group_id_hex, member_id_hex",
            group_filter(group_id_hex),
        ))
        .storage()?;
    let rows = statement
        .query_map(params_from_iter(group_id_hex), |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .storage()?;
    let mut members_by_group = HashMap::new();
    for row in rows {
        let (group_id_hex, member_id_hex) = row.storage()?;
        members_by_group
            .entry(group_id_hex)
            .or_insert_with(Vec::new)
            .push(member_id_hex);
    }
    Ok(members_by_group)
}

fn persist_direct_conversation_members(group: &StoredAccountGroup) -> bool {
    group.profile_name.trim().is_empty()
        && group
            .direct_member_ids_hex
            .as_ref()
            .is_some_and(|ids| ids.len() == 2)
}

pub(crate) fn replace_direct_conversation_members_tx(
    conn: &Connection,
    group_id_hex: &str,
    member_ids_hex: Option<&[String]>,
    persist_direct: bool,
) -> StorageResult<()> {
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    conn.execute_cached(
        "DELETE FROM direct_conversation_members WHERE group_id_hex = ?1",
        params![group_id_hex.as_ref()],
    )
    .storage()?;
    if !persist_direct {
        return Ok(());
    }
    let Some(member_ids_hex) = member_ids_hex else {
        return Ok(());
    };
    let member_ids_hex = member_ids_hex
        .iter()
        .map(|member_id_hex| member_id_hex.trim().to_ascii_lowercase())
        .filter(|member_id_hex| !member_id_hex.is_empty())
        .collect::<Vec<_>>();
    if member_ids_hex.len() != 2 {
        return Ok(());
    }
    for member_id_hex in member_ids_hex {
        conn.execute_cached(
            "INSERT OR IGNORE INTO direct_conversation_members (group_id_hex, member_id_hex)
             VALUES (?1, ?2)",
            params![group_id_hex.as_ref(), member_id_hex],
        )
        .storage()?;
    }
    Ok(())
}

// Separate SQL shapes keep keyed reads on the group-id indexes.
fn group_filter(group_id_hex: Option<&str>) -> &'static str {
    if group_id_hex.is_some() {
        return "WHERE group_id_hex = ?1";
    }
    ""
}

pub(crate) fn load_account_groups(
    conn: &Connection,
    group_id_hex: Option<&str>,
) -> StorageResult<Vec<StoredAccountGroup>> {
    let group_id_hex = canonical_group_id_hex_opt(group_id_hex);
    let group_id_hex = group_id_hex.as_deref();
    let raw_groups = query_rows(
        conn,
        &format!(
            "SELECT group_id_hex, endpoint, profile_name, profile_description,
                    image_hash_hex, image_key_hex, image_nonce_hex,
                    image_upload_key_hex, image_media_type, admin_keys_hex,
                    archived, pending_confirmation, welcomer_account_id_hex,
                    via_welcome_message_id_hex, nostr_routing_last_epoch,
                    prior_nostr_routes_json, self_membership, member_count, reinitialized
             FROM account_groups
             {}
             ORDER BY updated_at, group_id_hex",
            group_filter(group_id_hex),
        ),
        params_from_iter(group_id_hex),
        |row| {
            Ok(RawStoredAccountGroup {
                group_id_hex: row.get(0)?,
                endpoint: row.get(1)?,
                profile_name: row.get(2)?,
                profile_description: row.get(3)?,
                image_hash_hex: row.get(4)?,
                image_key_hex: row.get(5)?,
                image_nonce_hex: row.get(6)?,
                image_upload_key_hex: row.get(7)?,
                image_media_type: row.get(8)?,
                admin_keys_hex: row.get(9)?,
                archived: row.get::<_, i64>(10)? != 0,
                pending_confirmation: row.get::<_, i64>(11)? != 0,
                welcomer_account_id_hex: row.get(12)?,
                via_welcome_message_id_hex: row.get(13)?,
                nostr_routing_last_epoch: row.get(14)?,
                prior_nostr_routes_json: row.get(15)?,
                self_membership: SelfMembership::from_storage(&row.get::<_, String>(16)?),
                member_count: row.get(17)?,
                reinitialized: row.get::<_, i64>(18)? != 0,
            })
        },
    )?;

    let mut components_by_group = all_account_group_components(conn, group_id_hex)?;
    let mut direct_members = members_by_group(conn, "direct_conversation_members", group_id_hex)?;
    let mut presentation_members =
        members_by_group(conn, "chat_presentation_members", group_id_hex)?;
    let mut groups = Vec::with_capacity(raw_groups.len());
    for raw in raw_groups {
        let components = components_by_group
            .remove(&raw.group_id_hex)
            .unwrap_or_default();
        // Hidden ReInit predecessor stubs inserted for imported history lack
        // routing components and must not be returned by full account scans.
        if group_id_hex.is_none()
            && raw.reinitialized
            && components.is_empty()
            && conn
                .query_row_cached(
                    "SELECT EXISTS(
                        SELECT 1 FROM app_group_reinit_continuity
                        WHERE predecessor_group_id_hex = ?1
                    )",
                    params![&raw.group_id_hex],
                    |row| row.get::<_, bool>(0),
                )
                .storage()?
        {
            continue;
        }
        let prior_nostr_routes = serde_json::from_str(&raw.prior_nostr_routes_json)
            .map_err(|err| StorageError::Serialization(err.to_string()))?;
        let direct_member_ids_hex = direct_members.remove(&raw.group_id_hex);
        let presentation_member_ids_hex = presentation_members.remove(&raw.group_id_hex);
        groups.push(StoredAccountGroup {
            group_id_hex: raw.group_id_hex,
            endpoint: raw.endpoint,
            profile_name: raw.profile_name,
            profile_description: raw.profile_description,
            image_hash_hex: raw.image_hash_hex,
            image_key_hex: raw.image_key_hex,
            image_nonce_hex: raw.image_nonce_hex,
            image_upload_key_hex: raw.image_upload_key_hex,
            image_media_type: raw.image_media_type,
            admin_keys_hex: raw.admin_keys_hex,
            archived: raw.archived,
            pending_confirmation: raw.pending_confirmation,
            member_count: raw.member_count.and_then(|value| value.try_into().ok()),
            direct_member_ids_hex,
            presentation_member_ids_hex,
            welcomer_account_id_hex: raw.welcomer_account_id_hex,
            via_welcome_message_id_hex: raw.via_welcome_message_id_hex,
            nostr_routing_last_epoch: raw.nostr_routing_last_epoch.try_into().unwrap_or_default(),
            prior_nostr_routes,
            self_membership: raw.self_membership,
            reinitialized: raw.reinitialized,
            components,
        });
    }

    Ok(groups)
}

#[cfg(test)]
mod tests;
