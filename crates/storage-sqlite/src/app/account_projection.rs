use crate::base::connection::{
    CachedSql, ConnectionGuard, canonical_group_id_hex, canonical_group_id_hex_opt,
};
use crate::{
    SQLITE_BIND_PARAMETER_CHUNK, SqliteAppStorage, SqliteResultExt,
    base::connection::retry_on_busy, bool_i64, i64_to_u64, i64_to_usize, in_placeholders,
    optional_u64_to_i64, u64_to_i64, unix_now_ms, unix_now_seconds, unix_now_seconds_i64,
    usize_to_i64,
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

/// Whether a stored per-chat mute row is effective at `now_ms`.
///
/// Missing rows are unmuted, `NULL` means an indefinite mute, and finite
/// mutes expire exactly at their stored boundary.
pub(crate) fn chat_mute_is_effective(
    row_exists: bool,
    muted_until_ms: Option<i64>,
    now_ms: i64,
) -> bool {
    row_exists && muted_until_ms.is_none_or(|until| until > now_ms)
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
}

#[derive(Clone, Copy, Debug)]
enum SecurePruneAppEventsMode {
    RecordedBefore(u64),
    ExpiredAt(u64),
    ReadExpiredAt(u64),
}

impl SecurePruneAppEventsMode {
    fn trace_method(self) -> &'static str {
        match self {
            Self::RecordedBefore(_) => "secure_prune_app_events_before",
            Self::ExpiredAt(_) => "secure_prune_expired_app_events",
            Self::ReadExpiredAt(_) => "secure_prune_read_expired_app_events",
        }
    }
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
    /// raw-event replay ordering; see [`AppEventReplayCursor`]. Never used for
    /// cross-client display order (that is the materialized-timeline surface).
    pub insert_order: i64,
}

impl StoredAppMessageRecord {
    /// The raw-event replay cursor for this row (recovery ordering only).
    pub fn replay_cursor(&self) -> AppEventReplayCursor {
        AppEventReplayCursor {
            recorded_at: self.recorded_at,
            message_id_hex: self.message_id_hex.clone(),
            insert_order: self.insert_order,
        }
    }
}

/// Column list for [`SqliteAppStorage::app_messages`], decoded by
/// `app_message_from_row` (including resolved source authority at indexes 15–16).
const APP_EVENT_REPLAY_COLUMNS: &str = "message_id_hex, direction, group_id_hex, sender, plaintext, \
     kind, tags_json, source_epoch, retention_seconds, retention_expires_at, recorded_at, \
     received_at, insert_order, moderation_grant, invalidated, authority_state, \
     authority_context";

/// The ONE ascending order for the raw-event replay surface (recovery / lag
/// replay), shared by [`SqliteAppStorage::app_messages`] and — via
/// [`AppEventReplayCursor`]'s `Ord` — the runtime recovery watermark and
/// suppression, so the query order and the watermark cut-point can never drift
/// (#630, #736 boundary contract 1). This is the RAW-EVENT surface only: it is
/// NOT the materialized-timeline `(timeline_at, message_id_hex)` display order.
pub(crate) const APP_EVENT_REPLAY_ORDER_ASC: &str = "recorded_at, message_id_hex, insert_order";
/// Descending variant of [`APP_EVENT_REPLAY_ORDER_ASC`] for the newest-first
/// `LIMIT` window that a bounded replay materializes before re-sorting ascending.
pub(crate) const APP_EVENT_REPLAY_ORDER_DESC: &str =
    "recorded_at DESC, message_id_hex DESC, insert_order DESC";

/// Total order over the RAW-EVENT replay surface: `(recorded_at, message_id_hex,
/// insert_order)`. `insert_order` is a LOCAL rowid, which is correct here because
/// this cursor is only ever a per-client recovery cut-point (the lag-recovery
/// watermark + suppression), never the cross-client user-visible timeline order.
/// The third field is load-bearing for unscoped (all-groups) recovery: the same
/// `message_id_hex` can appear in two groups (it is unique only per group — e.g.
/// a sender posting identical content to two groups in the same second), so a
/// two-field cut-point could wrongly suppress a genuinely-new same-second row.
/// This is the single canonical comparator behind #630; keep it byte-identical
/// to [`APP_EVENT_REPLAY_ORDER_ASC`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppEventReplayCursor {
    pub recorded_at: u64,
    pub message_id_hex: String,
    pub insert_order: i64,
}

impl Ord for AppEventReplayCursor {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.recorded_at
            .cmp(&other.recorded_at)
            .then_with(|| self.message_id_hex.cmp(&other.message_id_hex))
            .then_with(|| self.insert_order.cmp(&other.insert_order))
    }
}

impl PartialOrd for AppEventReplayCursor {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountNotificationSettings {
    pub account_label: String,
    pub account_id_hex: String,
    pub local_notifications_enabled: bool,
    pub native_push_enabled: bool,
}

/// Which messages in a chat may notify (mdk#4318). Independent of mute: a
/// mute silences the chat whatever its mode, and changing the mode never
/// touches the mute.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AccountChatNotificationMode {
    /// Every message may notify. A chat with no stored mode has this one.
    #[default]
    All,
    /// Only messages that mention this account directly may notify.
    DirectMentionsOnly,
}

impl AccountChatNotificationMode {
    fn to_db(self) -> i64 {
        match self {
            Self::All => 0,
            Self::DirectMentionsOnly => 1,
        }
    }

    /// Fails closed: an unknown value (corruption, or a downgrade after a
    /// newer mode) is a read error, not a silent widening to `All`.
    fn from_db(value: i64, column: usize) -> rusqlite::Result<Self> {
        match value {
            0 => Ok(Self::All),
            1 => Ok(Self::DirectMentionsOnly),
            other => Err(rusqlite::Error::FromSqlConversionFailure(
                column,
                Type::Integer,
                format!("unknown chat notification mode {other}").into(),
            )),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountChatNotificationSettings {
    pub group_id_hex: String,
    pub muted: bool,
    pub muted_until_ms: Option<i64>,
    /// When the mute last changed; the mode's changes do not move it.
    pub updated_at_ms: i64,
    pub mode: AccountChatNotificationMode,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountPushRegistration {
    pub account_label: String,
    pub account_id_hex: String,
    pub platform: u8,
    pub token_fingerprint: String,
    pub server_pubkey_hex: String,
    pub relay_hint: Option<String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub last_shared_at_ms: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountStoredPushRegistration {
    pub registration: AccountPushRegistration,
    pub token_bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountPendingPushRegistrationRemoval {
    pub group_id_hex: String,
    pub registration: AccountPushRegistration,
    pub last_attempted_at_ms: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountGroupPushToken {
    pub group_id_hex: String,
    pub member_id_hex: String,
    pub leaf_index: u32,
    pub platform: u8,
    pub token_fingerprint: String,
    pub server_pubkey_hex: String,
    pub relay_hint: Option<String>,
    pub encrypted_token: Vec<u8>,
    /// Owner-signed millisecond ordering stamp (high half of the primitive).
    pub owner_ts: i64,
    /// 128-hex BIP-340 signature by `member_id_hex` over the canonical record.
    pub owner_sig: String,
    /// `SHA-256(SignedRecord)` hex — the ordering tie-breaker. Stored so the
    /// engine-free storage layer can compare stamps without the crypto code.
    pub record_digest: String,
    pub updated_at_ms: i64,
}

/// A durable removal for one push record key. Its `(owner_ts, record_digest)`
/// stamp suppresses any record with a lower stamp for the same key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountGroupPushTokenTombstone {
    pub group_id_hex: String,
    pub member_id_hex: String,
    pub leaf_index: u32,
    pub platform: u8,
    pub server_pubkey_hex: String,
    /// Owner-signed millisecond ordering stamp of the removal.
    pub owner_ts: i64,
    /// `SHA-256(SignedRecord)` hex of the removal: the ordering tie-breaker.
    pub record_digest: String,
    /// The rest of the owner-signed removal, so any member can relay the
    /// tombstone unchanged in a kind 449. `None` for a tombstone written before
    /// migration 0118, which kept no signature and stays local-only.
    pub removal_proof: Option<AccountPushTokenRemovalProof>,
    pub created_at_ms: i64,
}

/// The removal fields a tombstone needs beyond its key and stamp to rebuild
/// the owner-signed removal entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountPushTokenRemovalProof {
    pub token_fingerprint: String,
    /// 128-hex BIP-340 signature by `member_id_hex` over the removal.
    pub owner_sig: String,
}

/// This device's push-token gossip state in one group, for its current
/// membership. The row goes when the device leaves or is removed, and with the
/// group's projection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountGroupPushGossipState {
    pub group_id_hex: String,
    /// When a Welcome installed this device's copy of the group, which opened
    /// its join window there. Set from then until the device announces once
    /// the window ends. `None` for a group this device created, for one
    /// joined before migration 0122, and once the window has closed.
    pub joining_since_ms: Option<i64>,
    /// When this device's join became final. `None` until recorded, and for a
    /// group joined before migration 0118.
    pub joined_at_ms: Option<i64>,
    /// Time counted toward the join window since the join completed: time
    /// during which this device could fetch the group's messages. Zero until
    /// the join completes and for a group with no window.
    pub join_window_counted_ms: i64,
    /// When this device last came to owe the group an announce besides the
    /// one that ends its join window: a send found the periodic one due, or
    /// it shared a new or changed record of its own. Each new debt raises it
    /// past the previous value, even if the clock went back. `None` when none
    /// is owed.
    pub announce_owed_at_ms: Option<i64>,
    /// When this device last announced in the group. `None` if it never has.
    pub last_announced_at_ms: Option<i64>,
    /// The device owes the group a push snapshot once its merged epoch passes
    /// this one: a Commit it published from this epoch adds leaves. `None`
    /// when nothing is owed.
    pub snapshot_owed_after_epoch: Option<u64>,
    /// Persisted random jitter draw for the current open join window so short
    /// mobile sessions do not re-roll their join window across restarts.
    pub join_window_jitter_draw: Option<u64>,
    /// Number of unresponded-announce retries sent since the last initial or
    /// non-retry announce.
    pub announce_retry_count: u32,
    /// When the next bounded retry for an unresponded announce is due (Unix ms),
    /// or `None` when no retry is pending.
    pub announce_retry_after_ms: Option<i64>,
}

/// Optional retry schedule update applied atomically when recording a published
/// push announce.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PushAnnounceRetryPlan {
    pub retry_count: u32,
    pub retry_after_ms: Option<i64>,
    /// When `Some(expected)`, apply the retry update only if the stored
    /// `announce_retry_after_ms` still matches `expected` so an outbox-delayed
    /// retry cannot re-arm a retry that an inbound repair reply already cleared.
    pub expected_retry_after_ms: Option<i64>,
}

/// Persisted top-3 responder repair ask waiting for catch-up, decision, or its
/// ranked reply slot across restarts and `Frozen` (NSE) wakes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredPushRepairAsk {
    pub group_id_hex: String,
    pub announcer_leaf_index: u32,
    pub gossip_version: u8,
    pub rank: u32,
    pub source_epoch: u64,
    pub have_prefixes: Vec<u8>,
    pub covered_json: String,
    pub decided_due_at_ms: Option<i64>,
    pub decided_lacking_json: Option<String>,
    pub created_at_ms: i64,
    pub claimed_at_ms: Option<i64>,
}

/// Atomic outcome of claiming one send step of a push repair reply before
/// emitting its intent on the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PushRepairClaimOutcome {
    /// Claim succeeded. `previous_replied_at_ms` holds the prior rate-limit
    /// timestamp when this call was the first claim for the reply, or `None`
    /// when continuing an already-claimed multi-list reply.
    Claimed { previous_replied_at_ms: Option<i64> },
    /// Rejected atomically in SQLite because a reply was already sent to this
    /// peer after `rate_limit_cutoff_ms`. Any pending ask for the peer was
    /// removed; callers should sync their in-memory cache to `replied_at_ms`.
    RateLimited { replied_at_ms: i64 },
    /// Rejected because the local device is no longer an active,
    /// non-reinitialized member of the group. Any pending ask was removed.
    GroupNotMember,
}

/// Persisted per-peer push repair reply timestamp enforcing the 24-hour repair
/// rate limit across restarts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredPushRepairReply {
    pub group_id_hex: String,
    pub announcer_leaf_index: u32,
    pub gossip_version: u8,
    pub replied_at_ms: i64,
}

/// Authenticated `0x647a` (`MLKEM768-X25519`) server KEM public key config bound
/// to `server_pubkey_hex`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountPushServerKemConfig {
    pub server_pubkey_hex: String,
    pub server_kem_pk: Vec<u8>,
    pub server_key_id_hex: String,
    pub updated_at_ms: i64,
}

/// Stored `marmot-push-v2` token record keyed by the canonical 6-tuple per group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountGroupPushTokenV2 {
    pub group_id_hex: String,
    pub member_id_hex: String,
    pub leaf_index: u32,
    pub leaf_instance_id_hex: String,
    pub leaf_sig_key_hash_hex: String,
    pub platform: u8,
    pub server_pubkey_hex: String,
    pub token_fingerprint: String,
    pub relay_hint: Option<String>,
    pub encrypted_token: Vec<u8>,
    pub owner_ts: u64,
    pub owner_sig: Vec<u8>,
    pub record_digest: String,
    pub updated_at_ms: i64,
    pub inactive_since_epoch: Option<u64>,
}

/// Stored `marmot-push-v2` removal tombstone keyed by the canonical 6-tuple per group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountGroupPushTokenTombstoneV2 {
    pub group_id_hex: String,
    pub member_id_hex: String,
    pub leaf_index: u32,
    pub leaf_instance_id_hex: String,
    pub leaf_sig_key_hash_hex: String,
    pub platform: u8,
    pub server_pubkey_hex: String,
    pub token_fingerprint: String,
    pub owner_ts: u64,
    pub owner_sig: Vec<u8>,
    pub record_digest: String,
    pub created_at_ms: i64,
    pub inactive_since_epoch: Option<u64>,
}

/// Canonical `(member_id, leaf_index, leaf_instance_id, leaf_sig_key_hash)`
/// binding present in a group's live ratchet tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountPushLeafBindingV2 {
    pub member_id_hex: String,
    pub leaf_index: u32,
    pub leaf_instance_id_hex: String,
    pub leaf_sig_key_hash_hex: String,
}

/// Summary of rollback-horizon v2 record and tombstone reconciliation for one group.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PushV2ReconcileOutcome {
    pub deactivated: usize,
    pub reactivated: usize,
    pub purged: usize,
}

fn projection_rows<T>(
    conn: &Connection,
    sql: &str,
    parameters: impl rusqlite::Params,
    read: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
) -> StorageResult<Vec<T>> {
    conn.prepare_cached(sql)
        .storage()?
        .query_map(parameters, read)
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()
}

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
        let rows = projection_rows(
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
        projection_rows(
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

        let seen_events = projection_rows(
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
            let rows = projection_rows(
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
        projection_rows(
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
        if let AppMessageRead::VisibleAfter(after) = read {
            conditions.push("insert_order > ?".into());
            values.push(Value::Integer(after));
            conditions.push(
                "(retention_expires_at IS NULL OR retention_expires_at > unixepoch())".into(),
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
        // The replay query and its lag-recovery watermark share the same order
        // (#630, #736). A limited replay selects the newest window first.
        let (order, reverse_page) = match (read, query.limit) {
            (AppMessageRead::VisibleAfter(_), _) => ("insert_order", false),
            (_, Some(_)) => (APP_EVENT_REPLAY_ORDER_DESC, true),
            (_, None) => (APP_EVENT_REPLAY_ORDER_ASC, false),
        };
        let mut sql = format!("SELECT {cols} FROM app_events {where_sql} ORDER BY {order}");
        if let Some(limit) = query.limit {
            sql.push_str(" LIMIT ?");
            values.push(Value::Integer(usize_to_i64(limit)?));
        }
        let mut records = projection_rows(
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
            retry_on_busy(|| {
                let mut conn = self.lock()?;
                let original = secure_delete_pragma(&conn)?;
                conn.execute_batch("PRAGMA secure_delete = ON;").storage()?;
                let scrub_outcome = (|| {
                    let tx = conn
                        .transaction_with_behavior(TransactionBehavior::Immediate)
                        .storage()?;
                    let outcome = scrub(&tx)?;
                    if outcome.did_work() {
                        merge_checkpoint_intent_tx(
                            &tx,
                            SECURE_DELETE_SCRUB_OPERATION,
                            &group_id_hex,
                            &outcome,
                            |merged, other| {
                                merged.merge_from(other);
                                merged.erasure_pending = false;
                            },
                        )?;
                    }
                    tx.commit().storage()?;
                    Ok(outcome)
                })();
                let restore = restore_secure_delete_pragma(&conn, original);
                combine_secure_delete_operation_and_restore(scrub_outcome, restore)
            })?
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

    fn secure_prune_app_events(
        &self,
        group_id_hex: &str,
        mode: SecurePruneAppEventsMode,
        local_account_id_hex: &str,
        mention_classifier: &crate::app::chat_list::MentionClassifier<'_>,
        on_commit: impl Fn(),
    ) -> StorageResult<crate::app::timeline::SecurePruneAppEventsResult> {
        self.secure_prune_with(group_id_hex, mode.trace_method(), on_commit, |tx| {
            let outcome = match mode {
                SecurePruneAppEventsMode::RecordedBefore(cutoff) => {
                    crate::app::timeline::secure_prune_app_events_before_tx(
                        tx,
                        group_id_hex,
                        cutoff,
                        local_account_id_hex,
                        mention_classifier,
                    )?
                }
                SecurePruneAppEventsMode::ExpiredAt(now) => {
                    crate::app::timeline::secure_prune_expired_app_events_tx(
                        tx,
                        group_id_hex,
                        now,
                        local_account_id_hex,
                        mention_classifier,
                    )?
                }
                SecurePruneAppEventsMode::ReadExpiredAt(now) => {
                    crate::app::timeline::secure_prune_read_expired_app_events_tx(
                        tx,
                        group_id_hex,
                        now,
                        local_account_id_hex,
                        mention_classifier,
                    )?
                }
            };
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
        // `secure_delete` must be ON *before* the prune transaction begins:
        // SQLite does not guarantee zero-on-free for pages freed in the same
        // transaction that toggles the pragma, so setting it inside the
        // transaction (the previous shape) silently weakened the prune on
        // connections opened with `secure_delete: false`.
        let (outcome, value) = retry_on_busy(|| {
            // Keep the connection mutex for the entire save/set/prune/restore
            // sequence. `secure_delete` is connection-global, so releasing it
            // between those steps lets concurrent prunes save each other's
            // temporary ON value and restore the wrong configuration.
            let mut conn = self.lock()?;
            let original = secure_delete_pragma(&conn)?;
            conn.execute_batch("PRAGMA secure_delete = ON;").storage()?;
            let prune_outcome = (|| {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .storage()?;
                let (outcome, value) = prune(&tx)?;
                if outcome.pruned_messages > 0 || outcome.pruned_media_epoch_secrets > 0 {
                    merge_checkpoint_intent_tx(
                        &tx,
                        SECURE_DELETE_RETENTION_OPERATION,
                        &group_id_hex,
                        &outcome,
                        MergeCheckpointResult::merge_from,
                    )?;
                }
                tx.commit().storage()?;
                if outcome.pruned_messages != 0 {
                    on_commit();
                }
                Ok((outcome, value))
            })();
            let restore = restore_secure_delete_pragma(&conn, original);
            combine_secure_delete_operation_and_restore(prune_outcome, restore)
        })?;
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

    pub fn notification_settings(
        &self,
        account_label: &str,
        account_id_hex: &str,
    ) -> StorageResult<AccountNotificationSettings> {
        let conn = self.lock()?;
        ensure_notice_settings(&conn, account_label, account_id_hex)?;
        read_notice_settings(&conn, account_label)
    }

    /// Read committed settings and their matching database revision.
    /// Initializes defaults when missing. Caller-owned transactions are rejected
    /// so uncommitted settings cannot enter a notification cache.
    pub fn notification_policy_snapshot(
        &self,
        account_label: &str,
        account_id_hex: &str,
    ) -> StorageResult<(AccountNotificationSettings, u64)> {
        let mut conn = self.lock()?;
        if !conn.is_autocommit() {
            return Err(StorageError::Backend(
                "notification snapshot requires no caller-owned transaction".into(),
            ));
        }
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .storage()?;
        ensure_notice_settings(&tx, account_label, account_id_hex)?;
        let settings = read_notice_settings(&tx, account_label)?;
        // COMMIT lets other connections write, so capture the revision first.
        let revision = self.notification_revision();
        tx.commit().storage()?;
        Ok((settings, revision))
    }

    pub fn set_local_notifications_enabled(
        &self,
        account_label: &str,
        account_id_hex: &str,
        enabled: bool,
    ) -> StorageResult<AccountNotificationSettings> {
        self.ensure_notification_settings(account_label, account_id_hex)?;
        self.lock()?
            .execute_cached(
                "UPDATE notification_settings
                 SET local_notifications_enabled = ?2, updated_at_ms = ?3
                 WHERE account_label = ?1",
                params![account_label, bool_i64(enabled), unix_now_ms()],
            )
            .storage()?;
        self.notification_settings(account_label, account_id_hex)
    }

    pub fn set_native_push_enabled(
        &self,
        account_label: &str,
        account_id_hex: &str,
        enabled: bool,
    ) -> StorageResult<AccountNotificationSettings> {
        self.ensure_notification_settings(account_label, account_id_hex)?;
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let was_enabled = conn
                .query_row_cached(
                    "SELECT native_push_enabled FROM notification_settings
                     WHERE account_label = ?1",
                    params![account_label],
                    |row| Ok(row.get::<_, i64>(0)? != 0),
                )
                .storage()?;
            let now_ms = unix_now_ms();
            conn.execute_cached(
                "UPDATE notification_settings
                 SET native_push_enabled = ?2, updated_at_ms = ?3
                 WHERE account_label = ?1",
                params![account_label, bool_i64(enabled), now_ms],
            )
            .storage()?;
            if enabled && !was_enabled {
                let queued = conn
                    .execute_cached(
                        "INSERT INTO pending_push_registration_shares (
                            group_id_hex, token_fingerprint,
                            registration_updated_at_ms, queued_at_ms,
                            last_attempted_at_ms
                         )
                         SELECT account_groups.group_id_hex,
                                push_registration.token_fingerprint,
                                push_registration.updated_at_ms, ?1, NULL
                         FROM account_groups
                         CROSS JOIN push_registration
                         WHERE account_groups.self_membership = 'member'
                           AND account_groups.reinitialized = 0
                         ON CONFLICT(group_id_hex) DO UPDATE SET
                            token_fingerprint = excluded.token_fingerprint,
                            registration_updated_at_ms = excluded.registration_updated_at_ms,
                            queued_at_ms = excluded.queued_at_ms,
                            last_attempted_at_ms = NULL",
                        params![now_ms],
                    )
                    .storage()?;
                if queued > 0 {
                    conn.execute_cached(
                        "UPDATE push_registration SET last_shared_at_ms = NULL",
                        [],
                    )
                    .storage()?;
                }
            } else if !enabled {
                let existing = conn
                    .query_row_cached(
                        "SELECT account_label, account_id_hex, platform, token_fingerprint,
                                token_bytes, server_pubkey_hex, relay_hint, created_at_ms,
                                updated_at_ms, last_shared_at_ms
                         FROM push_registration
                         WHERE account_label = ?1",
                        params![account_label],
                        stored_push_registration_from_row,
                    )
                    .optional()
                    .storage()?;
                if let Some(existing) = existing {
                    queue_push_registration_removals_with_conn(
                        &conn,
                        &existing.registration,
                        now_ms,
                    )?;
                }
                conn.execute_cached("DELETE FROM pending_push_registration_shares", [])
                    .storage()?;
                conn.execute_cached(
                    "DELETE FROM push_registration WHERE account_label = ?1",
                    params![account_label],
                )
                .storage()?;
            }
            drop(conn);
            self.notification_settings(account_label, account_id_hex)
        })
    }

    /// Read a chat's mute and mode by any id of its `ReInit` chain. Both come
    /// from the chain's head, where the setters write, and `group_id_hex` in
    /// the result is that head.
    pub fn chat_notification_settings(
        &self,
        group_id_hex: &str,
    ) -> StorageResult<AccountChatNotificationSettings> {
        self.chat_notification_settings_at(group_id_hex, unix_now_ms())
    }

    pub fn chat_notification_settings_at(
        &self,
        group_id_hex: &str,
        now_ms: i64,
    ) -> StorageResult<AccountChatNotificationSettings> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        // One statement, so the `ReInit` head, the mute and the mode come from
        // one snapshot. The setters write to the head of the chat's lineage, so
        // a predecessor id reads the head's rows too.
        let (head, row, mode) = self
            .lock()?
            .query_row_cached(
                "WITH RECURSIVE walk(g) AS (
                     SELECT ?1
                     UNION SELECT c.successor_group_id_hex
                     FROM app_group_reinit_continuity AS c
                     JOIN walk ON c.predecessor_group_id_hex = walk.g
                 )
                 SELECT chat.id, mute.group_id_hex IS NOT NULL, mute.muted_until_ms,
                        mute.updated_at_ms,
                        (SELECT mode FROM chat_notification_modes WHERE group_id_hex = chat.id)
                 FROM (SELECT coalesce(
                     (SELECT g FROM walk WHERE NOT EXISTS (
                         SELECT 1 FROM app_group_reinit_continuity AS next
                         WHERE next.predecessor_group_id_hex = walk.g
                     ) LIMIT 1),
                     ?1
                 ) AS id) AS chat
                 LEFT JOIN chat_notification_settings AS mute ON mute.group_id_hex = chat.id",
                params![group_id_hex.as_ref()],
                |row| {
                    let head = row.get::<_, String>(0)?;
                    let mute = row
                        .get::<_, bool>(1)?
                        .then(|| -> rusqlite::Result<_> {
                            Ok((row.get::<_, Option<i64>>(2)?, row.get::<_, i64>(3)?))
                        })
                        .transpose()?;
                    let mode = row
                        .get::<_, Option<i64>>(4)?
                        .map(|mode| AccountChatNotificationMode::from_db(mode, 4))
                        .transpose()?
                        .unwrap_or_default();
                    Ok((head, mute, mode))
                },
            )
            .storage()?;
        // Missing rows are unmuted. `None` means "muted forever", so the
        // absent-row default must be a timestamp that is already expired.
        let row_exists = row.is_some();
        let (muted_until_ms, updated_at_ms) = row.unwrap_or((Some(0), 0));
        Ok(AccountChatNotificationSettings {
            group_id_hex: head,
            muted: chat_mute_is_effective(row_exists, muted_until_ms, now_ms),
            muted_until_ms,
            updated_at_ms,
            mode,
        })
    }

    /// Mute a chat, by any id of its `ReInit` chain: the head is resolved in
    /// the write's transaction, so a stitch cannot leave the mute on a hidden
    /// predecessor.
    pub fn set_chat_muted(
        &self,
        group_id_hex: &str,
        muted_until_ms: Option<i64>,
    ) -> StorageResult<AccountChatNotificationSettings> {
        self.connection.with_transaction(|| {
            let head = {
                let conn = self.lock()?;
                let head =
                    crate::app::reinit_lineage::resolve_reinit_head_hex_tx(&conn, group_id_hex)?;
                conn.execute_cached(
                    "INSERT INTO chat_notification_settings (
                        group_id_hex, muted_until_ms, updated_at_ms
                     )
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(group_id_hex) DO UPDATE SET
                        muted_until_ms = excluded.muted_until_ms,
                        updated_at_ms = excluded.updated_at_ms",
                    params![&head, muted_until_ms, unix_now_ms()],
                )
                .storage()?;
                head
            };
            self.chat_notification_settings(&head)
        })
    }

    /// Unmute a chat, by any id of its `ReInit` chain, as [`Self::set_chat_muted`].
    pub fn clear_chat_muted(
        &self,
        group_id_hex: &str,
    ) -> StorageResult<AccountChatNotificationSettings> {
        self.connection.with_transaction(|| {
            let head = {
                let conn = self.lock()?;
                let head =
                    crate::app::reinit_lineage::resolve_reinit_head_hex_tx(&conn, group_id_hex)?;
                conn.execute_cached(
                    "DELETE FROM chat_notification_settings WHERE group_id_hex = ?1",
                    params![&head],
                )
                .storage()?;
                head
            };
            self.chat_notification_settings(&head)
        })
    }

    /// Set a chat's notification mode, by any id of its `ReInit` chain, as
    /// [`Self::set_chat_muted`]. `All` is stored as mode 0 rather than deleted,
    /// so it wins a later upstream `ReInit` stitch; a chat with no row also
    /// reads as `All`. The mute is left as it is.
    pub fn set_chat_notification_mode(
        &self,
        group_id_hex: &str,
        mode: AccountChatNotificationMode,
    ) -> StorageResult<AccountChatNotificationSettings> {
        self.connection.with_transaction(|| {
            let head = {
                let conn = self.lock()?;
                let head =
                    crate::app::reinit_lineage::resolve_reinit_head_hex_tx(&conn, group_id_hex)?;
                // An explicit `All` keeps its row so a later upstream `ReInit`
                // stitch cannot replace it with a predecessor's mode.
                conn.execute_cached(
                    "INSERT INTO chat_notification_modes (group_id_hex, mode)
                     VALUES (?1, ?2)
                     ON CONFLICT(group_id_hex) DO UPDATE SET mode = excluded.mode",
                    params![&head, mode.to_db()],
                )
                .storage()?;
                head
            };
            self.chat_notification_settings(&head)
        })
    }

    pub fn push_registration(
        &self,
        account_label: &str,
    ) -> StorageResult<Option<AccountStoredPushRegistration>> {
        let conn = self.lock()?;
        let mut statement = conn
            .prepare_cached(
                "SELECT account_label, account_id_hex, platform, token_fingerprint,
                        token_bytes, server_pubkey_hex, relay_hint, created_at_ms,
                        updated_at_ms, last_shared_at_ms
                 FROM push_registration
                 WHERE account_label = ?1",
            )
            .storage()?;
        statement
            .query_row(params![account_label], stored_push_registration_from_row)
            .optional()
            .storage()
    }

    pub fn upsert_push_registration(
        &self,
        mut registration: AccountPushRegistration,
        token_bytes: Vec<u8>,
    ) -> StorageResult<AccountStoredPushRegistration> {
        self.connection.with_transaction(|| {
            let existing = self.push_registration(&registration.account_label)?;
            // Hosts re-register on foreground. Keep an unchanged registration's
            // revision and partial gossip progress instead of requeueing every
            // joined group each time the app resumes.
            if let Some(existing) = &existing
                && existing.registration.account_id_hex == registration.account_id_hex
                && existing.registration.platform == registration.platform
                && existing.registration.token_fingerprint == registration.token_fingerprint
                && existing.registration.server_pubkey_hex == registration.server_pubkey_hex
                && existing.registration.relay_hint == registration.relay_hint
                && existing.token_bytes == token_bytes
            {
                return Ok(existing.clone());
            }
            let created_at_ms = existing
                .as_ref()
                .map(|existing| existing.registration.created_at_ms)
                .unwrap_or(registration.created_at_ms);
            if let Some(existing) = &existing
                && registration.updated_at_ms <= existing.registration.updated_at_ms
            {
                registration.updated_at_ms = existing
                    .registration
                    .updated_at_ms
                    .checked_add(1)
                    .ok_or_else(|| {
                        StorageError::Backend(
                            "push registration revision space was exhausted".to_owned(),
                        )
                    })?;
            }
            let conn = self.lock()?;
            if let Some(existing) = &existing
                && (existing.registration.platform != registration.platform
                    || existing.registration.server_pubkey_hex != registration.server_pubkey_hex)
            {
                queue_push_registration_removals_with_conn(
                    &conn,
                    &existing.registration,
                    registration.updated_at_ms,
                )?;
            }
            conn.execute_cached("DELETE FROM pending_push_registration_shares", [])
                .storage()?;
            conn.execute_cached(
                "INSERT INTO push_registration (
                        account_label, account_id_hex, platform, token_fingerprint,
                        token_bytes, server_pubkey_hex, relay_hint, created_at_ms,
                        updated_at_ms, last_shared_at_ms
                     )
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL)
                     ON CONFLICT(account_label) DO UPDATE SET
                        account_id_hex = excluded.account_id_hex,
                        platform = excluded.platform,
                        token_fingerprint = excluded.token_fingerprint,
                        token_bytes = excluded.token_bytes,
                        server_pubkey_hex = excluded.server_pubkey_hex,
                        relay_hint = excluded.relay_hint,
                        updated_at_ms = excluded.updated_at_ms,
                        last_shared_at_ms = NULL",
                params![
                    &registration.account_label,
                    &registration.account_id_hex,
                    i64::from(registration.platform),
                    &registration.token_fingerprint,
                    token_bytes,
                    &registration.server_pubkey_hex,
                    &registration.relay_hint,
                    created_at_ms,
                    registration.updated_at_ms,
                ],
            )
            .storage()?;
            drop(conn);
            self.queue_push_registration_shares(
                &registration.token_fingerprint,
                registration.updated_at_ms,
                registration.updated_at_ms,
            )?;
            self.push_registration(&registration.account_label)?
                .ok_or_else(|| StorageError::Backend("push registration was not stored".to_owned()))
        })
    }

    /// Atomically persist an optional authenticated server KEM key alongside
    /// `registration`, queueing fresh group shares when either changes.
    pub fn upsert_push_registration_with_kem(
        &self,
        registration: AccountPushRegistration,
        token_bytes: Vec<u8>,
        server_kem_config: Option<&AccountPushServerKemConfig>,
    ) -> StorageResult<AccountStoredPushRegistration> {
        self.connection.with_transaction(|| {
            let account_label = registration.account_label.clone();
            let stored = self.upsert_push_registration(registration, token_bytes)?;
            if let Some(config) = server_kem_config {
                let _ = self.upsert_push_server_kem_config(config)?;
                return self.push_registration(&account_label)?.ok_or_else(|| {
                    StorageError::Backend("push registration was not stored".to_owned())
                });
            }
            Ok(stored)
        })
    }

    pub fn push_server_kem_config(
        &self,
        server_pubkey_hex: &str,
    ) -> StorageResult<Option<AccountPushServerKemConfig>> {
        let server_pubkey_hex = server_pubkey_hex.trim().to_ascii_lowercase();
        self.lock()?
            .query_row_cached(
                "SELECT server_pubkey_hex, server_kem_pk, server_key_id_hex, updated_at_ms
                 FROM push_server_kem_configs
                 WHERE server_pubkey_hex = ?1",
                params![server_pubkey_hex],
                push_server_kem_config_from_row,
            )
            .optional()
            .storage()
    }

    /// Persist or rotate an authenticated server KEM public key. Returns `(stored,
    /// changed)`. When `changed` and the active local push registration targets the
    /// same `server_pubkey_hex`, atomically queues fresh group shares so every
    /// joined group re-encrypts under the new `server_key_id`.
    pub fn upsert_push_server_kem_config(
        &self,
        config: &AccountPushServerKemConfig,
    ) -> StorageResult<(AccountPushServerKemConfig, bool)> {
        let server_pubkey_hex = config.server_pubkey_hex.trim().to_ascii_lowercase();
        let server_key_id_hex = config.server_key_id_hex.trim().to_ascii_lowercase();
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let existing = conn
                .query_row_cached(
                    "SELECT server_pubkey_hex, server_kem_pk, server_key_id_hex, updated_at_ms
                     FROM push_server_kem_configs
                     WHERE server_pubkey_hex = ?1",
                    params![&server_pubkey_hex],
                    push_server_kem_config_from_row,
                )
                .optional()
                .storage()?;
            if let Some(existing) = existing
                && existing.server_kem_pk == config.server_kem_pk
                && existing.server_key_id_hex == server_key_id_hex
            {
                return Ok((existing, false));
            }
            conn.execute_cached(
                "INSERT INTO push_server_kem_configs (
                    server_pubkey_hex, server_kem_pk, server_key_id_hex, updated_at_ms
                 )
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(server_pubkey_hex) DO UPDATE SET
                    server_kem_pk = excluded.server_kem_pk,
                    server_key_id_hex = excluded.server_key_id_hex,
                    updated_at_ms = excluded.updated_at_ms",
                params![
                    &server_pubkey_hex,
                    &config.server_kem_pk,
                    &server_key_id_hex,
                    config.updated_at_ms,
                ],
            )
            .storage()?;
            let stored = conn
                .query_row_cached(
                    "SELECT server_pubkey_hex, server_kem_pk, server_key_id_hex, updated_at_ms
                     FROM push_server_kem_configs
                     WHERE server_pubkey_hex = ?1",
                    params![&server_pubkey_hex],
                    push_server_kem_config_from_row,
                )
                .storage()?;
            let reg_stamp = conn
                .query_row_cached(
                    "SELECT token_fingerprint, updated_at_ms
                     FROM push_registration
                     WHERE lower(server_pubkey_hex) = ?1
                     LIMIT 1",
                    params![&server_pubkey_hex],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
                )
                .optional()
                .storage()?;
            if let Some((token_fingerprint, updated_at_ms)) = reg_stamp {
                queue_push_registration_shares_with_conn(
                    &conn,
                    &token_fingerprint,
                    updated_at_ms,
                    unix_now_ms(),
                )?;
            }
            Ok((stored, true))
        })
    }

    /// Reconcile durable gossip intent to the currently joined group set and
    /// queue every joined group for the supplied registration version.
    pub fn queue_push_registration_shares(
        &self,
        token_fingerprint: &str,
        registration_updated_at_ms: i64,
        queued_at_ms: i64,
    ) -> StorageResult<usize> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            queue_push_registration_shares_with_conn(
                &conn,
                token_fingerprint,
                registration_updated_at_ms,
                queued_at_ms,
            )
        })
    }

    /// The groups owed a share of this registration revision. A share queued
    /// for an unanswered invitation is not owed until the user accepts it
    /// (mdk#4672).
    pub fn pending_push_registration_shares(
        &self,
        token_fingerprint: &str,
        registration_updated_at_ms: i64,
    ) -> StorageResult<Vec<String>> {
        let conn = self.lock()?;
        projection_rows(
            &conn,
            "SELECT group_id_hex
                 FROM pending_push_registration_shares
                 JOIN account_groups USING (group_id_hex)
                 WHERE token_fingerprint = ?1
                   AND registration_updated_at_ms = ?2
                   AND pending_confirmation = 0
                 ORDER BY group_id_hex",
            params![token_fingerprint, registration_updated_at_ms],
            |row| row.get(0),
        )
    }

    pub fn mark_push_registration_share_attempted(
        &self,
        group_id_hex: &str,
        token_fingerprint: &str,
        registration_updated_at_ms: i64,
        attempted_at_ms: i64,
    ) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.lock()?
            .execute_cached(
                "UPDATE pending_push_registration_shares
                 SET last_attempted_at_ms = ?4
                 WHERE group_id_hex = ?1 AND token_fingerprint = ?2
                   AND registration_updated_at_ms = ?3",
                params![
                    group_id_hex.as_ref(),
                    token_fingerprint,
                    registration_updated_at_ms,
                    attempted_at_ms
                ],
            )
            .storage()?;
        Ok(())
    }

    pub fn complete_push_registration_share(
        &self,
        group_id_hex: &str,
        token_fingerprint: &str,
        registration_updated_at_ms: i64,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        Ok(self
            .lock()?
            .execute_cached(
                "DELETE FROM pending_push_registration_shares
                 WHERE group_id_hex = ?1 AND token_fingerprint = ?2
                   AND registration_updated_at_ms = ?3",
                params![
                    group_id_hex.as_ref(),
                    token_fingerprint,
                    registration_updated_at_ms
                ],
            )
            .storage()?
            > 0)
    }

    pub fn mark_push_registration_shared(
        &self,
        account_label: &str,
        token_fingerprint: &str,
        registration_updated_at_ms: i64,
        shared_at_ms: i64,
    ) -> StorageResult<bool> {
        Ok(self
            .lock()?
            .execute_cached(
                "UPDATE push_registration
                 SET last_shared_at_ms = ?4
                 WHERE account_label = ?1
                   AND token_fingerprint = ?2
                   AND updated_at_ms = ?3
                   AND NOT EXISTS (
                       SELECT 1 FROM pending_push_registration_shares
                       JOIN account_groups USING (group_id_hex)
                       WHERE pending_confirmation = 0
                   )",
                params![
                    account_label,
                    token_fingerprint,
                    registration_updated_at_ms,
                    shared_at_ms
                ],
            )
            .storage()?
            > 0)
    }

    pub fn clear_push_registration(
        &self,
        account_label: &str,
    ) -> StorageResult<Option<AccountStoredPushRegistration>> {
        self.connection.with_transaction(|| {
            let existing = self.push_registration(account_label)?;
            let conn = self.lock()?;
            if let Some(existing) = &existing {
                queue_push_registration_removals_with_conn(
                    &conn,
                    &existing.registration,
                    unix_now_ms(),
                )?;
            }
            conn.execute_cached(
                "DELETE FROM push_registration WHERE account_label = ?1",
                params![account_label],
            )
            .storage()?;
            conn.execute_cached("DELETE FROM pending_push_registration_shares", [])
                .storage()?;
            Ok(existing)
        })
    }

    pub fn queue_push_registration_removals(
        &self,
        registration: &AccountPushRegistration,
        queued_at_ms: i64,
    ) -> StorageResult<usize> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            queue_push_registration_removals_with_conn(&conn, registration, queued_at_ms)
        })
    }

    /// Queue one registration removal for one group without depending on the
    /// app-local group projection surviving until publish.
    pub fn queue_push_registration_removal_for_group(
        &self,
        group_id_hex: &str,
        registration: &AccountPushRegistration,
        queued_at_ms: i64,
    ) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            conn.execute_cached(
                "DELETE FROM pending_push_registration_shares
                 WHERE group_id_hex = ?1",
                params![group_id_hex.as_ref()],
            )
            .storage()?;
            insert_push_registration_removal_with_conn(
                &conn,
                &group_id_hex,
                registration,
                queued_at_ms,
            )?;
            Ok(())
        })
    }

    /// Requeue the current registration for one still-joined group. This is the
    /// compensation path when a departure fails after its removal published.
    pub fn queue_push_registration_share_for_group(
        &self,
        group_id_hex: &str,
        token_fingerprint: &str,
        registration_updated_at_ms: i64,
        queued_at_ms: i64,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let inserted = conn
                .execute_cached(
                    "INSERT INTO pending_push_registration_shares (
                    group_id_hex, token_fingerprint, registration_updated_at_ms,
                    queued_at_ms, last_attempted_at_ms
                 )
                 SELECT group_id_hex, ?2, ?3, ?4, NULL
                 FROM account_groups
                 WHERE group_id_hex = ?1 AND self_membership = 'member' AND reinitialized = 0
                 ON CONFLICT(group_id_hex) DO UPDATE SET
                    token_fingerprint = excluded.token_fingerprint,
                    registration_updated_at_ms = excluded.registration_updated_at_ms,
                    queued_at_ms = excluded.queued_at_ms,
                    last_attempted_at_ms = NULL",
                    params![
                        group_id_hex.as_ref(),
                        token_fingerprint,
                        registration_updated_at_ms,
                        queued_at_ms,
                    ],
                )
                .storage()?
                > 0;
            if inserted {
                conn.execute_cached(
                    "UPDATE push_registration
                     SET last_shared_at_ms = NULL
                     WHERE token_fingerprint = ?1 AND updated_at_ms = ?2",
                    params![token_fingerprint, registration_updated_at_ms],
                )
                .storage()?;
            }
            Ok(inserted)
        })
    }

    /// Queue `account_label`'s current registration for one joined group again
    /// when native push is on. A member added by a merged Commit cannot read
    /// this device's earlier share. The queue holds only unfinished work, so a
    /// revision whose share already completed is published again.
    pub fn queue_current_push_registration_share_for_group(
        &self,
        account_label: &str,
        group_id_hex: &str,
        queued_at_ms: i64,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.connection.with_transaction(|| {
            queue_push_registration_share_for_group_tx(
                &*self.lock()?,
                Some(account_label),
                group_id_hex.as_ref(),
                queued_at_ms,
            )
        })
    }

    /// Run migration 0117's one-time push-token share repair again. Test
    /// support only: the migration ledger runs it once per database.
    #[cfg(any(test, feature = "test-support"))]
    pub fn rerun_push_token_reshare_repair_for_test(&self) -> StorageResult<()> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().storage()?;
        crate::base::migrations::rerun_push_token_reshare_repair(&tx)?;
        tx.commit().storage()
    }

    /// Whether a share or removal is owed now. As in
    /// [`Self::pending_push_registration_shares`], one queued for an
    /// unanswered invitation is not, so nothing polls until the user answers.
    pub fn has_pending_push_registration_work(&self) -> StorageResult<bool> {
        self.lock()?
            .query_row_cached(
                "SELECT EXISTS(
                    SELECT 1 FROM pending_push_registration_shares
                    JOIN account_groups USING (group_id_hex)
                    WHERE pending_confirmation = 0
                    UNION ALL
                    SELECT 1 FROM pending_push_registration_removals
                 )",
                [],
                |row| row.get(0),
            )
            .storage()
    }

    pub fn pending_push_registration_removals(
        &self,
    ) -> StorageResult<Vec<AccountPendingPushRegistrationRemoval>> {
        let conn = self.lock()?;
        projection_rows(
            &conn,
            "SELECT group_id_hex, account_label, account_id_hex, platform,
                        token_fingerprint, server_pubkey_hex, relay_hint,
                        registration_created_at_ms, registration_updated_at_ms,
                        last_attempted_at_ms
                 FROM pending_push_registration_removals
                 ORDER BY queued_at_ms, group_id_hex, platform, server_pubkey_hex,
                          token_fingerprint, registration_updated_at_ms",
            [],
            |row| {
                Ok(AccountPendingPushRegistrationRemoval {
                    group_id_hex: row.get(0)?,
                    registration: AccountPushRegistration {
                        account_label: row.get(1)?,
                        account_id_hex: row.get(2)?,
                        platform: row.get(3)?,
                        token_fingerprint: row.get(4)?,
                        server_pubkey_hex: row.get(5)?,
                        relay_hint: row.get(6)?,
                        created_at_ms: row.get(7)?,
                        updated_at_ms: row.get(8)?,
                        last_shared_at_ms: None,
                    },
                    last_attempted_at_ms: row.get(9)?,
                })
            },
        )
    }

    pub fn mark_push_registration_removal_attempted(
        &self,
        removal: &AccountPendingPushRegistrationRemoval,
        attempted_at_ms: i64,
    ) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(&removal.group_id_hex);
        self.lock()?
            .execute_cached(
                "UPDATE pending_push_registration_removals
                 SET last_attempted_at_ms = ?6
                 WHERE group_id_hex = ?1 AND platform = ?2
                   AND server_pubkey_hex = ?3 AND token_fingerprint = ?4
                   AND registration_updated_at_ms = ?5",
                params![
                    group_id_hex.as_ref(),
                    i64::from(removal.registration.platform),
                    &removal.registration.server_pubkey_hex,
                    &removal.registration.token_fingerprint,
                    removal.registration.updated_at_ms,
                    attempted_at_ms,
                ],
            )
            .storage()?;
        Ok(())
    }

    pub fn complete_push_registration_removal(
        &self,
        removal: &AccountPendingPushRegistrationRemoval,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(&removal.group_id_hex);
        Ok(self
            .lock()?
            .execute_cached(
                "DELETE FROM pending_push_registration_removals
                 WHERE group_id_hex = ?1 AND platform = ?2
                   AND server_pubkey_hex = ?3 AND token_fingerprint = ?4
                   AND registration_updated_at_ms = ?5",
                params![
                    group_id_hex.as_ref(),
                    i64::from(removal.registration.platform),
                    &removal.registration.server_pubkey_hex,
                    &removal.registration.token_fingerprint,
                    removal.registration.updated_at_ms,
                ],
            )
            .storage()?
            > 0)
    }

    /// Unconditional upsert keyed on `(group, member, leaf, platform, server)`.
    /// Used for the local account's own self-update (always its newest token) and
    /// legacy import. Inbound gossip from other members goes through
    /// [`Self::apply_group_push_token`], which enforces the ordering primitive and
    /// tombstones.
    pub fn upsert_group_push_token(&self, token: &AccountGroupPushToken) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(&token.group_id_hex);
        let conn = self.lock()?;
        write_push_token(&conn, &group_id_hex, token)
    }

    /// Apply an owner-verified inbound token record under the spec's ordering
    /// primitive: store it only when its `(owner_ts, record_digest)` stamp is
    /// strictly greater than both the existing live record and any tombstone for
    /// the same record key, and clear the tombstone when it does. Returns whether
    /// the record was applied. Callers verify `owner_sig` and group membership
    /// before calling.
    pub fn apply_group_push_token(&self, token: &AccountGroupPushToken) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(&token.group_id_hex);
        self.connection.with_transaction(|| {
            let mut conn = self.lock()?;
            let tx = conn.savepoint().storage()?;
            let incoming = (token.owner_ts, token.record_digest.as_str());
            let key = PushTokenKey {
                group_id_hex: group_id_hex.as_ref(),
                member_id_hex: &token.member_id_hex,
                leaf_index: token.leaf_index,
                platform: token.platform,
                server_pubkey_hex: &token.server_pubkey_hex,
            };
            let tombstone = read_push_tombstone_stamp(&tx, key)?;
            let live = read_push_token_stamp(&tx, key)?;
            if !push_stamp_strictly_newer(incoming, tombstone.as_ref(), live.as_ref()) {
                return Ok(false);
            }
            write_push_token(&tx, &group_id_hex, token)?;
            delete_push_tombstone(&tx, key)?;
            tx.commit().storage()?;
            Ok(true)
        })
    }

    /// Apply an owner-verified removal: when its `(owner_ts, record_digest)` stamp
    /// is strictly greater than both the live record and any existing tombstone
    /// for the key, delete the live record and write/refresh the durable
    /// tombstone, including its removal proof. The same removal again only
    /// fills in a missing proof. Returns whether the removal was applied.
    pub fn apply_group_push_token_tombstone(
        &self,
        tombstone: &AccountGroupPushTokenTombstone,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(&tombstone.group_id_hex);
        self.connection.with_transaction(|| {
            let mut conn = self.lock()?;
            let tx = conn.savepoint().storage()?;
            let incoming = (tombstone.owner_ts, tombstone.record_digest.as_str());
            let key = PushTokenKey {
                group_id_hex: group_id_hex.as_ref(),
                member_id_hex: &tombstone.member_id_hex,
                leaf_index: tombstone.leaf_index,
                platform: tombstone.platform,
                server_pubkey_hex: &tombstone.server_pubkey_hex,
            };
            let existing = read_push_tombstone_stamp(&tx, key)?;
            let live = read_push_token_stamp(&tx, key)?;
            if !push_stamp_strictly_newer(incoming, existing.as_ref(), live.as_ref()) {
                // An equal stamp is the same signed removal, so it may bring the
                // proof a tombstone written before migration 0118 lacks.
                if let Some(proof) = &tombstone.removal_proof
                    && existing
                        .as_ref()
                        .is_some_and(|(ts, digest)| (*ts, digest.as_str()) == incoming)
                {
                    tx.execute_cached(
                        "UPDATE group_push_token_tombstones
                         SET token_fingerprint = ?6, owner_sig = ?7
                         WHERE group_id_hex = ?1 AND member_id_hex = ?2 AND leaf_index = ?3
                           AND platform = ?4 AND server_pubkey_hex = ?5 AND owner_sig IS NULL",
                        params![
                            key.group_id_hex,
                            key.member_id_hex,
                            i64::from(key.leaf_index),
                            i64::from(key.platform),
                            key.server_pubkey_hex,
                            &proof.token_fingerprint,
                            &proof.owner_sig,
                        ],
                    )
                    .storage()?;
                    tx.commit().storage()?;
                }
                return Ok(false);
            }
            delete_push_token(&tx, key)?;
            let proof = tombstone.removal_proof.as_ref();
            tx.execute_cached(
                "INSERT INTO group_push_token_tombstones (
                    group_id_hex, member_id_hex, leaf_index, platform, server_pubkey_hex,
                    owner_ts, record_digest, created_at_ms, token_fingerprint, owner_sig
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(group_id_hex, member_id_hex, leaf_index, platform, server_pubkey_hex)
                 DO UPDATE SET
                    owner_ts = excluded.owner_ts,
                    record_digest = excluded.record_digest,
                    created_at_ms = excluded.created_at_ms,
                    token_fingerprint = excluded.token_fingerprint,
                    owner_sig = excluded.owner_sig",
                params![
                    group_id_hex.as_ref(),
                    &tombstone.member_id_hex,
                    i64::from(tombstone.leaf_index),
                    i64::from(tombstone.platform),
                    &tombstone.server_pubkey_hex,
                    tombstone.owner_ts,
                    &tombstone.record_digest,
                    tombstone.created_at_ms,
                    proof.map(|proof| proof.token_fingerprint.as_str()),
                    proof.map(|proof| proof.owner_sig.as_str()),
                ],
            )
            .storage()?;
            tx.commit().storage()?;
            Ok(true)
        })
    }

    /// Every tombstone held for `group_id_hex`, in record-key order. A tombstone
    /// without a `removal_proof` predates migration 0118 and must not be relayed.
    pub fn group_push_token_tombstones(
        &self,
        group_id_hex: &str,
    ) -> StorageResult<Vec<AccountGroupPushTokenTombstone>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let conn = self.lock()?;
        projection_rows(
            &conn,
            "SELECT group_id_hex, member_id_hex, leaf_index, platform, server_pubkey_hex,
                        owner_ts, record_digest, created_at_ms, token_fingerprint, owner_sig
                 FROM group_push_token_tombstones
                 WHERE group_id_hex = ?1
                 ORDER BY member_id_hex, leaf_index, platform, server_pubkey_hex",
            params![group_id_hex.as_ref()],
            group_push_token_tombstone_from_row,
        )
    }

    /// This device's push gossip state in `group_id_hex`, if any is recorded.
    pub fn group_push_gossip_state(
        &self,
        group_id_hex: &str,
    ) -> StorageResult<Option<AccountGroupPushGossipState>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.lock()?
            .query_row_cached(
                "SELECT group_id_hex, joined_at_ms, last_announced_at_ms, snapshot_owed_after_epoch,
                        joining_since_ms, join_window_counted_ms, announce_owed_at_ms,
                        join_window_jitter_draw, announce_retry_count, announce_retry_after_ms
                 FROM group_push_gossip_state
                 WHERE group_id_hex = ?1",
                params![group_id_hex.as_ref()],
                group_push_gossip_state_from_row,
            )
            .optional()
            .storage()
    }

    /// Every group this device owes a push snapshot, in group id order.
    pub fn owed_group_push_snapshots(&self) -> StorageResult<Vec<AccountGroupPushGossipState>> {
        let conn = self.lock()?;
        projection_rows(
            &conn,
            "SELECT group_id_hex, joined_at_ms, last_announced_at_ms, snapshot_owed_after_epoch,
                        joining_since_ms, join_window_counted_ms, announce_owed_at_ms,
                        join_window_jitter_draw, announce_retry_count, announce_retry_after_ms
                 FROM group_push_gossip_state
                 WHERE snapshot_owed_after_epoch IS NOT NULL
                 ORDER BY group_id_hex",
            [],
            group_push_gossip_state_from_row,
        )
    }

    /// Every group whose push join window this device has open, or whose
    /// window ended without an announce yet, in group id order.
    pub fn joining_group_push_gossip_states(
        &self,
    ) -> StorageResult<Vec<AccountGroupPushGossipState>> {
        let conn = self.lock()?;
        projection_rows(
            &conn,
            "SELECT group_id_hex, joined_at_ms, last_announced_at_ms, snapshot_owed_after_epoch,
                        joining_since_ms, join_window_counted_ms, announce_owed_at_ms,
                        join_window_jitter_draw, announce_retry_count, announce_retry_after_ms
                 FROM group_push_gossip_state
                 WHERE joining_since_ms IS NOT NULL
                 ORDER BY group_id_hex",
            [],
            group_push_gossip_state_from_row,
        )
    }

    /// Every group where this device owes an announce besides the one that
    /// ends its join window, in group id order.
    pub fn owed_group_push_announce_states(
        &self,
    ) -> StorageResult<Vec<AccountGroupPushGossipState>> {
        let conn = self.lock()?;
        projection_rows(
            &conn,
            "SELECT group_id_hex, joined_at_ms, last_announced_at_ms, snapshot_owed_after_epoch,
                        joining_since_ms, join_window_counted_ms, announce_owed_at_ms,
                        join_window_jitter_draw, announce_retry_count, announce_retry_after_ms
                 FROM group_push_gossip_state
                 WHERE announce_owed_at_ms IS NOT NULL
                 ORDER BY group_id_hex",
            [],
            group_push_gossip_state_from_row,
        )
    }

    /// Every group whose bounded unresponded-announce retry is due at or before
    /// `now_ms`, in group id order.
    pub fn due_group_push_announce_retry_states(
        &self,
        now_ms: i64,
    ) -> StorageResult<Vec<AccountGroupPushGossipState>> {
        let conn = self.lock()?;
        projection_rows(
            &conn,
            "SELECT group_id_hex, joined_at_ms, last_announced_at_ms, snapshot_owed_after_epoch,
                        joining_since_ms, join_window_counted_ms, announce_owed_at_ms,
                        join_window_jitter_draw, announce_retry_count, announce_retry_after_ms
                 FROM group_push_gossip_state
                 WHERE announce_retry_after_ms IS NOT NULL
                   AND announce_retry_after_ms <= ?1
                 ORDER BY group_id_hex",
            params![now_ms],
            group_push_gossip_state_from_row,
        )
    }

    /// Persist `jitter_draw` once for the open join window identified by
    /// `(group_id_hex, joining_since_ms)`. No-op once already persisted or
    /// after a newer Welcome replaced the window.
    pub fn record_group_push_join_window_jitter_draw(
        &self,
        group_id_hex: &str,
        joining_since_ms: i64,
        jitter_draw: u64,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        Ok(self
            .lock()?
            .execute_cached(
                "UPDATE group_push_gossip_state
                 SET join_window_jitter_draw = ?3
                 WHERE group_id_hex = ?1
                   AND joining_since_ms = ?2
                   AND join_window_jitter_draw IS NULL",
                params![
                    group_id_hex.as_ref(),
                    joining_since_ms,
                    jitter_draw.cast_signed()
                ],
            )
            .storage()?
            > 0)
    }

    /// Record that this device owes `group_id_hex` an announce as of
    /// `owed_at_ms`, raising the stored value past any earlier one so that
    /// an announce built before this debt cannot settle it. Returns the value
    /// stored, or `None`, recording nothing, unless this device is a member of
    /// a projected group.
    pub fn record_group_push_announce_owed(
        &self,
        group_id_hex: &str,
        owed_at_ms: i64,
    ) -> StorageResult<Option<i64>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.lock()?
            .query_row_cached(
                "INSERT INTO group_push_gossip_state (group_id_hex, announce_owed_at_ms)
                 SELECT group_id_hex, ?2 FROM account_groups
                 WHERE group_id_hex = ?1 AND self_membership = 'member' AND reinitialized = 0
                 ON CONFLICT(group_id_hex) DO UPDATE SET
                    announce_owed_at_ms = CASE
                        WHEN group_push_gossip_state.announce_owed_at_ms IS NULL
                            THEN excluded.announce_owed_at_ms
                        WHEN group_push_gossip_state.announce_owed_at_ms >= ?3
                            THEN ?3
                        ELSE MAX(
                            group_push_gossip_state.announce_owed_at_ms + 1,
                            excluded.announce_owed_at_ms
                        )
                    END
                 RETURNING announce_owed_at_ms",
                params![group_id_hex.as_ref(), owed_at_ms, i64::MAX],
                |row| row.get(0),
            )
            .optional()
            .storage()
    }

    /// Record that this device owes `group_id_hex` a push snapshot once its
    /// merged epoch passes `after_epoch`, the epoch a leaf-adding Commit it is
    /// about to publish starts from. A later epoch replaces an earlier one,
    /// since one snapshot after the last add covers both. Returns false,
    /// recording nothing, unless this device is a member of a projected group.
    pub fn record_group_push_snapshot_owed(
        &self,
        group_id_hex: &str,
        after_epoch: u64,
    ) -> StorageResult<bool> {
        self.upsert_group_push_gossip_state(
            "INSERT INTO group_push_gossip_state (group_id_hex, snapshot_owed_after_epoch)
             SELECT group_id_hex, ?2 FROM account_groups
             WHERE group_id_hex = ?1 AND self_membership = 'member' AND reinitialized = 0
             ON CONFLICT(group_id_hex) DO UPDATE SET
                snapshot_owed_after_epoch = MAX(
                    COALESCE(group_push_gossip_state.snapshot_owed_after_epoch, excluded.snapshot_owed_after_epoch),
                    excluded.snapshot_owed_after_epoch
                )",
            group_id_hex,
            u64_to_i64(after_epoch)?,
        )
    }

    /// Replace the owed snapshot epoch of `group_id_hex` with `replacement`
    /// (`None` settles it) only while it is still `expected`, so settling one
    /// snapshot cannot drop an owed epoch recorded meanwhile. Returns whether
    /// it was replaced.
    pub fn replace_group_push_snapshot_owed(
        &self,
        group_id_hex: &str,
        expected: u64,
        replacement: Option<u64>,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let replacement = replacement.map(u64_to_i64).transpose()?;
        Ok(self
            .lock()?
            .execute_cached(
                "UPDATE group_push_gossip_state SET snapshot_owed_after_epoch = ?3
                 WHERE group_id_hex = ?1 AND snapshot_owed_after_epoch = ?2",
                params![group_id_hex.as_ref(), u64_to_i64(expected)?, replacement],
            )
            .storage()?
            > 0)
    }

    /// Record when this device's join to `group_id_hex` became final. The
    /// first recorded time stands until a later Welcome installs the group
    /// again. Returns false, recording nothing, unless this device is a member
    /// of a projected group.
    pub fn record_group_push_gossip_join(
        &self,
        group_id_hex: &str,
        joined_at_ms: i64,
    ) -> StorageResult<bool> {
        self.upsert_group_push_gossip_state(
            "INSERT INTO group_push_gossip_state (group_id_hex, joined_at_ms)
             SELECT group_id_hex, ?2 FROM account_groups
             WHERE group_id_hex = ?1 AND self_membership = 'member' AND reinitialized = 0
             ON CONFLICT(group_id_hex) DO UPDATE SET
                joined_at_ms = COALESCE(group_push_gossip_state.joined_at_ms, excluded.joined_at_ms)",
            group_id_hex,
            joined_at_ms,
        )
    }

    /// Count `counted_ms` toward every open join window whose join has
    /// completed: time during which this device could fetch its groups'
    /// messages. Returns how many windows it counted toward.
    pub fn count_push_join_window_time(&self, counted_ms: i64) -> StorageResult<usize> {
        let conn = self.lock()?;
        // Most ticks find no open window: skip the write statement then
        // (mdk#2923).
        let open: bool = conn
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM group_push_gossip_state
                 WHERE joining_since_ms IS NOT NULL AND joined_at_ms IS NOT NULL)",
                [],
                |row| row.get(0),
            )
            .storage()?;
        if !open {
            return Ok(0);
        }
        conn.execute_cached(
            "UPDATE group_push_gossip_state
                 SET join_window_counted_ms = CASE
                     WHEN ?1 > 0 AND join_window_counted_ms > ?2 - ?1 THEN ?2
                     WHEN ?1 < 0 AND join_window_counted_ms < ?3 - ?1 THEN ?3
                     ELSE join_window_counted_ms + ?1
                 END
                 WHERE joining_since_ms IS NOT NULL AND joined_at_ms IS NOT NULL",
            params![counted_ms, i64::MAX, i64::MIN],
        )
        .storage()
    }

    /// Count per-group fetch time deltas toward open join windows whose join
    /// has completed in one transaction, so a group with healthy relays makes
    /// progress without crediting an offline group whose relays never answered.
    pub fn count_push_join_window_time_for_groups(
        &self,
        deltas: &[(&str, i64)],
    ) -> StorageResult<usize> {
        if deltas.iter().all(|(_, ms)| *ms <= 0) {
            return Ok(0);
        }
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let mut updated = 0usize;
            for (group_id_hex, counted_ms) in deltas {
                if *counted_ms <= 0 {
                    continue;
                }
                let group_id_hex = canonical_group_id_hex(group_id_hex);
                updated += conn
                    .execute_cached(
                        "UPDATE group_push_gossip_state
                         SET join_window_counted_ms = CASE
                             WHEN join_window_counted_ms > ?2 - ?1 THEN ?2
                             ELSE join_window_counted_ms + ?1
                         END
                         WHERE group_id_hex = ?3
                           AND joining_since_ms IS NOT NULL
                           AND joined_at_ms IS NOT NULL",
                        params![*counted_ms, i64::MAX, group_id_hex.as_ref()],
                    )
                    .storage()?;
            }
            Ok(updated)
        })
    }

    /// Record that this device published, at `announced_at_ms`, an announce
    /// in `group_id_hex` built while the owed announce stood at
    /// `settles_owed`, settling it if it still does and clearing any retry
    /// schedule. Returns false, recording nothing, unless this device is a
    /// member of a projected group.
    pub fn record_group_push_gossip_announce(
        &self,
        group_id_hex: &str,
        announced_at_ms: i64,
        settles_owed: Option<i64>,
    ) -> StorageResult<bool> {
        self.record_group_push_gossip_announce_with_retry(
            group_id_hex,
            announced_at_ms,
            settles_owed,
            PushAnnounceRetryPlan::default(),
        )
    }

    /// Record that this device published a push announce in `group_id_hex` and
    /// atomically update its bounded unresponded-announce retry schedule.
    pub fn record_group_push_gossip_announce_with_retry(
        &self,
        group_id_hex: &str,
        announced_at_ms: i64,
        settles_owed: Option<i64>,
        retry: PushAnnounceRetryPlan,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        Ok(self
            .lock()?
            .execute_cached(
                "INSERT INTO group_push_gossip_state (
                    group_id_hex, last_announced_at_ms, announce_retry_count, announce_retry_after_ms
                 )
                 SELECT group_id_hex, ?2, ?4, ?5 FROM account_groups
                 WHERE group_id_hex = ?1 AND self_membership = 'member' AND reinitialized = 0
                 ON CONFLICT(group_id_hex) DO UPDATE SET
                    last_announced_at_ms = MAX(
                        COALESCE(group_push_gossip_state.last_announced_at_ms, excluded.last_announced_at_ms),
                        excluded.last_announced_at_ms
                    ),
                    joining_since_ms = NULL,
                    join_window_jitter_draw = NULL,
                    announce_owed_at_ms = CASE
                        WHEN group_push_gossip_state.announce_owed_at_ms IS ?3 THEN NULL
                        ELSE group_push_gossip_state.announce_owed_at_ms
                    END,
                    announce_retry_count = CASE
                        WHEN ?6 IS NULL OR group_push_gossip_state.announce_retry_after_ms IS ?6
                            THEN excluded.announce_retry_count
                        ELSE group_push_gossip_state.announce_retry_count
                    END,
                    announce_retry_after_ms = CASE
                        WHEN ?6 IS NULL OR group_push_gossip_state.announce_retry_after_ms IS ?6
                            THEN excluded.announce_retry_after_ms
                        ELSE group_push_gossip_state.announce_retry_after_ms
                    END",
                params![
                    group_id_hex.as_ref(),
                    announced_at_ms,
                    settles_owed,
                    i64::from(retry.retry_count),
                    retry.retry_after_ms,
                    retry.expected_retry_after_ms,
                ],
            )
            .storage()?
            > 0)
    }

    /// Clear any pending unresponded-announce retry for `group_id_hex` (e.g.
    /// once a verified peer kind 448/449 repair reply arrived or all peer
    /// leaves are covered). Returns whether a row changed.
    pub fn clear_group_push_announce_retry(&self, group_id_hex: &str) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        Ok(self
            .lock()?
            .execute_cached(
                "UPDATE group_push_gossip_state
                 SET announce_retry_count = 0,
                     announce_retry_after_ms = NULL
                 WHERE group_id_hex = ?1
                   AND (announce_retry_count != 0 OR announce_retry_after_ms IS NOT NULL)",
                params![group_id_hex.as_ref()],
            )
            .storage()?
            > 0)
    }

    /// Load every persisted push repair ask for this account.
    pub fn push_repair_asks(&self) -> StorageResult<Vec<StoredPushRepairAsk>> {
        let conn = self.lock()?;
        projection_rows(
            &conn,
            "SELECT group_id_hex, announcer_leaf_index, gossip_version, rank, source_epoch,
                    have_prefixes, covered_json, decided_due_at_ms, decided_lacking_json,
                    created_at_ms, claimed_at_ms
             FROM group_push_repair_asks
             ORDER BY group_id_hex, announcer_leaf_index, gossip_version",
            [],
            push_repair_ask_from_row,
        )
    }

    /// Load every persisted push repair rate-limit timestamp for this account.
    pub fn push_repair_replies(&self) -> StorageResult<Vec<StoredPushRepairReply>> {
        let conn = self.lock()?;
        projection_rows(
            &conn,
            "SELECT group_id_hex, announcer_leaf_index, gossip_version, replied_at_ms
             FROM group_push_repair_replies
             ORDER BY group_id_hex, announcer_leaf_index, gossip_version",
            [],
            push_repair_reply_from_row,
        )
    }

    /// Persist or replace a pending push repair ask if this device is an active
    /// member of `ask.group_id_hex`.
    pub fn upsert_push_repair_ask(&self, ask: &StoredPushRepairAsk) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(&ask.group_id_hex);
        let source_epoch = u64_to_i64(ask.source_epoch)?;
        Ok(self
            .lock()?
            .execute_cached(
                "INSERT INTO group_push_repair_asks (
                    group_id_hex, announcer_leaf_index, gossip_version, rank, source_epoch,
                    have_prefixes, covered_json, decided_due_at_ms, decided_lacking_json,
                    created_at_ms, claimed_at_ms
                 )
                 SELECT group_id_hex, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11
                 FROM account_groups
                 WHERE group_id_hex = ?1 AND self_membership = 'member' AND reinitialized = 0
                 ON CONFLICT(group_id_hex, announcer_leaf_index, gossip_version) DO UPDATE SET
                    rank = excluded.rank,
                    source_epoch = excluded.source_epoch,
                    have_prefixes = excluded.have_prefixes,
                    covered_json = excluded.covered_json,
                    decided_due_at_ms = excluded.decided_due_at_ms,
                    decided_lacking_json = excluded.decided_lacking_json,
                    created_at_ms = excluded.created_at_ms,
                    claimed_at_ms = excluded.claimed_at_ms",
                params![
                    group_id_hex.as_ref(),
                    i64::from(ask.announcer_leaf_index),
                    i64::from(ask.gossip_version),
                    i64::from(ask.rank),
                    source_epoch,
                    ask.have_prefixes.as_slice(),
                    ask.covered_json.as_str(),
                    ask.decided_due_at_ms,
                    ask.decided_lacking_json.as_deref(),
                    ask.created_at_ms,
                    ask.claimed_at_ms,
                ],
            )
            .storage()?
            > 0)
    }

    /// Update the covered entries of a persisted push repair ask.
    pub fn update_push_repair_ask_cover(
        &self,
        group_id_hex: &str,
        announcer_leaf_index: u32,
        gossip_version: u8,
        covered_json: &str,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        Ok(self
            .lock()?
            .execute_cached(
                "UPDATE group_push_repair_asks
                 SET covered_json = ?4
                 WHERE group_id_hex = ?1
                   AND announcer_leaf_index = ?2
                   AND gossip_version = ?3",
                params![
                    group_id_hex.as_ref(),
                    i64::from(announcer_leaf_index),
                    i64::from(gossip_version),
                    covered_json,
                ],
            )
            .storage()?
            > 0)
    }

    /// Persist a repair ask's decided deadline and lacking items.
    pub fn update_push_repair_ask_decision(
        &self,
        group_id_hex: &str,
        announcer_leaf_index: u32,
        gossip_version: u8,
        due_at_ms: i64,
        lacking_json: &str,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        Ok(self
            .lock()?
            .execute_cached(
                "UPDATE group_push_repair_asks
                 SET decided_due_at_ms = ?4,
                     decided_lacking_json = ?5
                 WHERE group_id_hex = ?1
                   AND announcer_leaf_index = ?2
                   AND gossip_version = ?3",
                params![
                    group_id_hex.as_ref(),
                    i64::from(announcer_leaf_index),
                    i64::from(gossip_version),
                    due_at_ms,
                    lacking_json,
                ],
            )
            .storage()?
            > 0)
    }

    /// Delete one persisted push repair ask.
    pub fn delete_push_repair_ask(
        &self,
        group_id_hex: &str,
        announcer_leaf_index: u32,
        gossip_version: u8,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        Ok(self
            .lock()?
            .execute_cached(
                "DELETE FROM group_push_repair_asks
                 WHERE group_id_hex = ?1
                   AND announcer_leaf_index = ?2
                   AND gossip_version = ?3",
                params![
                    group_id_hex.as_ref(),
                    i64::from(announcer_leaf_index),
                    i64::from(gossip_version),
                ],
            )
            .storage()?
            > 0)
    }

    /// Atomically enforce active group membership and (on the first send step)
    /// the 24-hour per-peer repair rate limit, then persist the pre-send claim
    /// for one intent of a repair reply:
    ///
    /// - When `existing_claim_at_ms` is `None`, reads `group_push_repair_replies`:
    ///   if a reply was already recorded strictly after `rate_limit_cutoff_ms`,
    ///   deletes the pending ask and returns
    ///   [`PushRepairClaimOutcome::RateLimited`]; otherwise records
    ///   `MAX(existing, claim_at_ms)`.
    /// - When `existing_claim_at_ms` is `Some(_)`, this is a continuation intent
    ///   of an already-claimed multi-list reply, so the rate-limit check is
    ///   skipped and `group_push_repair_replies` is left unchanged.
    /// - When `remaining_ask` is `Some(ask)` (more intents remain after this
    ///   one), upserts `group_push_repair_asks` with the updated `covered_json`
    ///   and `claimed_at_ms` so a crash or restart resumes only unsent lists.
    /// - When `remaining_ask` is `None` (the final intent), deletes the row
    ///   from `group_push_repair_asks`.
    #[expect(
        clippy::too_many_arguments,
        reason = "atomic pre-send claim bundles the peer key, timestamps, continuation marker, and optional remaining ask"
    )]
    pub fn claim_push_repair_send_step(
        &self,
        group_id_hex: &str,
        announcer_leaf_index: u32,
        gossip_version: u8,
        claim_at_ms: i64,
        rate_limit_cutoff_ms: i64,
        existing_claim_at_ms: Option<i64>,
        remaining_ask: Option<&StoredPushRepairAsk>,
    ) -> StorageResult<PushRepairClaimOutcome> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let remaining_source_epoch = match remaining_ask {
            Some(ask) => Some(u64_to_i64(ask.source_epoch)?),
            None => None,
        };
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let active_member: Option<i64> = conn
                .query_row_cached(
                    "SELECT 1
                     FROM account_groups
                     WHERE group_id_hex = ?1
                       AND self_membership = 'member'
                       AND reinitialized = 0",
                    params![group_id_hex.as_ref()],
                    |row| row.get(0),
                )
                .optional()
                .storage()?;
            if active_member.is_none() {
                conn.execute_cached(
                    "DELETE FROM group_push_repair_asks
                     WHERE group_id_hex = ?1
                       AND announcer_leaf_index = ?2
                       AND gossip_version = ?3",
                    params![
                        group_id_hex.as_ref(),
                        i64::from(announcer_leaf_index),
                        i64::from(gossip_version),
                    ],
                )
                .storage()?;
                return Ok(PushRepairClaimOutcome::GroupNotMember);
            }

            let previous_replied_at_ms = if existing_claim_at_ms.is_none() {
                let existing_replied_at_ms: Option<i64> = conn
                    .query_row_cached(
                        "SELECT replied_at_ms
                         FROM group_push_repair_replies
                         WHERE group_id_hex = ?1
                           AND announcer_leaf_index = ?2
                           AND gossip_version = ?3",
                        params![
                            group_id_hex.as_ref(),
                            i64::from(announcer_leaf_index),
                            i64::from(gossip_version),
                        ],
                        |row| row.get(0),
                    )
                    .optional()
                    .storage()?;
                if let Some(replied_at_ms) = existing_replied_at_ms
                    && replied_at_ms > rate_limit_cutoff_ms
                {
                    conn.execute_cached(
                        "DELETE FROM group_push_repair_asks
                         WHERE group_id_hex = ?1
                           AND announcer_leaf_index = ?2
                           AND gossip_version = ?3",
                        params![
                            group_id_hex.as_ref(),
                            i64::from(announcer_leaf_index),
                            i64::from(gossip_version),
                        ],
                    )
                    .storage()?;
                    return Ok(PushRepairClaimOutcome::RateLimited { replied_at_ms });
                }
                conn.execute_cached(
                    "INSERT INTO group_push_repair_replies (
                        group_id_hex, announcer_leaf_index, gossip_version, replied_at_ms
                     )
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(group_id_hex, announcer_leaf_index, gossip_version) DO UPDATE SET
                        replied_at_ms = MAX(group_push_repair_replies.replied_at_ms, excluded.replied_at_ms)",
                    params![
                        group_id_hex.as_ref(),
                        i64::from(announcer_leaf_index),
                        i64::from(gossip_version),
                        claim_at_ms,
                    ],
                )
                .storage()?;
                existing_replied_at_ms
            } else {
                None
            };

            if let (Some(ask), Some(source_epoch)) = (remaining_ask, remaining_source_epoch) {
                conn.execute_cached(
                    "INSERT INTO group_push_repair_asks (
                        group_id_hex, announcer_leaf_index, gossip_version, rank, source_epoch,
                        have_prefixes, covered_json, decided_due_at_ms, decided_lacking_json,
                        created_at_ms, claimed_at_ms
                     )
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                     ON CONFLICT(group_id_hex, announcer_leaf_index, gossip_version) DO UPDATE SET
                        rank = excluded.rank,
                        source_epoch = excluded.source_epoch,
                        have_prefixes = excluded.have_prefixes,
                        covered_json = excluded.covered_json,
                        decided_due_at_ms = excluded.decided_due_at_ms,
                        decided_lacking_json = excluded.decided_lacking_json,
                        created_at_ms = excluded.created_at_ms,
                        claimed_at_ms = excluded.claimed_at_ms",
                    params![
                        group_id_hex.as_ref(),
                        i64::from(announcer_leaf_index),
                        i64::from(gossip_version),
                        i64::from(ask.rank),
                        source_epoch,
                        ask.have_prefixes.as_slice(),
                        ask.covered_json.as_str(),
                        ask.decided_due_at_ms,
                        ask.decided_lacking_json.as_deref(),
                        ask.created_at_ms,
                        ask.claimed_at_ms,
                    ],
                )
                .storage()?;
            } else {
                conn.execute_cached(
                    "DELETE FROM group_push_repair_asks
                     WHERE group_id_hex = ?1
                       AND announcer_leaf_index = ?2
                       AND gossip_version = ?3",
                    params![
                        group_id_hex.as_ref(),
                        i64::from(announcer_leaf_index),
                        i64::from(gossip_version),
                    ],
                )
                .storage()?;
            }

            Ok(PushRepairClaimOutcome::Claimed {
                previous_replied_at_ms,
            })
        })
    }

    /// Compensate a pre-send [`Self::claim_push_repair_send_step`] claim when
    /// the claimed intent is confirmed not to have been published or accepted.
    ///
    /// - `restore_ask = Some(ask)` restores the ask to its pre-step state;
    ///   `None` deletes any remaining ask row (used on terminal group errors).
    /// - `restore_reply = Some(previous_ms)` restores the rate-limit row to
    ///   `previous_ms` (deleting it when `None`) when rolling back the first
    ///   step of a reply; `restore_reply = None` leaves
    ///   `group_push_repair_replies` untouched when rolling back a later step
    ///   of a multi-list reply after an earlier list already succeeded.
    pub fn restore_push_repair_after_send_failure(
        &self,
        group_id_hex: &str,
        announcer_leaf_index: u32,
        gossip_version: u8,
        restore_ask: Option<&StoredPushRepairAsk>,
        restore_reply: Option<Option<i64>>,
    ) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let restored_source_epoch = match restore_ask {
            Some(ask) => Some(u64_to_i64(ask.source_epoch)?),
            None => None,
        };
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            match restore_reply {
                Some(Some(previous_ms)) => {
                    conn.execute_cached(
                        "UPDATE group_push_repair_replies
                         SET replied_at_ms = ?4
                         WHERE group_id_hex = ?1
                           AND announcer_leaf_index = ?2
                           AND gossip_version = ?3",
                        params![
                            group_id_hex.as_ref(),
                            i64::from(announcer_leaf_index),
                            i64::from(gossip_version),
                            previous_ms,
                        ],
                    )
                    .storage()?;
                }
                Some(None) => {
                    conn.execute_cached(
                        "DELETE FROM group_push_repair_replies
                         WHERE group_id_hex = ?1
                           AND announcer_leaf_index = ?2
                           AND gossip_version = ?3",
                        params![
                            group_id_hex.as_ref(),
                            i64::from(announcer_leaf_index),
                            i64::from(gossip_version),
                        ],
                    )
                    .storage()?;
                }
                None => {}
            }
            if let (Some(ask), Some(source_epoch)) = (restore_ask, restored_source_epoch) {
                conn.execute_cached(
                    "INSERT INTO group_push_repair_asks (
                        group_id_hex, announcer_leaf_index, gossip_version, rank, source_epoch,
                        have_prefixes, covered_json, decided_due_at_ms, decided_lacking_json,
                        created_at_ms, claimed_at_ms
                     )
                     SELECT group_id_hex, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11
                     FROM account_groups
                     WHERE group_id_hex = ?1 AND self_membership = 'member' AND reinitialized = 0
                     ON CONFLICT(group_id_hex, announcer_leaf_index, gossip_version) DO UPDATE SET
                        rank = excluded.rank,
                        source_epoch = excluded.source_epoch,
                        have_prefixes = excluded.have_prefixes,
                        covered_json = excluded.covered_json,
                        decided_due_at_ms = excluded.decided_due_at_ms,
                        decided_lacking_json = excluded.decided_lacking_json,
                        created_at_ms = excluded.created_at_ms,
                        claimed_at_ms = excluded.claimed_at_ms",
                    params![
                        group_id_hex.as_ref(),
                        i64::from(ask.announcer_leaf_index),
                        i64::from(ask.gossip_version),
                        i64::from(ask.rank),
                        source_epoch,
                        ask.have_prefixes.as_slice(),
                        ask.covered_json.as_str(),
                        ask.decided_due_at_ms,
                        ask.decided_lacking_json.as_deref(),
                        ask.created_at_ms,
                        ask.claimed_at_ms,
                    ],
                )
                .storage()?;
            } else {
                conn.execute_cached(
                    "DELETE FROM group_push_repair_asks
                     WHERE group_id_hex = ?1
                       AND announcer_leaf_index = ?2
                       AND gossip_version = ?3",
                    params![
                        group_id_hex.as_ref(),
                        i64::from(announcer_leaf_index),
                        i64::from(gossip_version),
                    ],
                )
                .storage()?;
            }
            Ok(())
        })
    }

    /// Delete persisted push repair asks and reply timestamps for departed
    /// leaves in `group_id_hex`.
    pub fn delete_push_repair_state_for_leaves(
        &self,
        group_id_hex: &str,
        leaves: &[u32],
    ) -> StorageResult<()> {
        if leaves.is_empty() {
            return Ok(());
        }
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            for leaf in leaves {
                conn.execute_cached(
                    "DELETE FROM group_push_repair_asks
                     WHERE group_id_hex = ?1 AND announcer_leaf_index = ?2",
                    params![group_id_hex.as_ref(), i64::from(*leaf)],
                )
                .storage()?;
                conn.execute_cached(
                    "DELETE FROM group_push_repair_replies
                     WHERE group_id_hex = ?1 AND announcer_leaf_index = ?2",
                    params![group_id_hex.as_ref(), i64::from(*leaf)],
                )
                .storage()?;
            }
            Ok(())
        })
    }

    /// Delete expired push repair rate-limit timestamps strictly older than
    /// `cutoff_ms`.
    pub fn prune_push_repair_replies_before(&self, cutoff_ms: i64) -> StorageResult<usize> {
        self.lock()?
            .execute_cached(
                "DELETE FROM group_push_repair_replies WHERE replied_at_ms <= ?1",
                params![cutoff_ms],
            )
            .storage()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn clear_all_push_repair_state(&self) -> StorageResult<()> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            conn.execute_cached("DELETE FROM group_push_repair_asks", [])
                .storage()?;
            conn.execute_cached("DELETE FROM group_push_repair_replies", [])
                .storage()?;
            Ok(())
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn age_push_repair_replies_by(&self, delta_ms: i64) -> StorageResult<()> {
        self.lock()?
            .execute_cached(
                "UPDATE group_push_repair_replies
                 SET replied_at_ms = CASE
                     WHEN replied_at_ms < ?2 + ?1 THEN ?2
                     ELSE replied_at_ms - ?1
                 END",
                params![delta_ms, i64::MIN],
            )
            .storage()?;
        Ok(())
    }

    fn upsert_group_push_gossip_state(
        &self,
        sql: &str,
        group_id_hex: &str,
        value: i64,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        Ok(self
            .lock()?
            .execute_cached(sql, params![group_id_hex.as_ref(), value])
            .storage()?
            > 0)
    }

    pub fn group_push_tokens(
        &self,
        group_id_hex: &str,
    ) -> StorageResult<Vec<AccountGroupPushToken>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let conn = self.lock()?;
        projection_rows(
            &conn,
            "SELECT group_id_hex, member_id_hex, leaf_index, platform,
                        token_fingerprint, server_pubkey_hex, relay_hint,
                        encrypted_token, owner_ts, owner_sig, record_digest, updated_at_ms
                 FROM group_push_tokens
                 WHERE group_id_hex = ?1
                 ORDER BY member_id_hex, leaf_index, platform, server_pubkey_hex",
            params![group_id_hex.as_ref()],
            group_push_token_from_row,
        )
    }

    /// Remove destinations for departed device leaves in one transaction. A
    /// surviving sibling keeps the account's anti-resurrection tombstones.
    pub fn remove_group_push_tokens_for_leaves(
        &self,
        group_id_hex: &str,
        leaves: &[(String, u32)],
        departed_members: &[String],
    ) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.connection.with_transaction(|| -> StorageResult<()> {
            let conn = self.lock()?;
            for (member, index) in leaves {
                conn.execute_cached("DELETE FROM group_push_tokens WHERE group_id_hex = ?1 AND member_id_hex = ?2 AND leaf_index = ?3", params![group_id_hex.as_ref(), member, i64::from(*index)]).storage()?;
                conn.execute_cached("DELETE FROM group_push_repair_asks WHERE group_id_hex = ?1 AND announcer_leaf_index = ?2", params![group_id_hex.as_ref(), i64::from(*index)]).storage()?;
                conn.execute_cached("DELETE FROM group_push_repair_replies WHERE group_id_hex = ?1 AND announcer_leaf_index = ?2", params![group_id_hex.as_ref(), i64::from(*index)]).storage()?;
            }
            for member in departed_members {
                conn.execute_cached("DELETE FROM group_push_tokens WHERE group_id_hex = ?1 AND member_id_hex = ?2", params![group_id_hex.as_ref(), member]).storage()?;
                conn.execute_cached("DELETE FROM group_push_token_tombstones WHERE group_id_hex = ?1 AND member_id_hex = ?2", params![group_id_hex.as_ref(), member]).storage()?;
            }
            Ok(())
        })
    }

    /// Repair missed leaf-departure cleanup from a hydrated canonical roster.
    /// Retain account-scoped anti-resurrection tombstones while any sibling lives.
    pub fn reconcile_group_push_token_leaves(
        &self,
        group_id_hex: &str,
        active_leaves: &[(String, u32)],
    ) -> StorageResult<usize> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        // Materialize one scalar lookup set per statement. Correlated JSON
        // scans (and row-value NOT IN null checks) grow quadratically. Member
        // plus ':' plus a non-null u32 leaf is an unambiguous identity key.
        let roster = serde_json::to_string(active_leaves)
            .map_err(|error| StorageError::Serialization(error.to_string()))?;
        self.connection
            .with_transaction(|| -> StorageResult<usize> {
                let conn = self.lock()?;
                let removed = conn
                    .execute_cached(
                        "DELETE FROM group_push_tokens
                 WHERE group_id_hex = ?1 AND (member_id_hex || ':' || leaf_index) NOT IN (
                     SELECT json_extract(leaf.value, '$[0]') || ':' || json_extract(leaf.value, '$[1]')
                     FROM json_each(?2) AS leaf
                 )",
                        params![group_id_hex.as_ref(), roster],
                    )
                    .storage()?;
                conn.execute_cached(
                    "DELETE FROM group_push_token_tombstones
                 WHERE group_id_hex = ?1 AND member_id_hex NOT IN (
                     SELECT json_extract(leaf.value, '$[0]') FROM json_each(?2) AS leaf
                 )",
                    params![group_id_hex.as_ref(), roster],
                )
                .storage()?;
                Ok(removed)
            })
    }

    pub fn remove_stale_group_push_tokens(
        &self,
        group_id_hex: &str,
        active_members: &[String],
    ) -> StorageResult<usize> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.connection
            .with_transaction(|| -> StorageResult<usize> {
                let conn = self.lock()?;
                let active_members = active_members
                    .iter()
                    .map(String::as_str)
                    .collect::<std::collections::HashSet<_>>();
                let scope = [Value::Text(group_id_hex.as_ref().to_owned())];
                if active_members.is_empty() {
                    conn.execute_cached(
                        "DELETE FROM group_push_token_tombstones_v2 WHERE group_id_hex = ?1",
                        params![group_id_hex.as_ref()],
                    )
                    .storage()?;
                    conn.execute_cached(
                        "DELETE FROM group_push_tokens_v2 WHERE group_id_hex = ?1",
                        params![group_id_hex.as_ref()],
                    )
                    .storage()?;
                }
                // Clear tombstones for departed members too: once a member is gone, no
                // relayed record for them can verify against current membership, so their
                // tombstones are no longer load-bearing.
                delete_stale_text_keys(
                    &conn,
                    "SELECT DISTINCT member_id_hex
                     FROM group_push_token_tombstones
                     WHERE group_id_hex = ?",
                    &scope,
                    "DELETE FROM group_push_token_tombstones
                     WHERE group_id_hex = ? AND member_id_hex IN",
                    &scope,
                    &active_members,
                )?;
                delete_stale_text_keys(
                    &conn,
                    "SELECT DISTINCT member_id_hex
                     FROM group_push_tokens
                     WHERE group_id_hex = ?",
                    &scope,
                    "DELETE FROM group_push_tokens
                     WHERE group_id_hex = ? AND member_id_hex IN",
                    &scope,
                    &active_members,
                )
            })
    }

    /// Apply a verified inbound `marmot-push-v2` token record under strict
    /// `(owner_ts, record_digest)` ordering across both live and tombstone
    /// tables (including inactive rollback-horizon entries). Clears any matching
    /// tombstone and marks the live entry active (`inactive_since_epoch = NULL`).
    pub fn apply_group_push_token_v2(
        &self,
        token: &AccountGroupPushTokenV2,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(&token.group_id_hex);
        let owner_ts_i64 = u64_to_i64(token.owner_ts)?;
        let inactive_since_epoch_i64 = optional_u64_to_i64(token.inactive_since_epoch)?;
        self.connection.with_transaction(|| {
            let mut conn = self.lock()?;
            let tx = conn.savepoint().storage()?;
            let key = PushTokenV2Key {
                group_id_hex: group_id_hex.as_ref(),
                member_id_hex: &token.member_id_hex,
                leaf_index: token.leaf_index,
                leaf_instance_id_hex: &token.leaf_instance_id_hex,
                leaf_sig_key_hash_hex: &token.leaf_sig_key_hash_hex,
                platform: token.platform,
                server_pubkey_hex: &token.server_pubkey_hex,
            };
            let incoming = (owner_ts_i64, token.record_digest.as_str());
            let tombstone = read_push_v2_stamp(&tx, true, key)?;
            let live = read_push_v2_stamp(&tx, false, key)?;
            if !push_stamp_strictly_newer(incoming, tombstone.as_ref(), live.as_ref()) {
                return Ok(false);
            }
            tx.execute_cached(
                "INSERT INTO group_push_tokens_v2 (
                    group_id_hex, member_id_hex, leaf_index, leaf_instance_id_hex,
                    leaf_sig_key_hash_hex, platform, server_pubkey_hex, token_fingerprint,
                    relay_hint, encrypted_token, owner_ts, owner_sig, record_digest,
                    updated_at_ms, inactive_since_epoch
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
                 ON CONFLICT(
                    group_id_hex, member_id_hex, leaf_index, leaf_instance_id_hex,
                    leaf_sig_key_hash_hex, platform, server_pubkey_hex
                 ) DO UPDATE SET
                    token_fingerprint = excluded.token_fingerprint,
                    relay_hint = excluded.relay_hint,
                    encrypted_token = excluded.encrypted_token,
                    owner_ts = excluded.owner_ts,
                    owner_sig = excluded.owner_sig,
                    record_digest = excluded.record_digest,
                    updated_at_ms = excluded.updated_at_ms,
                    inactive_since_epoch = excluded.inactive_since_epoch",
                params![
                    group_id_hex.as_ref(),
                    &token.member_id_hex,
                    i64::from(token.leaf_index),
                    &token.leaf_instance_id_hex,
                    &token.leaf_sig_key_hash_hex,
                    i64::from(token.platform),
                    &token.server_pubkey_hex,
                    &token.token_fingerprint,
                    &token.relay_hint,
                    &token.encrypted_token,
                    owner_ts_i64,
                    &token.owner_sig,
                    &token.record_digest,
                    token.updated_at_ms,
                    inactive_since_epoch_i64,
                ],
            )
            .storage()?;
            delete_push_v2_row(&tx, true, key)?;
            tx.commit().storage()?;
            Ok(true)
        })
    }

    /// Apply a verified `marmot-push-v2` removal under strict `(owner_ts,
    /// record_digest)` ordering across both live and tombstone tables.
    pub fn apply_group_push_token_v2_tombstone(
        &self,
        tombstone: &AccountGroupPushTokenTombstoneV2,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(&tombstone.group_id_hex);
        let owner_ts_i64 = u64_to_i64(tombstone.owner_ts)?;
        let inactive_since_epoch_i64 = optional_u64_to_i64(tombstone.inactive_since_epoch)?;
        self.connection.with_transaction(|| {
            let mut conn = self.lock()?;
            let tx = conn.savepoint().storage()?;
            let key = PushTokenV2Key {
                group_id_hex: group_id_hex.as_ref(),
                member_id_hex: &tombstone.member_id_hex,
                leaf_index: tombstone.leaf_index,
                leaf_instance_id_hex: &tombstone.leaf_instance_id_hex,
                leaf_sig_key_hash_hex: &tombstone.leaf_sig_key_hash_hex,
                platform: tombstone.platform,
                server_pubkey_hex: &tombstone.server_pubkey_hex,
            };
            let incoming = (owner_ts_i64, tombstone.record_digest.as_str());
            let existing = read_push_v2_stamp(&tx, true, key)?;
            let live = read_push_v2_stamp(&tx, false, key)?;
            if !push_stamp_strictly_newer(incoming, existing.as_ref(), live.as_ref()) {
                return Ok(false);
            }
            delete_push_v2_row(&tx, false, key)?;
            tx.execute_cached(
                "INSERT INTO group_push_token_tombstones_v2 (
                    group_id_hex, member_id_hex, leaf_index, leaf_instance_id_hex,
                    leaf_sig_key_hash_hex, platform, server_pubkey_hex, token_fingerprint,
                    owner_ts, owner_sig, record_digest, created_at_ms, inactive_since_epoch
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
                 ON CONFLICT(
                    group_id_hex, member_id_hex, leaf_index, leaf_instance_id_hex,
                    leaf_sig_key_hash_hex, platform, server_pubkey_hex
                 ) DO UPDATE SET
                    token_fingerprint = excluded.token_fingerprint,
                    owner_ts = excluded.owner_ts,
                    owner_sig = excluded.owner_sig,
                    record_digest = excluded.record_digest,
                    created_at_ms = excluded.created_at_ms,
                    inactive_since_epoch = excluded.inactive_since_epoch",
                params![
                    group_id_hex.as_ref(),
                    &tombstone.member_id_hex,
                    i64::from(tombstone.leaf_index),
                    &tombstone.leaf_instance_id_hex,
                    &tombstone.leaf_sig_key_hash_hex,
                    i64::from(tombstone.platform),
                    &tombstone.server_pubkey_hex,
                    &tombstone.token_fingerprint,
                    owner_ts_i64,
                    &tombstone.owner_sig,
                    &tombstone.record_digest,
                    tombstone.created_at_ms,
                    inactive_since_epoch_i64,
                ],
            )
            .storage()?;
            tx.commit().storage()?;
            Ok(true)
        })
    }

    /// Every active (`inactive_since_epoch IS NULL`) v2 record in `group_id_hex`,
    /// ordered deterministically by its 6-tuple key.
    pub fn active_group_push_tokens_v2(
        &self,
        group_id_hex: &str,
    ) -> StorageResult<Vec<AccountGroupPushTokenV2>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let conn = self.lock()?;
        projection_rows(
            &conn,
            "SELECT group_id_hex, member_id_hex, leaf_index, leaf_instance_id_hex,
                        leaf_sig_key_hash_hex, platform, server_pubkey_hex, token_fingerprint,
                        relay_hint, encrypted_token, owner_ts, owner_sig, record_digest,
                        updated_at_ms, inactive_since_epoch
                 FROM group_push_tokens_v2
                 WHERE group_id_hex = ?1 AND inactive_since_epoch IS NULL
                 ORDER BY member_id_hex, leaf_index, leaf_instance_id_hex,
                          leaf_sig_key_hash_hex, platform, server_pubkey_hex",
            params![group_id_hex.as_ref()],
            group_push_token_v2_from_row,
        )
    }

    /// Every active (`inactive_since_epoch IS NULL`) v2 tombstone in `group_id_hex`,
    /// ordered deterministically by its 6-tuple key.
    pub fn active_group_push_token_tombstones_v2(
        &self,
        group_id_hex: &str,
    ) -> StorageResult<Vec<AccountGroupPushTokenTombstoneV2>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let conn = self.lock()?;
        projection_rows(
            &conn,
            "SELECT group_id_hex, member_id_hex, leaf_index, leaf_instance_id_hex,
                        leaf_sig_key_hash_hex, platform, server_pubkey_hex, token_fingerprint,
                        owner_ts, owner_sig, record_digest, created_at_ms, inactive_since_epoch
                 FROM group_push_token_tombstones_v2
                 WHERE group_id_hex = ?1 AND inactive_since_epoch IS NULL
                 ORDER BY member_id_hex, leaf_index, leaf_instance_id_hex,
                          leaf_sig_key_hash_hex, platform, server_pubkey_hex",
            params![group_id_hex.as_ref()],
            group_push_token_tombstone_v2_from_row,
        )
    }

    /// Highest stored `owner_ts` (across both active and inactive live/tombstone
    /// rows) for one exact v2 6-tuple key, used to keep local signing strictly
    /// monotonic within sub-millisecond updates.
    pub fn max_own_push_v2_owner_ts(
        &self,
        group_id_hex: &str,
        binding: &AccountPushLeafBindingV2,
        platform: u8,
        server_pubkey_hex: &str,
    ) -> StorageResult<Option<u64>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let max_ts: Option<i64> = self
            .lock()?
            .query_row_cached(
                "SELECT MAX(ts) FROM (
                    SELECT MAX(owner_ts) AS ts FROM group_push_tokens_v2
                    WHERE group_id_hex = ?1 AND member_id_hex = ?2 AND leaf_index = ?3
                      AND leaf_instance_id_hex = ?4 AND leaf_sig_key_hash_hex = ?5
                      AND platform = ?6 AND server_pubkey_hex = ?7
                    UNION ALL
                    SELECT MAX(owner_ts) AS ts FROM group_push_token_tombstones_v2
                    WHERE group_id_hex = ?1 AND member_id_hex = ?2 AND leaf_index = ?3
                      AND leaf_instance_id_hex = ?4 AND leaf_sig_key_hash_hex = ?5
                      AND platform = ?6 AND server_pubkey_hex = ?7
                )",
                params![
                    group_id_hex.as_ref(),
                    &binding.member_id_hex,
                    i64::from(binding.leaf_index),
                    &binding.leaf_instance_id_hex,
                    &binding.leaf_sig_key_hash_hex,
                    i64::from(platform),
                    server_pubkey_hex,
                ],
                |row| row.get(0),
            )
            .storage()?;
        max_ts.map(i64_to_u64).transpose()
    }

    /// Reconcile stored `marmot-push-v2` records and tombstones against the
    /// current canonical ratchet tree with rollback-horizon retention (`marmot#460`).
    pub fn reconcile_group_push_v2_leaves(
        &self,
        group_id_hex: &str,
        active_bindings: &[AccountPushLeafBindingV2],
        current_epoch: u64,
        max_rewind_commits: u64,
    ) -> StorageResult<PushV2ReconcileOutcome> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        // Most commits land in groups with no v2 state; skip the write lock.
        let has_v2_rows: bool = self
            .lock()?
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM group_push_tokens_v2 WHERE group_id_hex = ?1)
                     OR EXISTS(SELECT 1 FROM group_push_token_tombstones_v2 WHERE group_id_hex = ?1)",
                params![group_id_hex.as_ref()],
                |row| row.get(0),
            )
            .storage()?;
        if !has_v2_rows {
            return Ok(PushV2ReconcileOutcome::default());
        }
        let current_epoch_i64 = u64_to_i64(current_epoch)?;
        let purge_before_i64 = current_epoch
            .checked_sub(max_rewind_commits)
            .map(u64_to_i64)
            .transpose()?;
        let binding_keys: Vec<String> = active_bindings
            .iter()
            .map(|binding| {
                format!(
                    "{}:{}:{}:{}",
                    binding.member_id_hex,
                    binding.leaf_index,
                    binding.leaf_instance_id_hex,
                    binding.leaf_sig_key_hash_hex
                )
            })
            .collect();
        let bindings_json = serde_json::to_string(&binding_keys)
            .map_err(|error| StorageError::Serialization(error.to_string()))?;

        self.connection.with_transaction(|| {
            let mut conn = self.lock()?;
            let tx = conn.savepoint().storage()?;
            let mut outcome = PushV2ReconcileOutcome::default();
            for table in ["group_push_tokens_v2", "group_push_token_tombstones_v2"] {
                let reactivated = tx
                    .execute_cached(
                        &format!(
                            "UPDATE {table}
                             SET inactive_since_epoch = NULL
                             WHERE group_id_hex = ?1
                               AND inactive_since_epoch IS NOT NULL
                               AND (member_id_hex || ':' || leaf_index || ':' ||
                                    leaf_instance_id_hex || ':' || leaf_sig_key_hash_hex) IN (
                                    SELECT value FROM json_each(?2)
                               )"
                        ),
                        params![group_id_hex.as_ref(), &bindings_json],
                    )
                    .storage()?;
                tx.execute_cached(
                    &format!(
                        "UPDATE {table}
                         SET inactive_since_epoch = ?2
                         WHERE group_id_hex = ?1
                           AND inactive_since_epoch IS NOT NULL
                           AND inactive_since_epoch > ?2"
                    ),
                    params![group_id_hex.as_ref(), current_epoch_i64],
                )
                .storage()?;
                let deactivated = tx
                    .execute_cached(
                        &format!(
                            "UPDATE {table}
                             SET inactive_since_epoch = ?2
                             WHERE group_id_hex = ?1
                               AND inactive_since_epoch IS NULL
                               AND (member_id_hex || ':' || leaf_index || ':' ||
                                    leaf_instance_id_hex || ':' || leaf_sig_key_hash_hex) NOT IN (
                                    SELECT value FROM json_each(?3)
                               )"
                        ),
                        params![group_id_hex.as_ref(), current_epoch_i64, &bindings_json],
                    )
                    .storage()?;
                let purged = if let Some(threshold) = purge_before_i64 {
                    tx.execute_cached(
                        &format!(
                            "DELETE FROM {table}
                             WHERE group_id_hex = ?1
                               AND inactive_since_epoch IS NOT NULL
                               AND inactive_since_epoch < ?2"
                        ),
                        params![group_id_hex.as_ref(), threshold],
                    )
                    .storage()?
                } else {
                    0
                };
                outcome.reactivated = outcome.reactivated.saturating_add(reactivated);
                outcome.deactivated = outcome.deactivated.saturating_add(deactivated);
                outcome.purged = outcome.purged.saturating_add(purged);
            }
            tx.commit().storage()?;
            Ok(outcome)
        })
    }

    fn ensure_notification_settings(
        &self,
        account_label: &str,
        account_id_hex: &str,
    ) -> StorageResult<()> {
        let conn = self.lock()?;
        ensure_notice_settings(&conn, account_label, account_id_hex)
    }
}

fn ensure_notice_settings(
    conn: &Connection,
    account_label: &str,
    account_id_hex: &str,
) -> StorageResult<()> {
    conn.execute_cached(
        "INSERT INTO notification_settings (
            account_label, account_id_hex, local_notifications_enabled,
            native_push_enabled, updated_at_ms
         )
         VALUES (?1, ?2, 1, 0, ?3)
         ON CONFLICT(account_label) DO UPDATE SET
            account_id_hex = excluded.account_id_hex",
        params![account_label, account_id_hex, unix_now_ms()],
    )
    .storage()?;
    Ok(())
}

fn read_notice_settings(
    conn: &Connection,
    account_label: &str,
) -> StorageResult<AccountNotificationSettings> {
    conn.query_row_cached(
        "SELECT account_label, account_id_hex, local_notifications_enabled,
                native_push_enabled
         FROM notification_settings
         WHERE account_label = ?1",
        params![account_label],
        |row| {
            Ok(AccountNotificationSettings {
                account_label: row.get(0)?,
                account_id_hex: row.get(1)?,
                local_notifications_enabled: row.get::<_, i64>(2)? != 0,
                native_push_enabled: row.get::<_, i64>(3)? != 0,
            })
        },
    )
    .storage()
}

// A join queues the stored registration even if notification settings are
// missing or native push is off.
fn queue_push_registration_share_on_join_tx(
    conn: &Connection,
    group_id_hex: &str,
) -> StorageResult<()> {
    let queued = conn
        .execute_cached(
            "INSERT INTO pending_push_registration_shares (
                group_id_hex, token_fingerprint, registration_updated_at_ms,
                queued_at_ms, last_attempted_at_ms
             )
             SELECT ?1, token_fingerprint, updated_at_ms, ?2, NULL
             FROM push_registration
             WHERE EXISTS (
                SELECT 1 FROM account_groups
                WHERE group_id_hex = ?1 AND self_membership = 'member' AND reinitialized = 0
             )
             LIMIT 1
             ON CONFLICT(group_id_hex) DO UPDATE SET
                token_fingerprint = excluded.token_fingerprint,
                registration_updated_at_ms = excluded.registration_updated_at_ms,
                queued_at_ms = excluded.queued_at_ms,
                last_attempted_at_ms = NULL",
            params![group_id_hex, unix_now_ms()],
        )
        .storage()?;
    if queued > 0 {
        conn.execute_cached("UPDATE push_registration SET last_shared_at_ms = NULL", [])
            .storage()?;
    }
    Ok(())
}

fn queue_push_registration_shares_with_conn(
    conn: &Connection,
    token_fingerprint: &str,
    registration_updated_at_ms: i64,
    queued_at_ms: i64,
) -> StorageResult<usize> {
    conn.execute_cached(
        "DELETE FROM pending_push_registration_shares
         WHERE group_id_hex NOT IN (
            SELECT group_id_hex FROM account_groups WHERE self_membership = 'member' AND reinitialized = 0
         )",
        [],
    )
    .storage()?;
    conn.execute_cached(
        "INSERT INTO pending_push_registration_shares (
            group_id_hex, token_fingerprint, registration_updated_at_ms,
            queued_at_ms, last_attempted_at_ms
         )
         SELECT group_id_hex, ?1, ?2, ?3, NULL
         FROM account_groups
         WHERE self_membership = 'member' AND reinitialized = 0
         ON CONFLICT(group_id_hex) DO UPDATE SET
            token_fingerprint = excluded.token_fingerprint,
            registration_updated_at_ms = excluded.registration_updated_at_ms,
            queued_at_ms = excluded.queued_at_ms,
            last_attempted_at_ms = NULL",
        params![token_fingerprint, registration_updated_at_ms, queued_at_ms],
    )
    .storage()?;
    let count = conn
        .query_row_cached(
            "SELECT COUNT(*) FROM pending_push_registration_shares
             WHERE token_fingerprint = ?1
               AND registration_updated_at_ms = ?2",
            params![token_fingerprint, registration_updated_at_ms],
            |row| row.get::<_, i64>(0),
        )
        .storage()?;
    let count = i64_to_usize(count)?;
    if count > 0 {
        conn.execute_cached("UPDATE push_registration SET last_shared_at_ms = NULL", [])
            .storage()?;
    }
    Ok(count)
}

fn queue_push_registration_removals_with_conn(
    conn: &Connection,
    registration: &AccountPushRegistration,
    queued_at_ms: i64,
) -> StorageResult<usize> {
    conn.execute_cached(
        "INSERT INTO pending_push_registration_removals (
            group_id_hex, account_label, account_id_hex, platform,
            token_fingerprint, server_pubkey_hex, relay_hint,
            registration_created_at_ms, registration_updated_at_ms,
            queued_at_ms, last_attempted_at_ms
         )
         SELECT group_id_hex, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL
         FROM account_groups
         WHERE self_membership = 'member' AND reinitialized = 0
         ON CONFLICT(
            group_id_hex, platform, server_pubkey_hex,
            token_fingerprint, registration_updated_at_ms
         ) DO UPDATE SET
            account_label = excluded.account_label,
            account_id_hex = excluded.account_id_hex,
            relay_hint = excluded.relay_hint,
            registration_created_at_ms = excluded.registration_created_at_ms,
            queued_at_ms = excluded.queued_at_ms,
            last_attempted_at_ms = NULL",
        params![
            &registration.account_label,
            &registration.account_id_hex,
            i64::from(registration.platform),
            &registration.token_fingerprint,
            &registration.server_pubkey_hex,
            &registration.relay_hint,
            registration.created_at_ms,
            registration.updated_at_ms,
            queued_at_ms,
        ],
    )
    .storage()?;
    let count = conn
        .query_row_cached(
            "SELECT COUNT(*) FROM pending_push_registration_removals
             WHERE platform = ?1 AND server_pubkey_hex = ?2
               AND token_fingerprint = ?3 AND registration_updated_at_ms = ?4",
            params![
                i64::from(registration.platform),
                &registration.server_pubkey_hex,
                &registration.token_fingerprint,
                registration.updated_at_ms,
            ],
            |row| row.get::<_, i64>(0),
        )
        .storage()?;
    i64_to_usize(count)
}

fn insert_push_registration_removal_with_conn(
    conn: &Connection,
    group_id_hex: &str,
    registration: &AccountPushRegistration,
    queued_at_ms: i64,
) -> StorageResult<()> {
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    conn.execute_cached(
        "INSERT INTO pending_push_registration_removals (
            group_id_hex, account_label, account_id_hex, platform,
            token_fingerprint, server_pubkey_hex, relay_hint,
            registration_created_at_ms, registration_updated_at_ms,
            queued_at_ms, last_attempted_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL)
         ON CONFLICT(
            group_id_hex, platform, server_pubkey_hex,
            token_fingerprint, registration_updated_at_ms
         ) DO UPDATE SET
            account_label = excluded.account_label,
            account_id_hex = excluded.account_id_hex,
            relay_hint = excluded.relay_hint,
            registration_created_at_ms = excluded.registration_created_at_ms,
            queued_at_ms = excluded.queued_at_ms,
            last_attempted_at_ms = NULL",
        params![
            group_id_hex.as_ref(),
            &registration.account_label,
            &registration.account_id_hex,
            i64::from(registration.platform),
            &registration.token_fingerprint,
            &registration.server_pubkey_hex,
            &registration.relay_hint,
            registration.created_at_ms,
            registration.updated_at_ms,
            queued_at_ms,
        ],
    )
    .storage()?;
    Ok(())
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
///   clamped to `now + max_future_skew_secs`. The clamp is load-bearing here:
///   the legacy-import migration (marmot-app's
///   `migrate_legacy_account_projection_if_needed`) writes a legacy-loaded
///   state into a brand-new store through this arm, and a pre-clamp-era legacy
///   projection can carry a cursor poisoned above the ceiling (mdk#182).
///   Adopting it raw would persist that poison.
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

pub(crate) fn secure_delete_pragma(conn: &Connection) -> StorageResult<i64> {
    conn.query_row_cached("PRAGMA secure_delete", [], |row| row.get(0))
        .storage()
}

pub(crate) fn restore_secure_delete_pragma(conn: &Connection, original: i64) -> StorageResult<()> {
    conn.execute_batch(&format!("PRAGMA secure_delete = {original};"))
        .storage()
}

pub(crate) fn combine_secure_delete_operation_and_restore<T>(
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
fn delete_stale_text_keys(
    conn: &Connection,
    existing_keys_sql: &str,
    existing_keys_params: &[Value],
    delete_sql_prefix: &str,
    delete_prefix_params: &[Value],
    retained_keys: &std::collections::HashSet<&str>,
) -> StorageResult<usize> {
    let existing_keys = projection_rows(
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
    let existing_ids = projection_rows(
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

fn stored_push_registration_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<AccountStoredPushRegistration> {
    Ok(AccountStoredPushRegistration {
        registration: AccountPushRegistration {
            account_label: row.get(0)?,
            account_id_hex: row.get(1)?,
            platform: i64_to_u8(row.get(2)?, 2)?,
            token_fingerprint: row.get(3)?,
            server_pubkey_hex: row.get(5)?,
            relay_hint: row.get(6)?,
            created_at_ms: row.get(7)?,
            updated_at_ms: row.get(8)?,
            last_shared_at_ms: row.get(9)?,
        },
        token_bytes: row.get(4)?,
    })
}

fn write_push_token(
    conn: &Connection,
    group_id_hex: &str,
    token: &AccountGroupPushToken,
) -> StorageResult<()> {
    conn.execute_cached(
        "INSERT INTO group_push_tokens (
                    group_id_hex, member_id_hex, leaf_index, platform, token_fingerprint,
                    server_pubkey_hex, relay_hint, encrypted_token, owner_ts, owner_sig,
                    record_digest, updated_at_ms
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                 ON CONFLICT(group_id_hex, member_id_hex, leaf_index, platform, server_pubkey_hex)
                 DO UPDATE SET
                    token_fingerprint = excluded.token_fingerprint,
                    relay_hint = excluded.relay_hint,
                    encrypted_token = excluded.encrypted_token,
                    owner_ts = excluded.owner_ts,
                    owner_sig = excluded.owner_sig,
                    record_digest = excluded.record_digest,
                    updated_at_ms = excluded.updated_at_ms",
        params![
            group_id_hex,
            &token.member_id_hex,
            i64::from(token.leaf_index),
            i64::from(token.platform),
            &token.token_fingerprint,
            &token.server_pubkey_hex,
            &token.relay_hint,
            &token.encrypted_token,
            token.owner_ts,
            &token.owner_sig,
            &token.record_digest,
            token.updated_at_ms,
        ],
    )
    .storage()?;
    Ok(())
}

fn group_push_token_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AccountGroupPushToken> {
    Ok(AccountGroupPushToken {
        group_id_hex: row.get(0)?,
        member_id_hex: row.get(1)?,
        leaf_index: i64_to_u32(row.get(2)?, 2)?,
        platform: i64_to_u8(row.get(3)?, 3)?,
        token_fingerprint: row.get(4)?,
        server_pubkey_hex: row.get(5)?,
        relay_hint: row.get(6)?,
        encrypted_token: row.get(7)?,
        owner_ts: row.get(8)?,
        owner_sig: row.get(9)?,
        record_digest: row.get(10)?,
        updated_at_ms: row.get(11)?,
    })
}

fn group_push_token_tombstone_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<AccountGroupPushTokenTombstone> {
    let token_fingerprint: Option<String> = row.get(8)?;
    let owner_sig: Option<String> = row.get(9)?;
    Ok(AccountGroupPushTokenTombstone {
        group_id_hex: row.get(0)?,
        member_id_hex: row.get(1)?,
        leaf_index: i64_to_u32(row.get(2)?, 2)?,
        platform: i64_to_u8(row.get(3)?, 3)?,
        server_pubkey_hex: row.get(4)?,
        owner_ts: row.get(5)?,
        record_digest: row.get(6)?,
        created_at_ms: row.get(7)?,
        // The schema stores both or neither.
        removal_proof: token_fingerprint
            .zip(owner_sig)
            .map(
                |(token_fingerprint, owner_sig)| AccountPushTokenRemovalProof {
                    token_fingerprint,
                    owner_sig,
                },
            ),
    })
}

/// Identifies one push record key `(group, member, leaf, platform, server)`,
/// shared by the live `group_push_tokens` table and the tombstone table.
#[derive(Clone, Copy)]
struct PushTokenKey<'a> {
    group_id_hex: &'a str,
    member_id_hex: &'a str,
    leaf_index: u32,
    platform: u8,
    server_pubkey_hex: &'a str,
}

/// Compare the incoming (owner timestamp, record digest) against both kinds of record.
fn push_stamp_strictly_newer(
    incoming: (i64, &str),
    tombstone: Option<&(i64, String)>,
    live: Option<&(i64, String)>,
) -> bool {
    [tombstone, live]
        .into_iter()
        .flatten()
        .all(|(ts, digest)| incoming > (*ts, digest.as_str()))
}

impl PushTokenKey<'_> {
    fn params(self) -> impl rusqlite::Params {
        (
            self.group_id_hex,
            self.member_id_hex,
            self.leaf_index,
            self.platform,
            self.server_pubkey_hex,
        )
    }
}

fn read_push_token_stamp(
    tx: &rusqlite::Connection,
    key: PushTokenKey<'_>,
) -> StorageResult<Option<(i64, String)>> {
    tx.query_row_cached(
        "SELECT owner_ts, record_digest FROM group_push_tokens
         WHERE group_id_hex = ?1 AND member_id_hex = ?2 AND leaf_index = ?3
           AND platform = ?4 AND server_pubkey_hex = ?5",
        key.params(),
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .optional()
    .storage()
}

fn read_push_tombstone_stamp(
    tx: &rusqlite::Connection,
    key: PushTokenKey<'_>,
) -> StorageResult<Option<(i64, String)>> {
    tx.query_row_cached(
        "SELECT owner_ts, record_digest FROM group_push_token_tombstones
         WHERE group_id_hex = ?1 AND member_id_hex = ?2 AND leaf_index = ?3
           AND platform = ?4 AND server_pubkey_hex = ?5",
        key.params(),
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .optional()
    .storage()
}

fn delete_push_token(tx: &rusqlite::Connection, key: PushTokenKey<'_>) -> StorageResult<()> {
    tx.execute_cached(
        "DELETE FROM group_push_tokens
         WHERE group_id_hex = ?1 AND member_id_hex = ?2 AND leaf_index = ?3
           AND platform = ?4 AND server_pubkey_hex = ?5",
        key.params(),
    )
    .storage()?;
    Ok(())
}

fn delete_push_tombstone(tx: &rusqlite::Connection, key: PushTokenKey<'_>) -> StorageResult<()> {
    tx.execute_cached(
        "DELETE FROM group_push_token_tombstones
         WHERE group_id_hex = ?1 AND member_id_hex = ?2 AND leaf_index = ?3
           AND platform = ?4 AND server_pubkey_hex = ?5",
        key.params(),
    )
    .storage()?;
    Ok(())
}

#[derive(Clone, Copy)]
struct PushTokenV2Key<'a> {
    group_id_hex: &'a str,
    member_id_hex: &'a str,
    leaf_index: u32,
    leaf_instance_id_hex: &'a str,
    leaf_sig_key_hash_hex: &'a str,
    platform: u8,
    server_pubkey_hex: &'a str,
}

impl PushTokenV2Key<'_> {
    fn params(self) -> impl rusqlite::Params {
        (
            self.group_id_hex,
            self.member_id_hex,
            self.leaf_index,
            self.leaf_instance_id_hex,
            self.leaf_sig_key_hash_hex,
            self.platform,
            self.server_pubkey_hex,
        )
    }
}

fn push_v2_table(is_tombstone: bool) -> &'static str {
    if is_tombstone {
        "group_push_token_tombstones_v2"
    } else {
        "group_push_tokens_v2"
    }
}

fn read_push_v2_stamp(
    tx: &rusqlite::Connection,
    is_tombstone: bool,
    key: PushTokenV2Key<'_>,
) -> StorageResult<Option<(i64, String)>> {
    let table = push_v2_table(is_tombstone);
    tx.query_row_cached(
        &format!(
            "SELECT owner_ts, record_digest FROM {table}
             WHERE group_id_hex = ?1 AND member_id_hex = ?2 AND leaf_index = ?3
               AND leaf_instance_id_hex = ?4 AND leaf_sig_key_hash_hex = ?5
               AND platform = ?6 AND server_pubkey_hex = ?7"
        ),
        key.params(),
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .optional()
    .storage()
}

fn delete_push_v2_row(
    tx: &rusqlite::Connection,
    is_tombstone: bool,
    key: PushTokenV2Key<'_>,
) -> StorageResult<()> {
    let table = push_v2_table(is_tombstone);
    tx.execute_cached(
        &format!(
            "DELETE FROM {table}
             WHERE group_id_hex = ?1 AND member_id_hex = ?2 AND leaf_index = ?3
               AND leaf_instance_id_hex = ?4 AND leaf_sig_key_hash_hex = ?5
               AND platform = ?6 AND server_pubkey_hex = ?7"
        ),
        key.params(),
    )
    .storage()?;
    Ok(())
}

fn push_server_kem_config_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<AccountPushServerKemConfig> {
    Ok(AccountPushServerKemConfig {
        server_pubkey_hex: row.get(0)?,
        server_kem_pk: row.get(1)?,
        server_key_id_hex: row.get(2)?,
        updated_at_ms: row.get(3)?,
    })
}

fn group_push_token_v2_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<AccountGroupPushTokenV2> {
    let inactive: Option<i64> = row.get(14)?;
    Ok(AccountGroupPushTokenV2 {
        group_id_hex: row.get(0)?,
        member_id_hex: row.get(1)?,
        leaf_index: i64_to_u32(row.get(2)?, 2)?,
        leaf_instance_id_hex: row.get(3)?,
        leaf_sig_key_hash_hex: row.get(4)?,
        platform: i64_to_u8(row.get(5)?, 5)?,
        server_pubkey_hex: row.get(6)?,
        token_fingerprint: row.get(7)?,
        relay_hint: row.get(8)?,
        encrypted_token: row.get(9)?,
        owner_ts: i64_to_u64_col(row.get(10)?, 10)?,
        owner_sig: row.get(11)?,
        record_digest: row.get(12)?,
        updated_at_ms: row.get(13)?,
        inactive_since_epoch: optional_i64_to_u64_col(inactive, 14)?,
    })
}

fn group_push_token_tombstone_v2_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<AccountGroupPushTokenTombstoneV2> {
    let inactive: Option<i64> = row.get(12)?;
    Ok(AccountGroupPushTokenTombstoneV2 {
        group_id_hex: row.get(0)?,
        member_id_hex: row.get(1)?,
        leaf_index: i64_to_u32(row.get(2)?, 2)?,
        leaf_instance_id_hex: row.get(3)?,
        leaf_sig_key_hash_hex: row.get(4)?,
        platform: i64_to_u8(row.get(5)?, 5)?,
        server_pubkey_hex: row.get(6)?,
        token_fingerprint: row.get(7)?,
        owner_ts: i64_to_u64_col(row.get(8)?, 8)?,
        owner_sig: row.get(9)?,
        record_digest: row.get(10)?,
        created_at_ms: row.get(11)?,
        inactive_since_epoch: optional_i64_to_u64_col(inactive, 12)?,
    })
}

fn i64_to_u64_col(value: i64, column: usize) -> rusqlite::Result<u64> {
    u64::try_from(value).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(column, Type::Integer, Box::new(err))
    })
}

fn optional_i64_to_u64_col(value: Option<i64>, column: usize) -> rusqlite::Result<Option<u64>> {
    value.map(|val| i64_to_u64_col(val, column)).transpose()
}

fn i64_to_u8(value: i64, column: usize) -> rusqlite::Result<u8> {
    u8::try_from(value).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(column, Type::Integer, Box::new(err))
    })
}

fn i64_to_u16(value: i64, column: usize) -> rusqlite::Result<u16> {
    u16::try_from(value).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(column, Type::Integer, Box::new(err))
    })
}

fn group_push_gossip_state_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<AccountGroupPushGossipState> {
    let snapshot_owed_after_epoch: Option<i64> = row.get(3)?;
    let join_window_jitter_draw: Option<i64> = row.get(7)?;
    let announce_retry_count: i64 = row.get(8)?;
    Ok(AccountGroupPushGossipState {
        group_id_hex: row.get(0)?,
        joining_since_ms: row.get(4)?,
        joined_at_ms: row.get(1)?,
        join_window_counted_ms: row.get(5)?,
        announce_owed_at_ms: row.get(6)?,
        last_announced_at_ms: row.get(2)?,
        snapshot_owed_after_epoch: snapshot_owed_after_epoch
            .map(|epoch| {
                u64::try_from(epoch).map_err(|err| {
                    rusqlite::Error::FromSqlConversionFailure(3, Type::Integer, Box::new(err))
                })
            })
            .transpose()?,
        join_window_jitter_draw: join_window_jitter_draw.map(i64::cast_unsigned),
        announce_retry_count: i64_to_u32(announce_retry_count, 8)?,
        announce_retry_after_ms: row.get(9)?,
    })
}

fn push_repair_ask_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredPushRepairAsk> {
    let announcer_leaf_index: i64 = row.get(1)?;
    let gossip_version: i64 = row.get(2)?;
    let rank: i64 = row.get(3)?;
    let source_epoch: i64 = row.get(4)?;
    Ok(StoredPushRepairAsk {
        group_id_hex: row.get(0)?,
        announcer_leaf_index: i64_to_u32(announcer_leaf_index, 1)?,
        gossip_version: u8::try_from(gossip_version).map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(2, Type::Integer, Box::new(err))
        })?,
        rank: i64_to_u32(rank, 3)?,
        source_epoch: u64::try_from(source_epoch).map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(4, Type::Integer, Box::new(err))
        })?,
        have_prefixes: row.get(5)?,
        covered_json: row.get(6)?,
        decided_due_at_ms: row.get(7)?,
        decided_lacking_json: row.get(8)?,
        created_at_ms: row.get(9)?,
        claimed_at_ms: row.get(10)?,
    })
}

fn push_repair_reply_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredPushRepairReply> {
    let announcer_leaf_index: i64 = row.get(1)?;
    let gossip_version: i64 = row.get(2)?;
    Ok(StoredPushRepairReply {
        group_id_hex: row.get(0)?,
        announcer_leaf_index: i64_to_u32(announcer_leaf_index, 1)?,
        gossip_version: u8::try_from(gossip_version).map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(2, Type::Integer, Box::new(err))
        })?,
        replied_at_ms: row.get(3)?,
    })
}

fn i64_to_u32(value: i64, column: usize) -> rusqlite::Result<u32> {
    u32::try_from(value).map_err(|err| {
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
    let raw_groups = projection_rows(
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

/// Delete a reinitialized group's queued push shares and removals, gossip
/// state, and cached tokens, so no push work stays owed to a group that no
/// longer carries messages.
pub(crate) fn retire_group_push_state_tx(
    conn: &Connection,
    group_id_hex: &str,
) -> StorageResult<()> {
    for table in [
        "pending_push_registration_shares",
        "pending_push_registration_removals",
        "group_push_gossip_state",
        "group_push_repair_asks",
        "group_push_repair_replies",
        "group_push_tokens",
        "group_push_token_tombstones",
        "group_push_tokens_v2",
        "group_push_token_tombstones_v2",
    ] {
        conn.execute_cached(
            &format!("DELETE FROM {table} WHERE group_id_hex = ?1"),
            params![group_id_hex],
        )
        .storage()?;
    }
    Ok(())
}

/// Queue the current push registration's share with `group_id_hex` when that
/// group is a live chat this account is a member of and native push is on.
/// `account_label` narrows the registration; `None` takes the database's own
/// (one account per database), for callers that run below the account layer,
/// such as a `ReInit` stitch.
pub(crate) fn queue_push_registration_share_for_group_tx(
    conn: &Connection,
    account_label: Option<&str>,
    group_id_hex: &str,
    queued_at_ms: i64,
) -> StorageResult<bool> {
    let queued = conn
        .execute_cached(
            "INSERT INTO pending_push_registration_shares (
                group_id_hex, token_fingerprint, registration_updated_at_ms,
                queued_at_ms, last_attempted_at_ms
             )
             SELECT account_groups.group_id_hex,
                    push_registration.token_fingerprint,
                    push_registration.updated_at_ms, ?3, NULL
             FROM account_groups
             CROSS JOIN push_registration
             JOIN notification_settings
               ON notification_settings.account_label = push_registration.account_label
             WHERE account_groups.group_id_hex = ?2
               AND account_groups.self_membership = 'member'
               AND account_groups.reinitialized = 0
               AND (?1 IS NULL OR push_registration.account_label = ?1)
               AND notification_settings.native_push_enabled = 1
             ON CONFLICT(group_id_hex) DO UPDATE SET
                token_fingerprint = excluded.token_fingerprint,
                registration_updated_at_ms = excluded.registration_updated_at_ms,
                queued_at_ms = excluded.queued_at_ms,
                last_attempted_at_ms = NULL",
            params![account_label, group_id_hex, queued_at_ms],
        )
        .storage()?
        > 0;
    if queued {
        conn.execute_cached(
            "UPDATE push_registration SET last_shared_at_ms = NULL
             WHERE ?1 IS NULL OR account_label = ?1",
            params![account_label],
        )
        .storage()?;
    }
    Ok(queued)
}

#[cfg(test)]
mod tests;
