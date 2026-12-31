//! Durable, bounded acquisition intent. Network/source policy belongs to marmot-app.
use super::*;
use crate::SqliteAppStorage;
use crate::base::connection::{CachedSql, canonical_group_id_hex};
use crate::{ChatPresentationRead, ChatPresentationVersion, SelectedAvatar};

/// The held-chat condition over a `chat_list_rows` alias and a LEFT JOINed
/// `account_groups` alias, which wins where present (as the chat list's own
/// scope does). Migration 0253 spells the same rule in its triggers.
macro_rules! avatar_chat_held {
    ($r:literal, $g:literal) => {
        concat!(
            "COALESCE(",
            $g,
            ".pending_confirmation, ",
            $r,
            ".pending_confirmation) != 0
             OR COALESCE(",
            $g,
            ".self_membership, ",
            $r,
            ".self_membership)
                IN ('left', 'removed', 'device_removed')
             OR EXISTS(SELECT 1 FROM chat_presentation_dependencies d
                 JOIN user_blocks b ON b.public_key = d.member_id_hex
                 WHERE d.group_id_hex = ",
            $r,
            ".group_id_hex AND (d.roles & 2) != 0)"
        )
    };
}

/// The avatar acquisition `q` is for a blocked account (mdk#4230): a blocked
/// member's own picture, or a chat whose avatar is a blocked peer's picture
/// (the owners migration 0253's `avatar_peer_blocked` trigger drops work for).
/// MDK never fetches it: the claim skips it and the schedule does not wait for
/// it, so a request made before a block, or a host's request that raced one,
/// cannot fetch or refresh it. It is read from the block list at each claim,
/// so an unblock releases the work with no write. An identity avatar matches
/// by its owner key (`identity:<chat>:<member>`), not its request
/// registration, which capacity eviction can drop while the work stays.
macro_rules! blocked_avatar_owner {
    () => {
        " AND NOT EXISTS(SELECT 1 FROM avatar_assets ba WHERE ba.token = q.token AND (
            EXISTS(SELECT 1 FROM user_blocks b WHERE ba.owner_key GLOB ('identity:*:' || b.public_key))
            OR ba.owner_key IN (
            SELECT 'chat:' || lower(hex(r.presentation_row_epoch)) FROM user_blocks b
                JOIN chat_presentation_dependencies d ON d.member_id_hex = b.public_key AND (d.roles & 2) != 0
                JOIN chat_list_rows r ON r.group_id_hex = d.group_id_hex)))"
    };
}

macro_rules! encrypted_avatar_only {
    () => {
        " AND CASE WHEN json_valid(CAST(q.descriptor AS TEXT))
            THEN json_type(CAST(q.descriptor AS TEXT), '$.value.EncryptedGroupImage') = 'object'
            ELSE 0 END"
    };
}

#[derive(serde::Serialize, serde::Deserialize)]
struct DescriptorEnvelope {
    format: u8,
    value: SelectedAvatar,
}

/// Acquisition state is independent of whether stale bytes are still usable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum AvatarAcquisitionState {
    Idle,
    Queued,
    Fetching,
    RetryScheduled,
    Blocked,
    /// The avatar is a blocked account's picture (mdk#4230): a blocked
    /// member's own, or a direct chat's whose peer is blocked. MDK does not
    /// fetch or refresh it until the account is unblocked; bytes it already
    /// holds still read.
    HeldForBlockedAccount,
    /// Held by the account's automatic fetch policy (mdk#4225, mdk#2512):
    /// the `RemoteImage` avatar is blocked by the current network/category rule
    /// (such as `Restricted` / Lockdown Mode or `remote_avatars = Never`),
    /// `TrustedOnly` sender audience, `disable_public_avatar_acquisition`, or
    /// belongs to a pending/ended chat from an unfollowed stranger whose URL is
    /// outside deployment-trusted origins. Call `request_explicit_avatar_assets`
    /// on user tap to load and persist approval; bytes already held still read.
    HeldForPolicy,
}

/// Policy filter applied when scheduling or claiming `RemoteImage` avatar work.
/// `EncryptedGroupImage` avatars always bypass public-avatar host/sender gates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvatarWorkFilter {
    /// Process-wide kill switch (`MarmotAppConfig::acquire_public_avatars`).
    /// When false, no `RemoteImage` avatar is fetched, even on explicit tap.
    pub acquire_public_avatars: bool,
    /// Whether automatic `RemoteImage` fetches are currently allowed by
    /// `policy.remote_avatars` and the runtime network class.
    pub include_public: bool,
    pub own_account_id_hex: Option<String>,
    pub sender_audience: crate::AutoFetchSenderAudience,
    pub host_policy: crate::AutoFetchHostPolicy,
    /// Normalized lowercase origins (`scheme://host[:non_default_port]`) of
    /// deployment-trusted media/image endpoints.
    pub trusted_origins: Vec<String>,
    /// Lowercase 64-char hex pubkeys from this account's locally cached Nostr
    /// follow list (`kind:3`).
    pub followed_accounts: std::collections::HashSet<String>,
}

impl Default for AvatarWorkFilter {
    fn default() -> Self {
        Self {
            acquire_public_avatars: true,
            include_public: false,
            own_account_id_hex: None,
            sender_audience: crate::AutoFetchSenderAudience::default(),
            host_policy: crate::AutoFetchHostPolicy::default(),
            trusted_origins: Vec::new(),
            followed_accounts: std::collections::HashSet::new(),
        }
    }
}

impl AvatarWorkFilter {
    pub fn allow_all_public() -> Self {
        Self {
            acquire_public_avatars: true,
            include_public: true,
            own_account_id_hex: None,
            sender_audience: crate::AutoFetchSenderAudience::AllMembers,
            host_policy: crate::AutoFetchHostPolicy::AllowSenderLocators,
            trusted_origins: Vec::new(),
            followed_accounts: std::collections::HashSet::new(),
        }
    }

    pub fn encrypted_only() -> Self {
        Self {
            acquire_public_avatars: false,
            include_public: false,
            ..Self::default()
        }
    }

    fn allows_all_unfiltered_public(&self) -> bool {
        self.acquire_public_avatars
            && self.include_public
            && self.sender_audience == crate::AutoFetchSenderAudience::AllMembers
            && self.host_policy == crate::AutoFetchHostPolicy::AllowSenderLocators
    }
}

/// Extract a canonical lowercase `scheme://host[:non_default_port]` origin for
/// exact host-policy comparison. Rejects URLs with userinfo or missing host.
pub(crate) fn normalized_url_origin(raw: &str) -> Option<String> {
    let (scheme, rest) = raw.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let lower = authority.to_ascii_lowercase();
    let stripped = match (
        scheme.as_str(),
        lower.strip_suffix(":443"),
        lower.strip_suffix(":80"),
    ) {
        ("https", Some(host), _) if !host.is_empty() => host,
        ("http", _, Some(host)) if !host.is_empty() => host,
        _ => lower.as_str(),
    };
    Some(format!("{scheme}://{stripped}"))
}

/// Returns true if `url` shares scheme, host, and effective port with any
/// configured trusted origin (e.g. `MarmotDeployment::new_group_media_endpoints`
/// or `group_image_endpoint`).
pub fn url_matches_trusted_origins(url: &str, trusted_origins: &[String]) -> bool {
    let Some(origin) = normalized_url_origin(url) else {
        return false;
    };
    trusted_origins.iter().any(|trusted| {
        normalized_url_origin(trusted).as_deref() == Some(origin.as_str()) || trusted == &origin
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RemoteImagePolicyVerdict {
    Disallowed,
    Allowed {
        /// True when the avatar was admitted only because its initial URL
        /// matched `trusted_origins` under `TrustedServersOnly`, so every HTTP
        /// redirect must reach a trusted origin or stay on the redirecting
        /// host's registrable domain with the same scheme and port.
        restrict_redirects_to_trusted_origins: bool,
    },
}

fn chat_owner_key_from_owner_key(owner_key: &str) -> Option<&str> {
    if owner_key.starts_with("chat:") {
        Some(owner_key)
    } else if let Some(rest) = owner_key.strip_prefix("identity:") {
        rest.rsplit_once(':').map(|(chat, _)| chat)
    } else {
        None
    }
}

fn decode_chat_row_epoch(chat_owner_key: &str) -> Option<Vec<u8>> {
    let hex_epoch = chat_owner_key.strip_prefix("chat:")?;
    if hex_epoch.len() != 32 {
        return None;
    }
    hex::decode(hex_epoch).ok()
}

fn owner_pubkey_for_owner_key(conn: &Connection, owner_key: &str) -> StorageResult<Option<String>> {
    if let Some(rest) = owner_key.strip_prefix("identity:") {
        return Ok(rest.rsplit_once(':').map(|(_, member)| member.to_owned()));
    }
    if let Some(row_epoch) = decode_chat_row_epoch(owner_key) {
        return conn
            .query_row_cached(
                "SELECT d.member_id_hex
                 FROM chat_list_rows r
                 JOIN chat_presentation_dependencies d ON d.group_id_hex = r.group_id_hex
                 WHERE r.presentation_row_epoch = ?1
                   AND (d.roles & 2) != 0
                 LIMIT 1",
                [row_epoch],
                |r| r.get(0),
            )
            .optional()
            .storage();
    }
    Ok(None)
}

fn is_trusted_sender_conn(conn: &Connection, pubkey: &str) -> StorageResult<bool> {
    let Ok(canonical) = crate::canonical_fetch_sender_pubkey(pubkey) else {
        return Ok(false);
    };
    conn.query_row_cached(
        "SELECT EXISTS(SELECT 1 FROM trusted_fetch_senders WHERE public_key = ?1)",
        [canonical],
        |r| r.get(0),
    )
    .storage()
}

fn is_approved_avatar_owner_conn(conn: &Connection, pubkey: &str) -> StorageResult<bool> {
    let Ok(canonical) = crate::canonical_fetch_sender_pubkey(pubkey) else {
        return Ok(false);
    };
    conn.query_row_cached(
        "SELECT EXISTS(SELECT 1 FROM approved_avatar_owners WHERE public_key = ?1)",
        [canonical],
        |r| r.get(0),
    )
    .storage()
}

fn is_chat_accepted_by_group_conn(conn: &Connection, group: &str) -> StorageResult<bool> {
    let group = canonical_group_id_hex(group);
    conn.query_row_cached(
        "SELECT EXISTS(
             SELECT 1 FROM chat_list_rows r
             LEFT JOIN account_groups g ON g.group_id_hex = r.group_id_hex
             WHERE r.group_id_hex = ?1
               AND COALESCE(g.pending_confirmation, r.pending_confirmation) = 0
               AND COALESCE(g.self_membership, r.self_membership)
                   NOT IN ('left', 'removed', 'device_removed')
         )",
        [group.as_ref()],
        |r| r.get(0),
    )
    .storage()
}

fn is_chat_accepted_by_owner_key_conn(conn: &Connection, owner_key: &str) -> StorageResult<bool> {
    let Some(row_epoch) = chat_owner_key_from_owner_key(owner_key).and_then(decode_chat_row_epoch)
    else {
        return Ok(false);
    };
    conn.query_row_cached(
        "SELECT EXISTS(
             SELECT 1 FROM chat_list_rows r
             LEFT JOIN account_groups g ON g.group_id_hex = r.group_id_hex
             WHERE r.presentation_row_epoch = ?1
               AND COALESCE(g.pending_confirmation, r.pending_confirmation) = 0
               AND COALESCE(g.self_membership, r.self_membership)
                   NOT IN ('left', 'removed', 'device_removed')
         )",
        [row_epoch],
        |r| r.get(0),
    )
    .storage()
}

#[expect(
    clippy::too_many_arguments,
    reason = "policy evaluation takes each orthogonal dimension explicitly"
)]
fn evaluate_remote_image_policy_conn(
    conn: &Connection,
    owner_key: Option<&str>,
    group: Option<&str>,
    owner_pubkey: Option<&str>,
    url: &str,
    explicit_request: bool,
    user_approved: bool,
    filter: &AvatarWorkFilter,
) -> StorageResult<RemoteImagePolicyVerdict> {
    if !filter.acquire_public_avatars {
        return Ok(RemoteImagePolicyVerdict::Disallowed);
    }
    if explicit_request {
        return Ok(RemoteImagePolicyVerdict::Allowed {
            restrict_redirects_to_trusted_origins: false,
        });
    }
    if !filter.include_public {
        return Ok(RemoteImagePolicyVerdict::Disallowed);
    }
    let is_own = owner_pubkey.is_some_and(|pk| {
        filter
            .own_account_id_hex
            .as_deref()
            .is_some_and(|own| pk.eq_ignore_ascii_case(own))
    });
    let is_trusted_sender = if is_own {
        true
    } else if let Some(pk) = owner_pubkey {
        is_trusted_sender_conn(conn, pk)?
    } else {
        false
    };
    if is_trusted_sender {
        return Ok(RemoteImagePolicyVerdict::Allowed {
            restrict_redirects_to_trusted_origins: false,
        });
    }
    if filter.sender_audience == crate::AutoFetchSenderAudience::TrustedOnly {
        return Ok(RemoteImagePolicyVerdict::Disallowed);
    }
    if user_approved {
        return Ok(RemoteImagePolicyVerdict::Allowed {
            restrict_redirects_to_trusted_origins: false,
        });
    }
    if let Some(pk) = owner_pubkey
        && is_approved_avatar_owner_conn(conn, pk)?
    {
        return Ok(RemoteImagePolicyVerdict::Allowed {
            restrict_redirects_to_trusted_origins: false,
        });
    }
    let is_followed = owner_pubkey.is_some_and(|pk| {
        !filter.followed_accounts.is_empty()
            && filter.followed_accounts.contains(&pk.to_ascii_lowercase())
    });
    if is_followed {
        return Ok(RemoteImagePolicyVerdict::Allowed {
            restrict_redirects_to_trusted_origins: false,
        });
    }
    let chat_accepted = if let Some(group) = group {
        is_chat_accepted_by_group_conn(conn, group)?
    } else if let Some(owner_key) = owner_key {
        is_chat_accepted_by_owner_key_conn(conn, owner_key)?
    } else {
        false
    };
    if chat_accepted {
        return Ok(RemoteImagePolicyVerdict::Allowed {
            restrict_redirects_to_trusted_origins: false,
        });
    }
    if let Some(pk) = owner_pubkey
        && crate::cross::trusted_rosters::is_member_of_accepted_chat_conn(conn, pk)?
    {
        return Ok(RemoteImagePolicyVerdict::Allowed {
            restrict_redirects_to_trusted_origins: false,
        });
    }
    if filter.host_policy == crate::AutoFetchHostPolicy::AllowSenderLocators {
        return Ok(RemoteImagePolicyVerdict::Allowed {
            restrict_redirects_to_trusted_origins: false,
        });
    }
    if url_matches_trusted_origins(url, &filter.trusted_origins) {
        return Ok(RemoteImagePolicyVerdict::Allowed {
            restrict_redirects_to_trusted_origins: true,
        });
    }
    Ok(RemoteImagePolicyVerdict::Disallowed)
}

/// One claimed attempt. Private fencing fields prevent a superseded worker from
/// completing a newer attempt. The descriptor lives only in protected storage.
pub struct AvatarAcquisition {
    pub reference: AvatarAssetRef,
    pub descriptor: SelectedAvatar,
    revision: u64,
    attempt: Vec<u8>,
    explicit_request: bool,
    restrict_redirects_to_trusted_origins: bool,
}
impl AvatarAcquisition {
    pub(super) fn revision(&self) -> u64 {
        self.revision
    }
    pub(super) fn attempt(&self) -> &[u8] {
        &self.attempt
    }
    /// Whether this attempt was explicitly requested by a user tap, bypassing
    /// automatic fetch policy leases.
    pub fn is_explicit(&self) -> bool {
        self.explicit_request
    }
    /// Whether this `RemoteImage` was admitted solely by matching a trusted
    /// origin. Each redirect must then reach a trusted origin or stay on
    /// the redirecting host's registrable domain, scheme and port.
    pub fn restrict_redirects_to_trusted_origins(&self) -> bool {
        self.restrict_redirects_to_trusted_origins
    }
}
/// The claimed attempt `attempt` is still the one fetching `token`.
pub(super) fn attempt_current_in(
    conn: &Connection,
    token: &[u8],
    attempt: &[u8],
) -> StorageResult<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM avatar_acquisition WHERE token = ?1 AND attempt = ?2 AND state = 2)",
        params![token, attempt],
        |r| r.get(0),
    )
    .storage()
}
/// Ends attempt `attempt` and schedules the next refresh at `refresh_at`.
/// Also clears `explicit_request` as a safeguard (the one-shot bypass is
/// already consumed atomically at claim time in `claim_avatar_acquisition_filtered`);
/// durable approval stays in `approved_avatar_owners` and `user_approved`.
pub(super) fn settle_attempt_in(
    conn: &Connection,
    token: &[u8],
    attempt: &[u8],
    refresh_at: Option<i64>,
) -> StorageResult<()> {
    conn.execute(
        "UPDATE avatar_acquisition
         SET state = 0, due = ?1, failures = 0, priority = 0, attempt = NULL,
             explicit_request = 0, restricted_refusal = 0
         WHERE token = ?2 AND attempt = ?3",
        params![refresh_at, token, attempt],
    )
    .storage()?;
    Ok(())
}
impl fmt::Debug for AvatarAcquisition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AvatarAcquisition").finish_non_exhaustive()
    }
}

impl SqliteAppStorage {
    /// Persist demand after selecting an authoritative source. Callers must
    /// propagate errors out of any enclosing transaction. Repeated demand joins
    /// existing work and never clears a retry deadline or duplicates a fetch.
    pub fn request_avatar_acquisition(
        &self,
        owner: &str,
        selected: &SelectedAvatar,
        visible: bool,
    ) -> StorageResult<Option<AvatarAssetRef>> {
        self.bind_avatar_demand(owner, selected, Some(visible))
    }

    /// Binds `owner` to `selected`'s source and, with `demand`, queues its
    /// acquisition at that priority. Without it, a changed source still drops
    /// the old source's work, and same-source work stays as it was.
    fn bind_avatar_demand(
        &self,
        owner: &str,
        selected: &SelectedAvatar,
        demand: Option<bool>,
    ) -> StorageResult<Option<AvatarAssetRef>> {
        validate_key(owner)?;
        let source = match selected {
            SelectedAvatar::RemoteImage { cache_key, .. }
            | SelectedAvatar::EncryptedGroupImage { cache_key, .. } => cache_key,
            SelectedAvatar::Placeholder { .. } => {
                self.lock()?
                    .execute("DELETE FROM avatar_assets WHERE owner_key = ?1", [owner])
                    .storage()?;
                return Ok(None);
            }
        };
        let descriptor = serde_json::to_vec(&DescriptorEnvelope {
            format: 1,
            value: selected.clone(),
        })
        .map_err(|_| invalid("invalid avatar descriptor"))?;
        if descriptor.len() > 16384 {
            return Err(invalid("oversized avatar descriptor"));
        }
        self.connection.with_transaction(|| {
            // Delete changed-source intent before rotating the FK target. This
            // and the replacement binding share the outer transaction.
            self.lock()?.execute(
                "DELETE FROM avatar_acquisition WHERE token IN
                 (SELECT token FROM avatar_assets WHERE owner_key = ?1 AND source_key <> ?2)",
                params![owner, source],
            ).storage()?;
            let reference = self.bind_avatar_source(owner, source)?;
            if let Some(visible) = demand {
                self.lock()?.execute(
                    "INSERT INTO avatar_acquisition(token, descriptor, due, priority) VALUES(?1, ?2, 0, ?3)
                     ON CONFLICT(token) DO UPDATE SET priority = max(priority, excluded.priority)",
                    params![reference.token, descriptor, visible],
                ).storage()?;
            }
            Ok(Some(reference))
        })
    }

    /// Metadata-only lookup for the current conversation incarnation. Owner
    /// keys use its fixed-size row epoch, never an artificial MLS group-ID limit.
    pub fn chat_avatar_reference(&self, group: &str) -> StorageResult<Option<AvatarAssetRef>> {
        let conn = self.lock()?;
        let owner = owner_for_chat(&conn, group)?;
        match owner {
            Some(owner) => reference_for_owner(&conn, &owner),
            None => Ok(None),
        }
    }

    fn avatar_chat_owner(&self, group: &str) -> StorageResult<Option<String>> {
        owner_for_chat(&*self.lock()?, group)
    }

    /// Whether MDK holds `group`'s avatars until the host asks for one: a
    /// pending invitation, a chat this account no longer belongs to (declined,
    /// left or removed), or a chat whose avatar is a blocked peer's picture.
    /// The sender chose those pictures, and fetching one unasked shows its
    /// server this device's address and activity. Migration 0253's triggers
    /// keep queued work in step when a chat starts or stops being held.
    fn avatar_chat_held(&self, group: &str) -> StorageResult<bool> {
        self.lock()?
            .query_row_cached(
                concat!(
                    "SELECT EXISTS(SELECT 1 FROM chat_list_rows r
                     LEFT JOIN account_groups g ON g.group_id_hex = r.group_id_hex
                     WHERE r.group_id_hex = ?1 AND (",
                    avatar_chat_held!("r", "g"),
                    "))"
                ),
                [group],
                |r| r.get(0),
            )
            .storage()
    }

    /// Same-source maintenance does not bind or re-demand evicted entries. A
    /// held chat (`avatar_chat_held`) binds its source without demand.
    pub(crate) fn maintain_chat_avatar(
        &self,
        group: &str,
        old: Option<&SelectedAvatar>,
        selected: &SelectedAvatar,
    ) -> StorageResult<()> {
        let group = canonical_group_id_hex(group);
        if old != Some(selected) {
            let owner = self
                .avatar_chat_owner(&group)?
                .ok_or_else(|| invalid("avatar conversation missing"))?;
            let demand = (!self.avatar_chat_held(&group)?).then_some(false);
            self.bind_avatar_demand(&owner, selected, demand)?;
            // An unchanged presentation cannot consume upgrade work that has
            // not created demand yet. Bootstrap itself always passes old=None.
            self.lock()?
                .execute(
                    "DELETE FROM avatar_acquisition_bootstrap WHERE group_id_hex = ?1",
                    [group.as_ref()],
                )
                .storage()?;
        }
        Ok(())
    }

    /// When the avatar pass next has work: the earliest `due` of an
    /// acquisition (a request, a lease end, a retry or a refresh), and
    /// whether the one-time bootstrap still has rows. Reads only (mdk#2923).
    pub fn avatar_work_schedule(&self) -> StorageResult<(Option<u64>, bool)> {
        self.avatar_work_schedule_for(true)
    }

    pub fn avatar_work_schedule_for(
        &self,
        include_public: bool,
    ) -> StorageResult<(Option<u64>, bool)> {
        let filter = if include_public {
            AvatarWorkFilter::allow_all_public()
        } else {
            AvatarWorkFilter::encrypted_only()
        };
        self.avatar_work_schedule_filtered(&filter)
    }

    /// Like [`Self::avatar_work_schedule_for`], applying the account's
    /// automatic fetch policy (`sender_audience`, `host_policy`, accepted
    /// chats, Nostr follows, explicit approvals, and trusted origins) to
    /// `RemoteImage` rows while leaving `EncryptedGroupImage` rows unaffected.
    pub fn avatar_work_schedule_filtered(
        &self,
        filter: &AvatarWorkFilter,
    ) -> StorageResult<(Option<u64>, bool)> {
        if !filter.acquire_public_avatars || filter.allows_all_unfiltered_public() {
            let sql = if filter.acquire_public_avatars {
                concat!(
                    "SELECT (SELECT MIN(CASE WHEN q.state = 4 AND q.restricted_refusal = 1 THEN 0 ELSE q.due END)
                             FROM avatar_acquisition q
                             WHERE ((q.due IS NOT NULL AND q.policy_held = 0)
                                 OR (q.state = 4 AND q.restricted_refusal = 1))",
                    blocked_avatar_owner!(),
                    "), EXISTS(SELECT 1 FROM avatar_acquisition_bootstrap)"
                )
            } else {
                concat!(
                    "SELECT (SELECT MIN(due) FROM avatar_acquisition q WHERE due IS NOT NULL AND q.policy_held = 0",
                    encrypted_avatar_only!(),
                    blocked_avatar_owner!(),
                    "), EXISTS(SELECT 1 FROM avatar_acquisition_bootstrap)"
                )
            };
            let (due, bootstrap): (Option<i64>, bool) = self
                .lock()?
                .query_row_cached(sql, [], |row| Ok((row.get(0)?, row.get(1)?)))
                .storage()?;
            return Ok((due.map(|due| u64::try_from(due).unwrap_or(0)), bootstrap));
        }

        let conn = self.lock()?;
        let bootstrap: bool = conn
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM avatar_acquisition_bootstrap)",
                [],
                |row| row.get(0),
            )
            .storage()?;
        let mut stmt = conn
            .prepare_cached(concat!(
                "SELECT CASE WHEN q.state = 4 AND q.restricted_refusal = 1 THEN 0 ELSE q.due END AS eff_due,
                        q.descriptor, a.owner_key, q.explicit_request, q.user_approved,
                        q.state, q.restricted_refusal
                 FROM avatar_acquisition q JOIN avatar_assets a USING(token)
                 WHERE ((q.due IS NOT NULL AND q.policy_held = 0)
                     OR (q.state = 4 AND q.restricted_refusal = 1))",
                blocked_avatar_owner!(),
                " ORDER BY eff_due ASC, q.token ASC"
            ))
            .storage()?;
        let mut rows = stmt.query([]).storage()?;
        while let Some(row) = rows.next().storage()? {
            let due: i64 = row.get(0).storage()?;
            let bytes: Vec<u8> = row.get(1).storage()?;
            let owner_key: String = row.get(2).storage()?;
            let explicit_request: bool = row.get(3).storage()?;
            let user_approved: bool = row.get(4).storage()?;
            let state: i64 = row.get(5).storage()?;
            let restricted_refusal: bool = row.get(6).storage()?;
            let is_restricted_blocked = state == 4 && restricted_refusal;
            let allowed = match serde_json::from_slice::<DescriptorEnvelope>(&bytes) {
                Ok(env) if env.format == 1 => match env.value {
                    SelectedAvatar::EncryptedGroupImage { .. } => !is_restricted_blocked,
                    SelectedAvatar::RemoteImage { ref url, .. } => {
                        let pk = owner_pubkey_for_owner_key(&conn, &owner_key)?;
                        let verdict = evaluate_remote_image_policy_conn(
                            &conn,
                            Some(&owner_key),
                            None,
                            pk.as_deref(),
                            url,
                            explicit_request,
                            user_approved,
                            filter,
                        )?;
                        if is_restricted_blocked {
                            matches!(
                                verdict,
                                RemoteImagePolicyVerdict::Allowed {
                                    restrict_redirects_to_trusted_origins: false
                                }
                            )
                        } else {
                            !matches!(verdict, RemoteImagePolicyVerdict::Disallowed)
                        }
                    }
                    SelectedAvatar::Placeholder { .. } => false,
                },
                _ => !is_restricted_blocked, // let claim quarantine malformed rows
            };
            if allowed {
                return Ok((Some(u64::try_from(due).unwrap_or(0)), bootstrap));
            }
        }
        Ok((None, bootstrap))
    }

    /// Evaluate whether a `RemoteImage` avatar for `group`/`member` at `url` is
    /// allowed to be fetched automatically under `filter`.
    pub fn avatar_remote_image_allowed(
        &self,
        group: &str,
        member: Option<&str>,
        url: &str,
        filter: &AvatarWorkFilter,
    ) -> StorageResult<bool> {
        self.avatar_remote_image_allowed_for_target(group, member, None, url, filter)
    }

    /// Like [`Self::avatar_remote_image_allowed`], also recognizing existing
    /// `explicit_request` / `user_approved` flags on `reference` so passive
    /// viewport requests never re-hold a target the user already tapped to load.
    pub fn avatar_remote_image_allowed_for_target(
        &self,
        group: &str,
        member: Option<&str>,
        reference: Option<&AvatarAssetRef>,
        url: &str,
        filter: &AvatarWorkFilter,
    ) -> StorageResult<bool> {
        let conn = self.lock()?;
        let (explicit_request, user_approved) = if let Some(reference) = reference {
            conn.query_row_cached(
                "SELECT explicit_request, user_approved FROM avatar_acquisition WHERE token = ?1",
                [&reference.token],
                |r| Ok((r.get::<_, bool>(0)?, r.get::<_, bool>(1)?)),
            )
            .optional()
            .storage()?
            .unwrap_or((false, false))
        } else {
            (false, false)
        };
        let owner_pubkey = if let Some(member) = member {
            Some(member.to_owned())
        } else {
            let group = canonical_group_id_hex(group);
            conn.query_row_cached(
                "SELECT member_id_hex FROM chat_presentation_dependencies
                 WHERE group_id_hex = ?1 AND (roles & 2) != 0 LIMIT 1",
                [group.as_ref()],
                |r| r.get(0),
            )
            .optional()
            .storage()?
        };
        Ok(!matches!(
            evaluate_remote_image_policy_conn(
                &conn,
                None,
                Some(group),
                owner_pubkey.as_deref(),
                url,
                explicit_request,
                user_approved,
                filter,
            )?,
            RemoteImagePolicyVerdict::Disallowed
        ))
    }

    /// List all explicitly approved avatar owner pubkeys for this account.
    pub fn approved_avatar_owners(&self) -> StorageResult<Vec<String>> {
        self.connection.with_read_only(|conn| {
            let mut stmt = conn
                .prepare_cached("SELECT public_key FROM approved_avatar_owners ORDER BY public_key")
                .storage()?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .storage()?
                .collect::<Result<Vec<_>, _>>()
                .storage()?;
            Ok(rows)
        })
    }

    /// One bounded upgrade pass. The durable bootstrap ledger is consumed once;
    /// reopening never recreates demand for images subsequently evicted.
    pub fn bootstrap_avatar_acquisition(&self) -> StorageResult<bool> {
        let pending: bool = self
            .lock()?
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM avatar_acquisition_bootstrap)",
                [],
                |r| r.get(0),
            )
            .storage()?;
        if !pending {
            return Ok(false);
        }
        self.connection.with_transaction(|| {
            let groups = self.lock()?.prepare(
                "SELECT group_id_hex FROM avatar_acquisition_bootstrap ORDER BY group_id_hex LIMIT 64"
            ).storage()?.query_map([], |r| r.get::<_, String>(0)).storage()?
                .collect::<Result<Vec<_>, _>>().storage()?;
            for group in &groups {
                if let ChatPresentationRead::Ready(value) = self.chat_presentation(group)? {
                    self.maintain_chat_avatar(group, None, &value.presentation.avatar)?;
                } else {
                    // Normal presentation maintenance will create demand when
                    // the pending selection is committed.
                    self.lock()?.execute("DELETE FROM avatar_acquisition_bootstrap WHERE group_id_hex = ?1", [group]).storage()?;
                }
            }
            Ok(groups.len() == 64)
        })
    }

    /// Called once by the exclusive account owner after worker reconstruction.
    /// An interrupted attempt has no published partial bytes and can resume.
    pub fn resume_avatar_acquisition(&self) -> StorageResult<()> {
        self.lock()?
            .execute(
                "UPDATE avatar_acquisition SET state = 1, due = 0, attempt = NULL WHERE state = 2",
                [],
            )
            .storage()?;
        Ok(())
    }

    /// Claim at most one due attempt. Call only after reserving media capacity.
    pub fn claim_avatar_acquisition(&self, now: u64) -> StorageResult<Option<AvatarAcquisition>> {
        self.claim_avatar_acquisition_for(now, true)
    }

    pub fn claim_avatar_acquisition_for(
        &self,
        now: u64,
        include_public: bool,
    ) -> StorageResult<Option<AvatarAcquisition>> {
        let filter = if include_public {
            AvatarWorkFilter::allow_all_public()
        } else {
            AvatarWorkFilter::encrypted_only()
        };
        self.claim_avatar_acquisition_filtered(now, &filter)
    }

    /// Persist `policy_held` on an existing avatar acquisition row without
    /// altering its `state` or `due` timestamp, so snapshots and subscriptions
    /// report `HeldForPolicy`, due-work scans skip it, and release restores its
    /// exact prior refresh/backoff schedule.
    pub fn set_avatar_policy_held(
        &self,
        reference: &crate::AvatarAssetRef,
        held: bool,
        _now: u64,
    ) -> StorageResult<bool> {
        let conn = self.lock()?;
        if held {
            Ok(conn
                .execute(
                    "UPDATE avatar_acquisition SET policy_held = 1
                     WHERE token = ?1 AND state IN (0, 1, 3) AND policy_held = 0",
                    [&reference.token],
                )
                .storage()?
                == 1)
        } else {
            Ok(conn
                .execute(
                    "UPDATE avatar_acquisition SET policy_held = 0
                     WHERE token = ?1 AND policy_held = 1",
                    [&reference.token],
                )
                .storage()?
                == 1)
        }
    }
}

#[derive(Default)]
struct PolicyHoldPlan {
    to_hold: Vec<Vec<u8>>,
    to_release: Vec<Vec<u8>>,
    to_requeue: Vec<Vec<u8>>,
}

impl PolicyHoldPlan {
    fn is_empty(&self) -> bool {
        self.to_hold.is_empty() && self.to_release.is_empty() && self.to_requeue.is_empty()
    }

    fn classify(
        &mut self,
        token: Vec<u8>,
        policy_held: bool,
        state: i64,
        restricted_refusal: bool,
        verdict: RemoteImagePolicyVerdict,
    ) {
        if state == 4 && restricted_refusal {
            if matches!(
                verdict,
                RemoteImagePolicyVerdict::Allowed {
                    restrict_redirects_to_trusted_origins: false
                }
            ) {
                self.to_requeue.push(token);
            }
            return;
        }
        let allowed = !matches!(verdict, RemoteImagePolicyVerdict::Disallowed);
        if !allowed && !policy_held {
            self.to_hold.push(token);
        } else if allowed && policy_held {
            self.to_release.push(token);
        }
    }
}

struct PendingRemotePolicyRow {
    token: Vec<u8>,
    url: String,
    policy_held: bool,
    user_approved: bool,
    state: i64,
    restricted_refusal: bool,
    owner_pubkey: Option<String>,
    canonical_pubkey: Option<String>,
    chat_row_epoch: Option<Vec<u8>>,
    needs_chat_peer_lookup: bool,
}

fn classify_matching_pending(
    pending: &mut Vec<PendingRemotePolicyRow>,
    plan: &mut PolicyHoldPlan,
    verdict: RemoteImagePolicyVerdict,
    predicate: impl Fn(&PendingRemotePolicyRow) -> bool,
) {
    let mut i = 0;
    while i < pending.len() {
        if predicate(&pending[i]) {
            let row = pending.swap_remove(i);
            plan.classify(
                row.token,
                row.policy_held,
                row.state,
                row.restricted_refusal,
                verdict,
            );
        } else {
            i += 1;
        }
    }
}

fn distinct_canonical_pubkeys(pending: &[PendingRemotePolicyRow]) -> Vec<&str> {
    let mut seen = std::collections::HashSet::new();
    pending
        .iter()
        .filter_map(|row| row.canonical_pubkey.as_deref())
        .filter(|pk| seen.insert(*pk))
        .collect()
}

fn query_matching_text_keys(
    conn: &Connection,
    sql: &str,
    keys: &[&str],
) -> StorageResult<std::collections::HashSet<String>> {
    let mut matched = std::collections::HashSet::new();
    if keys.is_empty() {
        return Ok(matched);
    }
    let key_array = crate::base::codec::text_array(keys.iter().copied());
    let mut stmt = conn.prepare_cached(sql).storage()?;
    let rows = stmt
        .query_map(params![key_array], |row| row.get::<_, String>(0))
        .storage()?;
    for row in rows {
        matched.insert(row.storage()?);
    }
    Ok(matched)
}

fn plan_avatar_policy_holds(
    conn: &Connection,
    filter: &AvatarWorkFilter,
) -> StorageResult<PolicyHoldPlan> {
    let mut plan = PolicyHoldPlan::default();
    let mut pending: Vec<PendingRemotePolicyRow> = Vec::new();
    {
        let mut stmt = conn
            .prepare_cached(
                "SELECT q.token, q.descriptor, a.owner_key, q.policy_held,
                        q.explicit_request, q.user_approved, q.state, q.restricted_refusal
                 FROM avatar_acquisition q JOIN avatar_assets a USING(token)
                 WHERE (q.policy_held = 0 AND q.state IN (0, 1, 3) AND q.due IS NOT NULL)
                    OR q.policy_held = 1
                    OR (q.state = 4 AND q.restricted_refusal = 1)",
            )
            .storage()?;
        let mut rows = stmt.query([]).storage()?;
        while let Some(r) = rows.next().storage()? {
            let token: Vec<u8> = r.get(0).storage()?;
            let bytes: Vec<u8> = r.get(1).storage()?;
            let owner_key: String = r.get(2).storage()?;
            let policy_held: bool = r.get(3).storage()?;
            let explicit_request: bool = r.get(4).storage()?;
            let user_approved: bool = r.get(5).storage()?;
            let state: i64 = r.get(6).storage()?;
            let restricted_refusal: bool = r.get(7).storage()?;
            let Ok(env) = serde_json::from_slice::<DescriptorEnvelope>(&bytes) else {
                continue;
            };
            if env.format != 1 {
                continue;
            }
            let SelectedAvatar::RemoteImage { url, .. } = env.value else {
                if policy_held {
                    plan.to_release.push(token);
                }
                continue;
            };
            if !filter.acquire_public_avatars {
                plan.classify(
                    token,
                    policy_held,
                    state,
                    restricted_refusal,
                    RemoteImagePolicyVerdict::Disallowed,
                );
                continue;
            }
            if explicit_request || filter.allows_all_unfiltered_public() {
                plan.classify(
                    token,
                    policy_held,
                    state,
                    restricted_refusal,
                    RemoteImagePolicyVerdict::Allowed {
                        restrict_redirects_to_trusted_origins: false,
                    },
                );
                continue;
            }
            if !filter.include_public {
                plan.classify(
                    token,
                    policy_held,
                    state,
                    restricted_refusal,
                    RemoteImagePolicyVerdict::Disallowed,
                );
                continue;
            }
            let (owner_pubkey, chat_row_epoch, needs_chat_peer_lookup) =
                if let Some(rest) = owner_key.strip_prefix("identity:") {
                    let (chat_part, member) = match rest.rsplit_once(':') {
                        Some((chat, member)) => (Some(chat), Some(member.to_owned())),
                        None => (None, None),
                    };
                    (member, chat_part.and_then(decode_chat_row_epoch), false)
                } else {
                    let epoch = decode_chat_row_epoch(&owner_key);
                    let needs_lookup = epoch.is_some();
                    (None, epoch, needs_lookup)
                };
            pending.push(PendingRemotePolicyRow {
                token,
                url,
                policy_held,
                user_approved,
                state,
                restricted_refusal,
                owner_pubkey,
                canonical_pubkey: None,
                chat_row_epoch,
                needs_chat_peer_lookup,
            });
        }
    }
    if pending.is_empty() {
        return Ok(plan);
    }

    let unrestricted = RemoteImagePolicyVerdict::Allowed {
        restrict_redirects_to_trusted_origins: false,
    };

    // Resolve peer pubkeys for `chat:<row_epoch>` avatars in one cached query.
    let mut peer_epochs_seen = std::collections::HashSet::new();
    let peer_epochs: Vec<&[u8]> = pending
        .iter()
        .filter(|row| row.needs_chat_peer_lookup)
        .filter_map(|row| row.chat_row_epoch.as_deref())
        .filter(|epoch| peer_epochs_seen.insert(*epoch))
        .collect();
    if !peer_epochs.is_empty() {
        let epoch_array = crate::base::codec::blob_array(peer_epochs.iter().copied());
        let mut peer_by_epoch: std::collections::HashMap<Vec<u8>, String> =
            std::collections::HashMap::with_capacity(peer_epochs.len());
        let mut stmt = conn
            .prepare_cached(
                "SELECT r.presentation_row_epoch, d.member_id_hex
                 FROM chat_list_rows r
                 JOIN chat_presentation_dependencies d ON d.group_id_hex = r.group_id_hex
                 WHERE r.presentation_row_epoch IN rarray(?1)
                   AND (d.roles & 2) != 0",
            )
            .storage()?;
        let rows = stmt
            .query_map(params![epoch_array], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, String>(1)?))
            })
            .storage()?;
        for row in rows {
            let (epoch, member_id_hex) = row.storage()?;
            peer_by_epoch.entry(epoch).or_insert(member_id_hex);
        }
        for row in &mut pending {
            if row.needs_chat_peer_lookup
                && let Some(epoch) = row.chat_row_epoch.as_deref()
                && let Some(member) = peer_by_epoch.get(epoch)
            {
                row.owner_pubkey = Some(member.clone());
            }
        }
    }

    if let Some(own) = filter.own_account_id_hex.as_deref() {
        classify_matching_pending(&mut pending, &mut plan, unrestricted, |row| {
            row.owner_pubkey
                .as_deref()
                .is_some_and(|pk| pk.eq_ignore_ascii_case(own))
        });
        if pending.is_empty() {
            return Ok(plan);
        }
    }

    for row in &mut pending {
        row.canonical_pubkey = row
            .owner_pubkey
            .as_deref()
            .and_then(|pk| crate::canonical_fetch_sender_pubkey(pk).ok());
    }

    let trusted_senders = query_matching_text_keys(
        conn,
        "SELECT public_key FROM trusted_fetch_senders WHERE public_key IN rarray(?1)",
        &distinct_canonical_pubkeys(&pending),
    )?;
    if !trusted_senders.is_empty() {
        classify_matching_pending(&mut pending, &mut plan, unrestricted, |row| {
            row.canonical_pubkey
                .as_deref()
                .is_some_and(|pk| trusted_senders.contains(pk))
        });
        if pending.is_empty() {
            return Ok(plan);
        }
    }

    if filter.sender_audience == crate::AutoFetchSenderAudience::TrustedOnly {
        for row in pending {
            plan.classify(
                row.token,
                row.policy_held,
                row.state,
                row.restricted_refusal,
                RemoteImagePolicyVerdict::Disallowed,
            );
        }
        return Ok(plan);
    }

    classify_matching_pending(&mut pending, &mut plan, unrestricted, |row| {
        row.user_approved
            || row.owner_pubkey.as_deref().is_some_and(|pk| {
                !filter.followed_accounts.is_empty()
                    && filter.followed_accounts.contains(&pk.to_ascii_lowercase())
            })
    });
    if pending.is_empty() {
        return Ok(plan);
    }

    let approved_owners = query_matching_text_keys(
        conn,
        "SELECT public_key FROM approved_avatar_owners WHERE public_key IN rarray(?1)",
        &distinct_canonical_pubkeys(&pending),
    )?;
    if !approved_owners.is_empty() {
        classify_matching_pending(&mut pending, &mut plan, unrestricted, |row| {
            row.canonical_pubkey
                .as_deref()
                .is_some_and(|pk| approved_owners.contains(pk))
        });
        if pending.is_empty() {
            return Ok(plan);
        }
    }

    let mut chat_epochs_seen = std::collections::HashSet::new();
    let chat_epochs: Vec<&[u8]> = pending
        .iter()
        .filter_map(|row| row.chat_row_epoch.as_deref())
        .filter(|epoch| chat_epochs_seen.insert(*epoch))
        .collect();
    if !chat_epochs.is_empty() {
        let epoch_array = crate::base::codec::blob_array(chat_epochs.iter().copied());
        let mut accepted_epochs = std::collections::HashSet::new();
        let mut stmt = conn
            .prepare_cached(
                "SELECT DISTINCT r.presentation_row_epoch
                 FROM chat_list_rows r
                 LEFT JOIN account_groups g ON g.group_id_hex = r.group_id_hex
                 WHERE r.presentation_row_epoch IN rarray(?1)
                   AND COALESCE(g.pending_confirmation, r.pending_confirmation) = 0
                   AND COALESCE(g.self_membership, r.self_membership)
                       NOT IN ('left', 'removed', 'device_removed')",
            )
            .storage()?;
        let rows = stmt
            .query_map(params![epoch_array], |r| r.get::<_, Vec<u8>>(0))
            .storage()?;
        for row in rows {
            accepted_epochs.insert(row.storage()?);
        }
        if !accepted_epochs.is_empty() {
            classify_matching_pending(&mut pending, &mut plan, unrestricted, |row| {
                row.chat_row_epoch
                    .as_deref()
                    .is_some_and(|epoch| accepted_epochs.contains(epoch))
            });
            if pending.is_empty() {
                return Ok(plan);
            }
        }
    }

    let accepted_members = crate::cross::trusted_rosters::accepted_chat_members_conn(
        conn,
        &distinct_canonical_pubkeys(&pending),
    )?;
    if !accepted_members.is_empty() {
        classify_matching_pending(&mut pending, &mut plan, unrestricted, |row| {
            row.canonical_pubkey
                .as_deref()
                .is_some_and(|pk| accepted_members.contains(pk))
        });
        if pending.is_empty() {
            return Ok(plan);
        }
    }

    for row in pending {
        let verdict = if filter.host_policy == crate::AutoFetchHostPolicy::AllowSenderLocators {
            unrestricted
        } else if url_matches_trusted_origins(&row.url, &filter.trusted_origins) {
            RemoteImagePolicyVerdict::Allowed {
                restrict_redirects_to_trusted_origins: true,
            }
        } else {
            RemoteImagePolicyVerdict::Disallowed
        };
        plan.classify(
            row.token,
            row.policy_held,
            row.state,
            row.restricted_refusal,
            verdict,
        );
    }

    Ok(plan)
}

fn apply_avatar_policy_holds(conn: &Connection, plan: &PolicyHoldPlan) -> StorageResult<bool> {
    let mut changed = false;
    for (tokens, held) in [(&plan.to_hold, true), (&plan.to_release, false)] {
        if !tokens.is_empty() {
            let token_array = crate::base::codec::blob_array(tokens.iter().map(Vec::as_slice));
            changed |= conn
                .execute_cached(
                    "UPDATE avatar_acquisition SET policy_held = ?2 WHERE token IN rarray(?1)",
                    params![token_array, held],
                )
                .storage()?
                > 0;
        }
    }
    if !plan.to_requeue.is_empty() {
        let token_array = crate::base::codec::blob_array(plan.to_requeue.iter().map(Vec::as_slice));
        changed |= conn
            .execute_cached(
                "UPDATE avatar_acquisition
                 SET state = 1, due = 0, failures = 0, policy_held = 0, restricted_refusal = 0
                 WHERE token IN rarray(?1) AND state = 4 AND restricted_refusal = 1",
                params![token_array],
            )
            .storage()?
            > 0;
    }
    Ok(changed)
}

impl SqliteAppStorage {
    /// Re-evaluate `policy_held` on queued/held `RemoteImage` rows and requeue
    /// redirect-restricted permanent refusals once policy becomes unrestricted.
    ///
    /// Probes under a read-only snapshot first so steady-state worker passes
    /// with no transitions take zero SQLite write locks; when transitions exist,
    /// re-evaluates inside a single write transaction for TOCTOU safety.
    /// Never triggers immediate re-downloads of cached idle avatars or resets
    /// retry backoff. Returns whether any row changed state.
    pub fn sync_avatar_policy_holds(
        &self,
        _now: u64,
        filter: &AvatarWorkFilter,
    ) -> StorageResult<bool> {
        if !self.connection.is_current_thread_transaction_owner() {
            let plan = self
                .connection
                .with_deferred_read_only(|conn| plan_avatar_policy_holds(conn, filter))?;
            if plan.is_empty() {
                return Ok(false);
            }
        }
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let plan = plan_avatar_policy_holds(&conn, filter)?;
            apply_avatar_policy_holds(&conn, &plan)
        })
    }

    /// Claim at most one due attempt matching `filter`. `EncryptedGroupImage`
    /// avatars are always eligible; `RemoteImage` avatars are subject to
    /// `filter`'s network, sender-trust, accepted-chat, follow-list, explicit
    /// approval, and host-policy gates.
    pub fn claim_avatar_acquisition_filtered(
        &self,
        now: u64,
        filter: &AvatarWorkFilter,
    ) -> StorageResult<Option<AvatarAcquisition>> {
        let now = u64_to_i64(now)?;
        let acquire_public = filter.acquire_public_avatars;
        let unfiltered_public = filter.allows_all_unfiltered_public();
        let due_sql = if acquire_public {
            concat!(
                "SELECT EXISTS(SELECT 1 FROM avatar_acquisition q WHERE due <= ?1 AND q.policy_held = 0",
                blocked_avatar_owner!(),
                ")"
            )
        } else {
            concat!(
                "SELECT EXISTS(SELECT 1 FROM avatar_acquisition q WHERE due <= ?1 AND q.policy_held = 0",
                encrypted_avatar_only!(),
                blocked_avatar_owner!(),
                ")"
            )
        };
        let due: bool = self
            .lock()?
            .query_row_cached(due_sql, [now], |row| row.get(0))
            .storage()?;
        if !due {
            return Ok(None);
        }
        macro_rules! claim_sql {
            ($($filter:expr)?) => {
                concat!(
                    "SELECT a.token, q.descriptor, a.content_revision, m.store_epoch, a.owner_key, q.explicit_request, q.user_approved
                     FROM avatar_acquisition q JOIN avatar_assets a USING(token)
                     CROSS JOIN chat_presentation_meta m
                     WHERE q.due <= ?1 AND q.policy_held = 0 AND m.id = 1",
                    blocked_avatar_owner!(),
                    $($filter,)?
                    " ORDER BY q.priority DESC, q.due, q.token"
                )
            };
        }
        let claim_sql = if acquire_public {
            claim_sql!()
        } else {
            claim_sql!(encrypted_avatar_only!())
        };
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let mut stmt = conn.prepare_cached(claim_sql).storage()?;
            let mut rows = stmt.query([now]).storage()?;
            let mut chosen = None;
            while let Some(r) = rows.next().storage()? {
                let token: Vec<u8> = r.get(0).storage()?;
                let bytes: Vec<u8> = r.get(1).storage()?;
                let revision: i64 = r.get(2).storage()?;
                let store_epoch: Vec<u8> = r.get(3).storage()?;
                let owner_key: String = r.get(4).storage()?;
                let explicit_request: bool = r.get(5).storage()?;
                let user_approved: bool = r.get(6).storage()?;
                let descriptor = match serde_json::from_slice::<DescriptorEnvelope>(&bytes) {
                    Ok(value) if value.format == 1 => value.value,
                    _ => {
                        drop(rows);
                        drop(stmt);
                        // A malformed derived job must not starve all later work.
                        conn.execute(
                            "UPDATE avatar_acquisition SET state = 4, due = NULL, attempt = NULL WHERE token = ?1",
                            [&token],
                        )
                        .storage()?;
                        return Ok(None);
                    }
                };
                let mut restrict_redirects_to_trusted_origins = false;
                if !unfiltered_public
                    && let SelectedAvatar::RemoteImage { ref url, .. } = descriptor
                {
                    let pk = owner_pubkey_for_owner_key(&conn, &owner_key)?;
                    match evaluate_remote_image_policy_conn(
                        &conn,
                        Some(&owner_key),
                        None,
                        pk.as_deref(),
                        url,
                        explicit_request,
                        user_approved,
                        filter,
                    )? {
                        RemoteImagePolicyVerdict::Disallowed => continue,
                        RemoteImagePolicyVerdict::Allowed {
                            restrict_redirects_to_trusted_origins: restrict,
                        } => {
                            restrict_redirects_to_trusted_origins = restrict;
                        }
                    }
                }
                chosen = Some((
                    token,
                    descriptor,
                    revision,
                    store_epoch,
                    explicit_request,
                    restrict_redirects_to_trusted_origins,
                ));
                break;
            }
            drop(rows);
            drop(stmt);
            let Some((
                token,
                descriptor,
                revision,
                store_epoch,
                explicit_request,
                restrict_redirects_to_trusted_origins,
            )) = chosen
            else {
                return Ok(None);
            };
            // Consume the one-shot `explicit_request` bypass atomically at
            // claim time while keeping its value on the returned
            // `AvatarAcquisition` for dispatch. Retryable failures,
            // post-restart resumes, and later 24 h refreshes therefore always
            // follow current automatic policy (`Restricted`, `Never`,
            // `TrustedOnly`).
            conn.execute(
                "UPDATE avatar_acquisition
                 SET state = 2, due = ?2, attempt = randomblob(16),
                     explicit_request = 0, restricted_refusal = 0
                 WHERE token = ?1",
                params![token, now.saturating_add(120)],
            )
            .storage()?;
            let attempt = conn
                .query_row(
                    "SELECT attempt FROM avatar_acquisition WHERE token = ?1",
                    [&token],
                    |r| r.get(0),
                )
                .storage()?;
            Ok(Some(AvatarAcquisition {
                reference: AvatarAssetRef { token, store_epoch },
                descriptor,
                revision: u64::try_from(revision)
                    .map_err(|_| invalid("invalid avatar revision"))?,
                attempt,
                explicit_request,
                restrict_redirects_to_trusted_origins,
            }))
        })
    }

    /// Commit complete validated bytes and the next refresh together. A source
    /// change, eviction, restart, or competing publication fences this completion.
    pub fn complete_avatar_acquisition(
        &self,
        job: &AvatarAcquisition,
        image: &AvatarImage,
        refresh_at: Option<u64>,
    ) -> StorageResult<AvatarPublishResult> {
        self.connection.with_transaction(|| {
            if !self.avatar_attempt_current(job)? {
                return Ok(AvatarPublishResult::Superseded);
            }
            let result = self.publish_avatar(&job.reference, job.revision, image, refresh_at)?;
            // A newer content revision also releases this attempt; it must not
            // leave a permanently fetching row after losing the publication CAS.
            settle_attempt_in(
                &*self.lock()?,
                &job.reference.token,
                &job.attempt,
                refresh_at.map(u64_to_i64).transpose()?,
            )?;
            Ok(result)
        })
    }

    /// Ends a claimed attempt whose file-backed publication was refused (a
    /// newer revision won) and schedules the next refresh. A committed
    /// `AvatarPublication::for_acquisition` settles its attempt itself, so
    /// calling this afterwards changes nothing. `false` when the attempt is
    /// no longer current.
    pub fn settle_avatar_acquisition(
        &self,
        job: &AvatarAcquisition,
        refresh_at: Option<u64>,
    ) -> StorageResult<bool> {
        let refresh_at = refresh_at.map(u64_to_i64).transpose()?;
        self.connection.with_transaction(|| {
            if !self.avatar_attempt_current(job)? {
                return Ok(false);
            }
            settle_attempt_in(
                &*self.lock()?,
                &job.reference.token,
                &job.attempt,
                refresh_at,
            )?;
            Ok(true)
        })
    }

    /// Exponential retries (60s..1h) slow to one daily probe after 16 consecutive
    /// failures, so an extended outage cannot strand a source permanently. The
    /// HTTP helper retains its own bounded per-attempt retry budget. Policy
    /// failures can block until a source change; existing usable bytes are retained.
    pub fn fail_avatar_acquisition(
        &self,
        job: &AvatarAcquisition,
        now: u64,
        retryable: bool,
    ) -> StorageResult<bool> {
        self.connection.with_transaction(|| {
            if !self.avatar_attempt_current(job)? {
                return Ok(false);
            }
            let conn = self.lock()?;
            let failures: u32 = conn
                .query_row(
                    "SELECT failures FROM avatar_acquisition WHERE token = ?1",
                    [&job.reference.token],
                    |r| r.get(0),
                )
                .storage()?;
            let delay = if failures >= 15 {
                24 * 60 * 60
            } else {
                (60_u64 << failures.min(6)).min(3600)
            };
            let due = retryable
                .then(|| now.saturating_add(delay))
                .map(u64_to_i64)
                .transpose()?;
            let restricted_refusal = !retryable && job.restrict_redirects_to_trusted_origins();
            conn.execute(
                "UPDATE avatar_acquisition
                 SET state = ?1, due = ?2, failures = min(failures + 1, 16),
                     priority = 0, attempt = NULL, restricted_refusal = ?4
                 WHERE token = ?3",
                params![
                    if retryable { 3 } else { 4 },
                    due,
                    job.reference.token,
                    restricted_refusal
                ],
            )
            .storage()?;
            Ok(true)
        })
    }

    fn avatar_attempt_current(&self, job: &AvatarAcquisition) -> StorageResult<bool> {
        self.lock()?.query_row(
            "SELECT EXISTS(SELECT 1 FROM avatar_acquisition q CROSS JOIN chat_presentation_meta m
             WHERE q.token = ?1 AND q.attempt = ?2 AND q.state = 2 AND m.id = 1 AND m.store_epoch = ?3)",
            params![job.reference.token, job.attempt, job.reference.store_epoch], |r| r.get(0),
        ).storage()
    }

    /// Current binding for a conversation identity, including its previous source.
    pub fn avatar_identity_reference(
        &self,
        group: &str,
        member: &str,
    ) -> StorageResult<Option<AvatarAssetRef>> {
        let Some(chat) = self.avatar_chat_owner(group)? else {
            return Ok(None);
        };
        self.avatar_reference(&format!("identity:{chat}:{member}"))
    }

    /// Register only an explicitly requested conversation identity. Placeholder
    /// registrations survive until profile data arrives; capacity eviction drops
    /// registration too, so background maintenance cannot refill evicted images.
    pub fn request_identity_avatar_acquisition(
        &self,
        group: &str,
        member: &str,
        selected: &SelectedAvatar,
        version: &ChatPresentationVersion,
    ) -> StorageResult<Option<AvatarAssetRef>> {
        let group = canonical_group_id_hex(group);
        self.connection.with_transaction(|| {
            let chat_owner = self.avatar_chat_owner(&group)?.ok_or_else(|| invalid("avatar conversation missing"))?;
            let owner = format!("identity:{chat_owner}:{member}");
            validate_key(&owner)?;
            let current = self.identity_avatar_version_current(&owner, version)?;
            // Preserve the explicit registration even while presentation is
            // adopting a new directory incarnation. Never publish that stale
            // selection or downgrade a newer registration's profile version.
            let reference = if current { self.request_avatar_acquisition(&owner, selected, true)? } else { None };
            let conn = self.lock()?;
            let accessed = next_access(&conn)?;
            conn.execute("INSERT INTO avatar_identity_demand(owner_key, group_id_hex, member_id_hex, accessed, profile_epoch, profile_revision)
                VALUES(?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(owner_key) DO UPDATE SET accessed = excluded.accessed,
                    profile_epoch = CASE WHEN ?7 THEN excluded.profile_epoch ELSE profile_epoch END,
                    profile_revision = CASE WHEN ?7 THEN excluded.profile_revision ELSE profile_revision END",
                params![owner, group.as_ref(), member, accessed, version.store_epoch, u64_to_i64(version.revision)?, current]).storage()?;
            conn.execute("DELETE FROM avatar_identity_demand WHERE owner_key IN
                (SELECT owner_key FROM avatar_identity_demand ORDER BY accessed DESC, owner_key DESC LIMIT -1 OFFSET 2048)", []).storage()?;
            Ok(reference)
        })
    }

    /// One bounded page; never crawls historical roster membership.
    pub fn requested_avatar_identities_after(
        &self,
        after: &str,
    ) -> StorageResult<Vec<AvatarIdentityDemand>> {
        self.lock()?.prepare("SELECT owner_key, group_id_hex, member_id_hex FROM avatar_identity_demand WHERE owner_key > ?1 ORDER BY owner_key LIMIT ?2").storage()?
            .query_map(params![after, AVATAR_IDENTITY_BATCH_LIMIT as i64], |r| Ok(AvatarIdentityDemand { owner: r.get(0)?, group: r.get(1)?, member: r.get(2)? })).storage()?.collect::<Result<Vec<_>,_>>().storage()
    }

    /// Recheck registration under the account transaction after reading the
    /// shared profile. Eviction/removal during preparation must not recreate it.
    pub fn maintain_identity_avatar_acquisition(
        &self,
        identity: &AvatarIdentityDemand,
        selected: &SelectedAvatar,
        version: &ChatPresentationVersion,
    ) -> StorageResult<()> {
        self.connection.with_transaction(|| {
            if !self.identity_avatar_version_current(&identity.owner, version)? { return Ok(()); }
            let exists: bool = self
                .lock()?
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM avatar_identity_demand WHERE owner_key = ?1)",
                    [&identity.owner],
                    |r| r.get(0),
                )
                .storage()?;
            if !exists {
                return Ok(());
            }
            let source: Option<String> = self
                .lock()?
                .query_row(
                    "SELECT source_key FROM avatar_assets WHERE owner_key = ?1",
                    [&identity.owner],
                    |r| r.get(0),
                )
                .optional()
                .storage()?;
            let same = match selected {
                SelectedAvatar::RemoteImage { cache_key, .. }
                | SelectedAvatar::EncryptedGroupImage { cache_key, .. } => {
                    source.as_ref() == Some(cache_key)
                }
                SelectedAvatar::Placeholder { .. } => source.is_none(),
            };
            if !same {
                // Preserve a placeholder registration across deleting the old
                // asset, without touching recency on unchanged maintenance.
                let accessed: i64 = self
                    .lock()?
                    .query_row(
                        "SELECT accessed FROM avatar_identity_demand WHERE owner_key = ?1",
                        [&identity.owner],
                        |r| r.get(0),
                    )
                    .storage()?;
                let group = canonical_group_id_hex(&identity.group);
                // A registration is the host's request for the source it saw;
                // a held chat's or a blocked member's new source waits for the
                // next one.
                let blocked: bool = self
                    .lock()?
                    .query_row_cached(
                        "SELECT EXISTS(SELECT 1 FROM user_blocks WHERE public_key = ?1)",
                        [&identity.member],
                        |r| r.get(0),
                    )
                    .storage()?;
                let held = blocked || self.avatar_chat_held(&group)?;
                let demand = (!held).then_some(false);
                self.bind_avatar_demand(&identity.owner, selected, demand)?;
                self.lock()?
                    .execute(
                        "INSERT OR IGNORE INTO avatar_identity_demand(owner_key, group_id_hex, member_id_hex, accessed, profile_epoch, profile_revision) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
                        params![identity.owner, group.as_ref(), identity.member, accessed, version.store_epoch, u64_to_i64(version.revision)?],
                    )
                    .storage()?;
            }
            self.lock()?.execute("UPDATE avatar_identity_demand SET profile_epoch = ?1, profile_revision = ?2 WHERE owner_key = ?3 AND (profile_epoch IS NOT ?1 OR profile_revision <> ?2)",
                params![version.store_epoch, u64_to_i64(version.revision)?, identity.owner]).storage()?;
            Ok(())
        })
    }

    fn identity_avatar_version_current(
        &self,
        owner: &str,
        version: &ChatPresentationVersion,
    ) -> StorageResult<bool> {
        let checkpoint = self.chat_presentation_checkpoint()?;
        if !checkpoint.state.shared_epoch.is_empty()
            && checkpoint.state.shared_epoch != version.store_epoch
        {
            return Ok(false);
        }
        let old: Option<(Vec<u8>, i64)> = self.lock()?.query_row("SELECT profile_epoch, profile_revision FROM avatar_identity_demand WHERE owner_key = ?1", [owner], |r| Ok((r.get(0)?, r.get(1)?))).optional().storage()?;
        let revision = u64_to_i64(version.revision)?;
        Ok(
            old.is_none_or(|(epoch, previous)| {
                epoch != version.store_epoch || previous <= revision
            }),
        )
    }
}

fn owner_for_chat(conn: &Connection, group: &str) -> StorageResult<Option<String>> {
    let group = canonical_group_id_hex(group);
    conn.query_row(
        "SELECT 'chat:' || lower(hex(presentation_row_epoch)) FROM chat_list_rows WHERE group_id_hex = ?1",
        [group.as_ref()], |r| r.get(0),
    ).optional().storage()
}

/// A registered identity, not a roster enumeration. Debug omits identifiers.
pub struct AvatarIdentityDemand {
    pub owner: String,
    pub group: String,
    pub member: String,
}
impl fmt::Debug for AvatarIdentityDemand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AvatarIdentityDemand")
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
#[path = "held_tests.rs"]
mod held_tests;
