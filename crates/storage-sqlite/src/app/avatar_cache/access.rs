//! Native-facing opaque locators and local metadata. No network work.
use super::*;
use crate::SqliteAppStorage;
pub(super) const AVATAR_TARGET_LOOKUP_SQL: &str = "SELECT group_id_hex FROM chat_list_rows CROSS JOIN chat_presentation_meta m WHERE presentation_row_epoch = ?1 AND m.id = 1 AND m.store_epoch = ?2";
use crate::{ChatPresentationVersion, SelectedAvatar};

/// Stable request locator for one selected source and conversation incarnation.
/// It contains no URL or image key material and is not an authorization grant.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AvatarAssetTarget {
    epoch: Vec<u8>,
    row: Vec<u8>,
    member: Option<String>,
    source: String,
}
impl fmt::Debug for AvatarAssetTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AvatarAssetTarget(..)")
    }
}
impl AvatarAssetTarget {
    pub fn to_opaque(&self) -> String {
        format!(
            "1:{}:{}:{}:{}",
            hex::encode(&self.epoch),
            hex::encode(&self.row),
            self.member.as_deref().unwrap_or(""),
            hex::encode(&self.source)
        )
    }
    pub fn from_opaque(value: &str) -> StorageResult<Self> {
        if value.len() > 1200 {
            return Err(invalid("invalid avatar target"));
        }
        let parts: Vec<_> = value.split(':').collect();
        if parts.len() != 5 || parts[0] != "1" {
            return Err(invalid("invalid avatar target"));
        }
        let epoch = decode_token(parts[1])?;
        let row = decode_token(parts[2])?;
        let member = if parts[3].is_empty() {
            None
        } else {
            if parts[3].len() != 64 || !parts[3].bytes().all(|v| v.is_ascii_hexdigit()) {
                return Err(invalid("invalid avatar target"));
            }
            Some(parts[3].to_ascii_lowercase())
        };
        let source =
            String::from_utf8(hex::decode(parts[4]).map_err(|_| invalid("invalid avatar target"))?)
                .map_err(|_| invalid("invalid avatar target"))?;
        validate_key(&source)?;
        Ok(Self {
            epoch,
            row,
            member,
            source,
        })
    }
    pub fn member(&self) -> Option<&str> {
        self.member.as_deref()
    }
    pub fn matches_source(&self, selected: &SelectedAvatar) -> bool {
        source_key(selected) == Some(self.source.as_str())
    }
}
impl AvatarAssetRef {
    pub fn to_opaque(&self) -> String {
        format!(
            "{}:{}",
            hex::encode(&self.store_epoch),
            hex::encode(&self.token)
        )
    }
    pub fn from_opaque(value: &str) -> StorageResult<Self> {
        if value.len() != 65 {
            return Err(invalid("invalid avatar reference"));
        }
        let (epoch, token) = value
            .split_once(':')
            .ok_or_else(|| invalid("invalid avatar reference"))?;
        Ok(Self {
            store_epoch: decode_token(epoch)?,
            token: decode_token(token)?,
        })
    }
}
fn decode_token(value: &str) -> StorageResult<Vec<u8>> {
    if value.len() != 32 {
        return Err(invalid("invalid avatar token"));
    }
    hex::decode(value).map_err(|_| invalid("invalid avatar token"))
}
pub(crate) fn source_key(selected: &SelectedAvatar) -> Option<&str> {
    match selected {
        SelectedAvatar::RemoteImage { cache_key, .. }
        | SelectedAvatar::EncryptedGroupImage { cache_key, .. } => Some(cache_key),
        SelectedAvatar::Placeholder { .. } => None,
    }
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AvatarAssetPresentation {
    pub target: AvatarAssetTarget,
    pub reference: Option<AvatarAssetRef>,
    pub status: AvatarAssetStatus,
    pub acquisition: Option<AvatarAcquisitionState>,
}
impl AvatarAssetPresentation {
    pub fn invalidated(target: AvatarAssetTarget) -> Self {
        Self {
            target,
            reference: None,
            status: AvatarAssetStatus {
                availability: AvatarAvailability::Invalidated,
                content_revision: 0,
                byte_count: 0,
            },
            acquisition: None,
        }
    }
}
impl SqliteAppStorage {
    pub fn avatar_target_presentation(
        &self,
        group: &str,
        member: Option<&str>,
        selected: &SelectedAvatar,
        now: u64,
    ) -> StorageResult<Option<AvatarAssetPresentation>> {
        target_presentation(&*self.lock()?, group, member, selected, now)
    }
    /// Read one conversation's header/identity metadata under one read-only snapshot.
    pub fn avatar_target_presentations(
        &self,
        group: &str,
        selections: &[(Option<&str>, &SelectedAvatar)],
        now: u64,
    ) -> StorageResult<Vec<Option<AvatarAssetPresentation>>> {
        self.connection.with_deferred_read_only(|conn| {
            selections
                .iter()
                .map(|(member, selected)| target_presentation(conn, group, *member, selected, now))
                .collect()
        })
    }
    /// Resolve only within this account and the same retained chat incarnation.
    pub fn resolve_avatar_target(
        &self,
        target: &AvatarAssetTarget,
    ) -> StorageResult<Option<String>> {
        self.lock()?
            .query_row(
                AVATAR_TARGET_LOOKUP_SQL,
                params![target.row, target.epoch],
                |r| r.get(0),
            )
            .optional()
            .storage()
    }
    /// Revalidate the target under the same transaction as demand registration.
    pub fn request_avatar_target(
        &self,
        target: &AvatarAssetTarget,
        selected: &SelectedAvatar,
        version: Option<&ChatPresentationVersion>,
        now: u64,
    ) -> StorageResult<AvatarAssetPresentation> {
        self.connection.with_transaction(|| {
            let Some(group) = self.resolve_avatar_target(target)? else {
                return Ok(AvatarAssetPresentation::invalidated(target.clone()));
            };
            if !target.matches_source(selected) {
                return Ok(AvatarAssetPresentation::invalidated(target.clone()));
            }
            if let Some(member) = target.member() {
                let version = version.ok_or_else(|| invalid("avatar profile version missing"))?;
                // A version mismatch durably registers demand while directory
                // adoption catches up. The target remains current and Missing.
                self.request_identity_avatar_acquisition(&group, member, selected, version)?;
            } else {
                let crate::ChatPresentationRead::Ready(current) = self.chat_presentation(&group)?
                else {
                    return Ok(AvatarAssetPresentation::invalidated(target.clone()));
                };
                if current.presentation.avatar != *selected {
                    return Ok(AvatarAssetPresentation::invalidated(target.clone()));
                }
                self.request_avatar_acquisition(
                    &format!("chat:{}", hex::encode(&target.row)),
                    selected,
                    true,
                )?;
            }
            Ok(self
                .avatar_target_presentation(&group, target.member(), selected, now)?
                .unwrap_or_else(|| AvatarAssetPresentation::invalidated(target.clone())))
        })
    }

    /// Explicit user tap to load an avatar target: registers demand, records
    /// durable approval (`approved_avatar_owners` and `user_approved`), and—when
    /// an immediate fetch is queued (`state IN (1, 3, 4)` or `state = 0` with
    /// no cached digest)—arms the one-shot `explicit_request = 1` bypass, clears
    /// `policy_held`, and resets retry backoff. Never overrides `user_blocks`
    /// (`HeldForBlockedAccount`).
    pub fn request_explicit_avatar_target(
        &self,
        target: &AvatarAssetTarget,
        selected: &SelectedAvatar,
        version: Option<&ChatPresentationVersion>,
        now: u64,
    ) -> StorageResult<AvatarAssetPresentation> {
        let now_i64 = u64_to_i64(now)?;
        self.connection.with_transaction(|| {
            let Some(group) = self.resolve_avatar_target(target)? else {
                return Ok(AvatarAssetPresentation::invalidated(target.clone()));
            };
            if !target.matches_source(selected) {
                return Ok(AvatarAssetPresentation::invalidated(target.clone()));
            }
            let blocked: bool = {
                let conn = self.lock()?;
                if let Some(member) = target.member() {
                    conn.query_row(
                        "SELECT EXISTS(SELECT 1 FROM user_blocks WHERE public_key = ?1)",
                        [member],
                        |r| r.get(0),
                    )
                    .storage()?
                } else {
                    conn.query_row(
                        "SELECT EXISTS(
                             SELECT 1 FROM chat_presentation_dependencies d
                             JOIN user_blocks b ON b.public_key = d.member_id_hex
                             WHERE d.group_id_hex = ?1 AND (d.roles & 2) != 0
                         )",
                        [&group],
                        |r| r.get(0),
                    )
                    .storage()?
                }
            };
            if blocked {
                return Ok(self
                    .avatar_target_presentation(&group, target.member(), selected, now)?
                    .unwrap_or_else(|| AvatarAssetPresentation::invalidated(target.clone())));
            }
            let reference = if let Some(member) = target.member() {
                let version = version.ok_or_else(|| invalid("avatar profile version missing"))?;
                self.request_identity_avatar_acquisition(&group, member, selected, version)?
            } else {
                let crate::ChatPresentationRead::Ready(current) = self.chat_presentation(&group)?
                else {
                    return Ok(AvatarAssetPresentation::invalidated(target.clone()));
                };
                if current.presentation.avatar != *selected {
                    return Ok(AvatarAssetPresentation::invalidated(target.clone()));
                }
                self.request_avatar_acquisition(
                    &format!("chat:{}", hex::encode(&target.row)),
                    selected,
                    true,
                )?
            };
            let conn = self.lock()?;
            let is_remote = matches!(selected, SelectedAvatar::RemoteImage { .. });
            if let Some(reference) = reference.as_ref() {
                // Only arm the one-shot `explicit_request` bypass when an
                // immediate fetch is actually queued (not on an already-cached
                // idle avatar with a future refresh deadline). Durable
                // `user_approved` is always recorded for remote images.
                conn.execute(
                    "UPDATE avatar_acquisition
                     SET explicit_request = CASE
                             WHEN ?2 AND (
                                 state IN (1, 3, 4)
                                 OR (state = 0 AND EXISTS(
                                     SELECT 1 FROM avatar_assets a
                                     WHERE a.token = avatar_acquisition.token AND a.digest IS NULL
                                 ))
                             ) THEN 1
                             ELSE explicit_request
                         END,
                         user_approved = CASE WHEN ?2 THEN 1 ELSE user_approved END,
                         restricted_refusal = CASE
                             WHEN state IN (1, 3, 4)
                                 OR (state = 0 AND EXISTS(
                                     SELECT 1 FROM avatar_assets a
                                     WHERE a.token = avatar_acquisition.token AND a.digest IS NULL
                                 ))
                             THEN 0
                             ELSE restricted_refusal
                         END,
                         policy_held = CASE
                             WHEN state IN (1, 3, 4)
                                 OR (state = 0 AND EXISTS(
                                     SELECT 1 FROM avatar_assets a
                                     WHERE a.token = avatar_acquisition.token AND a.digest IS NULL
                                 ))
                             THEN 0
                             ELSE policy_held
                         END,
                         priority = 1,
                         failures = 0,
                         state = CASE
                             WHEN state IN (3, 4) THEN 1
                             WHEN state = 0 AND EXISTS(
                                 SELECT 1 FROM avatar_assets a
                                 WHERE a.token = avatar_acquisition.token AND a.digest IS NULL
                             ) THEN 1
                             ELSE state
                         END,
                         due = CASE
                             WHEN state IN (1, 3, 4) THEN 0
                             WHEN state = 0 AND EXISTS(
                                 SELECT 1 FROM avatar_assets a
                                 WHERE a.token = avatar_acquisition.token AND a.digest IS NULL
                             ) THEN 0
                             ELSE due
                         END,
                         attempt = CASE WHEN state IN (3, 4) THEN NULL ELSE attempt END
                     WHERE token = ?1",
                    params![&reference.token, is_remote],
                )
                .storage()?;
            }
            if is_remote {
                let owner_pubkey: Option<String> = if let Some(member) = target.member() {
                    Some(member.to_owned())
                } else {
                    conn.query_row(
                        "SELECT member_id_hex FROM chat_presentation_dependencies
                         WHERE group_id_hex = ?1 AND (roles & 2) != 0 LIMIT 1",
                        [&group],
                        |r| r.get(0),
                    )
                    .optional()
                    .storage()?
                };
                if let Some(pk) = owner_pubkey
                    && let Ok(canonical) = crate::canonical_fetch_sender_pubkey(&pk)
                {
                    conn.execute(
                        "INSERT OR IGNORE INTO approved_avatar_owners(public_key, created_at)
                         VALUES (?1, ?2)",
                        params![canonical, now_i64],
                    )
                    .storage()?;
                }
            }
            drop(conn);
            Ok(self
                .avatar_target_presentation(&group, target.member(), selected, now)?
                .unwrap_or_else(|| AvatarAssetPresentation::invalidated(target.clone())))
        })
    }
}
struct AvatarPresentationFields<'a> {
    epoch: Vec<u8>,
    row: Vec<u8>,
    member: Option<&'a str>,
    source: &'a str,
    token: Option<Vec<u8>>,
    status: AvatarAssetStatus,
    acquisition: Option<i64>,
    held: bool,
    policy_held: bool,
}

impl AvatarPresentationFields<'_> {
    fn into_presentation(self) -> AvatarAssetPresentation {
        AvatarAssetPresentation {
            target: AvatarAssetTarget {
                epoch: self.epoch.clone(),
                row: self.row,
                member: self.member.map(str::to_owned),
                source: self.source.to_owned(),
            },
            reference: self.token.map(|token| AvatarAssetRef {
                store_epoch: self.epoch,
                token,
            }),
            status: self.status,
            acquisition: if self.held {
                Some(AvatarAcquisitionState::HeldForBlockedAccount)
            } else if self.policy_held {
                Some(AvatarAcquisitionState::HeldForPolicy)
            } else {
                self.acquisition.map(|state| match state {
                    0 => AvatarAcquisitionState::Idle,
                    1 => AvatarAcquisitionState::Queued,
                    2 => AvatarAcquisitionState::Fetching,
                    3 => AvatarAcquisitionState::RetryScheduled,
                    _ => AvatarAcquisitionState::Blocked,
                })
            },
        }
    }
}

struct BatchedAvatarAsset {
    source_key: String,
    token: Vec<u8>,
    status: AvatarAssetStatus,
    acquisition: Option<i64>,
    policy_held: bool,
}

pub(crate) fn target_presentation(
    conn: &Connection,
    group: &str,
    member: Option<&str>,
    selected: &SelectedAvatar,
    now: u64,
) -> StorageResult<Option<AvatarAssetPresentation>> {
    let group = crate::base::connection::canonical_group_id_hex(group);
    let Some(source) = source_key(selected) else {
        return Ok(None);
    };
    conn.prepare_cached(
        "SELECT m.store_epoch, r.presentation_row_epoch, a.token,
                coalesce(a.content_revision, 0), coalesce(length(a.bytes), a.byte_len, 0),
                a.refresh_at, q.state,
                CASE WHEN ?2 IS NOT NULL THEN EXISTS(SELECT 1 FROM user_blocks WHERE public_key = ?2)
                ELSE EXISTS(SELECT 1 FROM chat_presentation_dependencies d
                    JOIN user_blocks b ON b.public_key = d.member_id_hex
                    WHERE d.group_id_hex = r.group_id_hex AND (d.roles & 2) != 0) END,
                coalesce(q.policy_held, 0)
         FROM chat_list_rows r CROSS JOIN chat_presentation_meta m
         LEFT JOIN avatar_assets a ON a.owner_key =
             CASE WHEN ?2 IS NULL THEN 'chat:' || lower(hex(r.presentation_row_epoch))
             ELSE 'identity:chat:' || lower(hex(r.presentation_row_epoch)) || ':' || ?2 END
             AND a.source_key = ?3
         LEFT JOIN avatar_acquisition q ON q.token = a.token
         WHERE r.group_id_hex = ?1 AND m.id = 1",
    )
    .storage()?
    .query_row(params![group.as_ref(), member, source], |r| {
        // A blocked account's avatar is never fetched (mdk#4230), whatever
        // work a request queued for it.
        Ok(AvatarPresentationFields {
            epoch: r.get(0)?,
            row: r.get(1)?,
            member,
            source,
            token: r.get(2)?,
            status: status_columns(r, 3, now)?,
            acquisition: r.get(6)?,
            held: r.get(7)?,
            policy_held: r.get(8)?,
        }
        .into_presentation())
    })
    .optional()
    .storage()
}

/// Batch equivalent of [`target_presentation`] for chat-level (`member = None`)
/// rows whose `store_epoch` and `presentation_row_epoch` were already read in
/// the same snapshot.
pub(crate) fn chat_target_presentations_batch(
    conn: &Connection,
    store_epoch: &[u8],
    requests: &[(&str, &[u8], &SelectedAvatar)],
    now: u64,
) -> StorageResult<Vec<Option<AvatarAssetPresentation>>> {
    let mut results = vec![None; requests.len()];
    let mut pending = Vec::new();
    let mut owner_keys = Vec::new();
    let mut group_ids = Vec::new();
    for (idx, &(group, row_epoch, selected)) in requests.iter().enumerate() {
        let Some(source) = source_key(selected) else {
            continue;
        };
        let owner_key = format!("chat:{}", hex::encode(row_epoch));
        owner_keys.push(owner_key.clone());
        group_ids.push(group);
        pending.push((idx, group, row_epoch, owner_key, source));
    }
    if pending.is_empty() {
        return Ok(results);
    }

    let owner_keys_json = serde_json::to_string(&owner_keys)
        .map_err(|_| StorageError::Serialization("avatar batch key encoding failed".into()))?;
    let mut assets = std::collections::HashMap::with_capacity(pending.len());
    {
        let mut stmt = conn
            .prepare_cached(
                "SELECT a.owner_key, a.source_key, a.token,
                        coalesce(a.content_revision, 0), coalesce(length(a.bytes), a.byte_len, 0),
                        a.refresh_at, q.state, coalesce(q.policy_held, 0)
                 FROM avatar_assets a
                 LEFT JOIN avatar_acquisition q ON q.token = a.token
                 WHERE a.owner_key IN (SELECT value FROM json_each(?1))",
            )
            .storage()?;
        let rows = stmt
            .query_map([&owner_keys_json], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    BatchedAvatarAsset {
                        source_key: r.get(1)?,
                        token: r.get(2)?,
                        status: status_columns(r, 3, now)?,
                        acquisition: r.get(6)?,
                        policy_held: r.get(7)?,
                    },
                ))
            })
            .storage()?;
        for row in rows {
            let (owner_key, data) = row.storage()?;
            assets.insert(owner_key, data);
        }
    }

    let has_blocks: bool = conn
        .prepare_cached("SELECT EXISTS(SELECT 1 FROM user_blocks)")
        .storage()?
        .query_row([], |r| r.get(0))
        .storage()?;
    let mut blocked_groups = std::collections::HashSet::new();
    if has_blocks {
        let group_ids_json = serde_json::to_string(&group_ids).map_err(|_| {
            StorageError::Serialization("avatar batch group encoding failed".into())
        })?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT DISTINCT d.group_id_hex
                 FROM chat_presentation_dependencies d
                 JOIN user_blocks b ON b.public_key = d.member_id_hex
                 WHERE d.group_id_hex IN (SELECT value FROM json_each(?1))
                   AND (d.roles & 2) != 0",
            )
            .storage()?;
        let rows = stmt
            .query_map([&group_ids_json], |r| r.get::<_, String>(0))
            .storage()?;
        for row in rows {
            blocked_groups.insert(row.storage()?);
        }
    }

    for (idx, group, row_epoch, owner_key, source) in pending {
        let held = blocked_groups.contains(group);
        let (token, status, acquisition, policy_held) = match assets
            .get(&owner_key)
            .filter(|asset| asset.source_key == source)
        {
            Some(asset) => (
                Some(asset.token.clone()),
                asset.status.clone(),
                asset.acquisition,
                asset.policy_held,
            ),
            None => (
                None,
                AvatarAssetStatus {
                    availability: AvatarAvailability::Missing,
                    content_revision: 0,
                    byte_count: 0,
                },
                None,
                false,
            ),
        };
        results[idx] = Some(
            AvatarPresentationFields {
                epoch: store_epoch.to_vec(),
                row: row_epoch.to_vec(),
                member: None,
                source,
                token,
                status,
                acquisition,
                held,
                policy_held,
            }
            .into_presentation(),
        );
    }
    Ok(results)
}
