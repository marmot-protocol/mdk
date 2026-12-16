use cgka_traits::push_notifications::{PUSH_RECORD_V2_MAX_OWNER_TS, PushSignedRecordV2Payload};
use cgka_traits::{GroupId, TransportEndpoint};
use futures::{StreamExt, stream::FuturesUnordered};
use std::collections::HashSet;
use std::sync::Arc;

use crate::AppError;
use crate::messages::AppMessageIntent;
use crate::notifications::{self, PushGossipVersion};

use super::AppClient;

mod announce;
mod repair;
#[cfg(test)]
mod tests;

use announce::PushShareTarget;
pub(crate) use announce::{AcceptedPushAnnounce, PushAnnounceTiming, PushFetchClock};
#[cfg(test)]
pub(crate) use announce::{TestPushOverride, TestPushOverrideGuard};
pub(crate) use repair::PushRepairs;

/// Per-group push negotiation posture derived from `GroupContext` (`0x8011`),
/// ciphersuite security rank, and `MarmotAppConfig::require_push_v2_only`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PushGroupPolicy {
    Coexistence,
    V2Only,
}

/// Pre-validated outbound notification-trigger targets split by protocol
/// version (`marmot-push-v2` strictly preferred; v1 only as fallback in
/// coexistence groups; never mixed in one rumor).
#[derive(Clone, Debug, Default)]
pub(crate) struct GroupPushTriggerSnapshot {
    v2_tokens: Vec<notifications::StoredGroupPushTokenV2>,
    v1_tokens: Vec<notifications::GroupPushTokenRecord>,
}

impl GroupPushTriggerSnapshot {
    fn is_empty(&self) -> bool {
        self.v2_tokens.is_empty() && self.v1_tokens.is_empty()
    }
}

pub(super) fn canonical_push_bindings_v2(
    ctx: &marmot_session::GroupPushV2Context,
) -> Vec<storage_sqlite::AccountPushLeafBindingV2> {
    ctx.leaves
        .iter()
        .filter_map(|leaf| {
            let instance = leaf.leaf_instance_id.as_ref()?;
            Some(storage_sqlite::AccountPushLeafBindingV2 {
                member_id_hex: hex::encode(leaf.member.as_slice()),
                leaf_index: leaf.leaf_index,
                leaf_instance_id_hex: hex::encode(instance.as_bytes()),
                leaf_sig_key_hash_hex: hex::encode(leaf.leaf_sig_key_hash),
            })
        })
        .collect()
}

pub(super) fn canonical_push_binding_set(
    ctx: &marmot_session::GroupPushV2Context,
) -> HashSet<(String, u32, String, String)> {
    ctx.leaves
        .iter()
        .filter_map(|leaf| {
            let instance = leaf.leaf_instance_id.as_ref()?;
            Some((
                hex::encode(leaf.member.as_slice()),
                leaf.leaf_index,
                hex::encode(instance.as_bytes()),
                hex::encode(leaf.leaf_sig_key_hash),
            ))
        })
        .collect()
}

pub(super) fn push_v2_token_matches_canonical(
    stored: &notifications::StoredGroupPushTokenV2,
    canonical: &HashSet<(String, u32, String, String)>,
) -> bool {
    let r = &stored.record;
    canonical.contains(&(
        r.member_id_hex.clone(),
        r.leaf_index,
        r.leaf_instance_id_hex.clone(),
        stored.leaf_sig_key_hash_hex.clone(),
    ))
}

pub(super) fn push_v2_tombstone_matches_canonical(
    tombstone: &notifications::StoredPushTokenTombstoneV2,
    canonical: &HashSet<(String, u32, String, String)>,
) -> bool {
    let r = &tombstone.removal;
    canonical.contains(&(
        r.member_id_hex.clone(),
        r.leaf_index,
        r.leaf_instance_id_hex.clone(),
        tombstone.leaf_sig_key_hash_hex.clone(),
    ))
}

/// The leaf a `marmot-push-v2` record or tombstone is bound to:
/// `(member, leaf_index, leaf_instance_id, leaf_sig_key_hash)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PushV2LeafBinding {
    member_id_hex: String,
    leaf_index: u32,
    leaf_instance_id_hex: String,
    leaf_sig_key_hash_hex: String,
}

impl PushV2LeafBinding {
    /// This device's own binding in `ctx`; `None` until its leaf carries `0x8013`.
    pub(super) fn own(
        member_id_hex: &str,
        ctx: &marmot_session::GroupPushV2Context,
    ) -> Option<Self> {
        let instance = ctx.own_leaf_instance_id.as_ref()?;
        Some(Self {
            member_id_hex: member_id_hex.to_owned(),
            leaf_index: ctx.own_leaf_index,
            leaf_instance_id_hex: hex::encode(instance.as_bytes()),
            leaf_sig_key_hash_hex: hex::encode(ctx.own_leaf_sig_key_hash),
        })
    }

    pub(super) fn of_token(stored: &notifications::StoredGroupPushTokenV2) -> Self {
        Self {
            member_id_hex: stored.record.member_id_hex.clone(),
            leaf_index: stored.record.leaf_index,
            leaf_instance_id_hex: stored.record.leaf_instance_id_hex.clone(),
            leaf_sig_key_hash_hex: stored.leaf_sig_key_hash_hex.clone(),
        }
    }

    pub(super) fn holds_token(&self, stored: &notifications::StoredGroupPushTokenV2) -> bool {
        stored.record.member_id_hex == self.member_id_hex
            && stored.record.leaf_index == self.leaf_index
            && stored.record.leaf_instance_id_hex == self.leaf_instance_id_hex
            && stored.leaf_sig_key_hash_hex == self.leaf_sig_key_hash_hex
    }

    pub(super) fn holds_tombstone(
        &self,
        tombstone: &notifications::StoredPushTokenTombstoneV2,
    ) -> bool {
        tombstone.removal.member_id_hex == self.member_id_hex
            && tombstone.removal.leaf_index == self.leaf_index
            && tombstone.removal.leaf_instance_id_hex == self.leaf_instance_id_hex
            && tombstone.leaf_sig_key_hash_hex == self.leaf_sig_key_hash_hex
    }

    /// Whether `existing` is this leaf's record for exactly this share: same
    /// platform, server, token, relay hint and server KEM key id.
    pub(super) fn holds_share(
        &self,
        existing: &notifications::StoredGroupPushTokenV2,
        platform: notifications::PushPlatform,
        server_pubkey_hex: &str,
        token_fingerprint: &str,
        relay_hint: &Option<String>,
        server_key_id_hex: &str,
    ) -> bool {
        self.holds_token(existing)
            && existing.record.platform == platform
            && existing.record.server_pubkey_hex == server_pubkey_hex
            && existing.record.token_fingerprint == token_fingerprint
            && existing.record.relay_hint == *relay_hint
            && notifications::push_v2::parse_encrypted_token_v2_header(
                &existing.record.encrypted_token,
            )
            .is_ok_and(|(_, key_id)| hex::encode(key_id) == server_key_id_hex)
    }
}

const PUSH_PUBLISH_CONCURRENCY: usize = 4;

/// Whether another leaf in the group advertises `0xf2e3` and so may hold
/// `marmot-push-v2` records this device should ask for.
pub(super) fn group_has_push_v2_peer(ctx: &marmot_session::GroupPushV2Context) -> bool {
    ctx.leaves
        .iter()
        .any(|leaf| leaf.advertises_push_v2 && leaf.leaf_index != ctx.own_leaf_index)
}

/// The group a merged Commit may have grown: a member add, or a Commit that
/// branch selection re-adopted after withdrawing it. Either way a member may
/// now hold no record of this device's token.
///
/// The re-share is edge-triggered from these in-memory engine events. A crash
/// or a failed queue write at a narrow moment loses it, and the new member
/// then misses this token as before mdk#2604; token requests (mdk#2611) are
/// what repair that. `MemberAdded` is per account, so a new device of an
/// existing member never triggers it.
pub(crate) fn member_add_group(event: &cgka_traits::engine::GroupEvent) -> Option<&GroupId> {
    match event {
        cgka_traits::engine::GroupEvent::GroupStateChanged {
            group_id,
            change: cgka_traits::engine::GroupStateChange::MemberAdded { .. },
            ..
        }
        | cgka_traits::engine::GroupEvent::GroupStateRevalidated { group_id, .. } => Some(group_id),
        _ => None,
    }
}

/// A merged Commit by this account that added a member: its group and the
/// epoch it started from. This device then owes the group a push snapshot.
///
/// `actor` names an account, not a device, so once an account has several
/// devices, each of them sends a snapshot after any one of them adds a member.
fn own_member_add<'a>(
    event: &'a cgka_traits::engine::GroupEvent,
    self_id: &cgka_traits::MemberId,
) -> Option<(&'a GroupId, u64)> {
    match event {
        cgka_traits::engine::GroupEvent::GroupStateChanged {
            group_id,
            epoch,
            actor: Some(actor),
            change: cgka_traits::engine::GroupStateChange::MemberAdded { .. },
            ..
        } if actor == self_id => Some((group_id, epoch.0.saturating_sub(1))),
        _ => None,
    }
}

/// The owed push snapshot one leaf-adding Commit recorded, and what to put back
/// if that Commit never merges.
pub(crate) struct RecordedPushSnapshot {
    group_id_hex: String,
    previous: Option<u64>,
    recorded: u64,
}

/// What one owed push snapshot or announce needs now.
enum PushGossipGate {
    /// Send it: the group can take messages, and a snapshot's adding Commit
    /// has merged.
    Due,
    /// The Commit has not merged, or the group cannot take messages yet.
    NotYet,
    /// The group ended: nobody is left to send it to.
    Void,
}

struct PushRemovalTarget<'a> {
    platform: notifications::PushPlatform,
    token_fingerprint: &'a str,
    server_pubkey_hex: &'a str,
}

impl AppClient {
    pub(super) fn push_group_policy(
        &self,
        ctx: &marmot_session::GroupPushV2Context,
    ) -> PushGroupPolicy {
        if ctx.requires_account_identity_proof_v3
            || ctx.is_pq_ciphersuite
            || self.app.require_push_v2_only()
        {
            PushGroupPolicy::V2Only
        } else {
            PushGroupPolicy::Coexistence
        }
    }

    pub(crate) async fn set_push_server_kem_public_key(
        &mut self,
        server_pubkey_hex: &str,
        server_kem_pk: &[u8],
    ) -> Result<notifications::PushServerKemConfig, AppError> {
        let config = self.app.set_push_server_kem_public_key(
            &self.state.label,
            server_pubkey_hex,
            server_kem_pk,
        )?;
        if self.has_pending_push_registration_work() {
            let _ = self
                .retry_pending_push_registration_shares_best_effort()
                .await;
        }
        Ok(config)
    }

    #[cfg(test)]
    pub(crate) async fn upsert_and_share_push_registration(
        &mut self,
        platform: notifications::PushPlatform,
        raw_token: &str,
        server_pubkey_hex: &str,
        relay_hint: Option<String>,
    ) -> Result<notifications::PushRegistrationSyncResult, AppError> {
        self.upsert_and_share_push_registration_v2(
            platform,
            raw_token,
            server_pubkey_hex,
            None,
            relay_hint,
        )
        .await
    }

    pub(crate) async fn upsert_and_share_push_registration_v2(
        &mut self,
        platform: notifications::PushPlatform,
        raw_token: &str,
        server_pubkey_hex: &str,
        server_kem_pk: Option<&[u8]>,
        relay_hint: Option<String>,
    ) -> Result<notifications::PushRegistrationSyncResult, AppError> {
        let observed = self.app.inner.product_analytics.observed(
            crate::ProductFamily::Notification,
            "register",
            crate::ProductUnit::Action,
        );
        let kem_owned = server_kem_pk.map(<[u8]>::to_vec);
        observed
            .run_async(
                crate::client::boxed(move || async move {
                    let registration = self.app.upsert_push_registration_v2(
                        &self.state.label,
                        platform,
                        raw_token,
                        server_pubkey_hex,
                        kem_owned.as_deref(),
                        relay_hint,
                    )?;
                    let share = self.share_push_registration().await?;
                    Ok(notifications::PushRegistrationSyncResult {
                        registration,
                        share,
                    })
                }),
                marmot_observability::success_or_failure,
            )
            .await
    }

    fn resolve_nostr_signer<'a>(
        &self,
        account: &marmot_account::AccountSummary,
        cache: &'a mut Option<Arc<dyn transport_nostr_peeler::MarmotNostrSigner>>,
    ) -> Result<&'a Arc<dyn transport_nostr_peeler::MarmotNostrSigner>, AppError> {
        if cache.is_none() {
            let signer = self.app.account_signer_for_summary(account)?;
            *cache = Some(signer.as_nostr_signer());
        }
        Ok(cache.as_ref().expect("signer cached immediately above"))
    }

    fn prepare_own_v2_signing_inputs(
        &self,
        account_id_hex: &str,
        group_id_hex: &str,
        ctx: &marmot_session::GroupPushV2Context,
        platform: notifications::PushPlatform,
        token_fingerprint: &str,
        server_pubkey_hex: &str,
    ) -> Result<([u8; 32], [u8; 12], u64), AppError> {
        let own_inst = ctx.own_leaf_instance_id.as_ref().ok_or_else(|| {
            AppError::InvalidPushGossip("own leaf lacks LeafNode[0x8013] instance_id".into())
        })?;
        let binding = storage_sqlite::AccountPushLeafBindingV2 {
            member_id_hex: account_id_hex.to_owned(),
            leaf_index: ctx.own_leaf_index,
            leaf_instance_id_hex: hex::encode(own_inst.as_bytes()),
            leaf_sig_key_hash_hex: hex::encode(ctx.own_leaf_sig_key_hash),
        };
        let server_pubkey =
            notifications::push_v2::decode_lowercase_hex_32(server_pubkey_hex, "server_pubkey")?;
        let fingerprint = notifications::fingerprint_bytes(token_fingerprint)?;
        let prev = self.app.max_own_push_v2_owner_ts(
            &self.state.label,
            group_id_hex,
            &binding,
            platform,
            server_pubkey_hex,
        )?;
        let now_ms = u64::try_from(notifications::unix_now_ms().max(0)).unwrap_or(0);
        let owner_ts = prev.map_or(now_ms, |p| now_ms.max(p.saturating_add(1)));
        if owner_ts > PUSH_RECORD_V2_MAX_OWNER_TS {
            return Err(AppError::InvalidPushToken(
                "marmot-push-v2 owner_ts exceeds 2^53-1 bound".into(),
            ));
        }
        Ok((server_pubkey, fingerprint, owner_ts))
    }

    fn sign_own_push_token_v2(
        &self,
        account_id_hex: &str,
        group_id: &GroupId,
        group_id_hex: &str,
        ctx: &marmot_session::GroupPushV2Context,
        stored_reg: &notifications::StoredPushRegistration,
        server_kem: &notifications::PushServerKemConfig,
    ) -> Result<(notifications::StoredGroupPushTokenV2, [u8; 8]), AppError> {
        let reg = &stored_reg.registration;
        let encrypted = notifications::push_v2::encrypted_push_token_v2(
            reg.platform,
            &stored_reg.token_bytes,
            &reg.server_pubkey_hex,
            &server_kem.server_kem_pk,
        )?;
        let (_, server_key_id) =
            notifications::push_v2::parse_encrypted_token_v2_header(&encrypted)?;
        let encrypted_array: [u8; cgka_traits::push_notifications::PUSH_ENCRYPTED_TOKEN_V2_LEN] =
            encrypted.clone().try_into().map_err(|_| {
                AppError::InvalidPushToken("marmot-push-v2 encrypted token length mismatch".into())
            })?;
        let group_token_fingerprint = notifications::push_token_fingerprint(
            group_id.as_slice(),
            account_id_hex,
            reg.platform,
            &stored_reg.token_bytes,
        )?;
        let (server_pubkey, fingerprint, owner_ts) = self.prepare_own_v2_signing_inputs(
            account_id_hex,
            group_id_hex,
            ctx,
            reg.platform,
            &group_token_fingerprint,
            &reg.server_pubkey_hex,
        )?;
        let relay_hint = reg
            .relay_hint
            .as_deref()
            .map(str::trim)
            .filter(|hint| !hint.is_empty())
            .map(str::to_owned);
        let signed = self.runtime.sign_push_record_v2(
            group_id,
            reg.platform.platform_byte(),
            server_pubkey,
            fingerprint,
            owner_ts,
            PushSignedRecordV2Payload::Token {
                relay_hint: relay_hint.as_deref(),
                encrypted_token: &encrypted_array,
            },
        )?;
        let stored = notifications::StoredGroupPushTokenV2 {
            record: notifications::push_v2::GroupPushTokenRecordV2 {
                group_id_hex: group_id_hex.to_owned(),
                member_id_hex: account_id_hex.to_owned(),
                leaf_index: signed.leaf_index,
                leaf_instance_id_hex: hex::encode(signed.leaf_instance_id.as_bytes()),
                platform: reg.platform,
                token_fingerprint: group_token_fingerprint,
                server_pubkey_hex: reg.server_pubkey_hex.clone(),
                relay_hint,
                encrypted_token: encrypted,
                owner_ts,
                owner_sig: signed.owner_sig,
            },
            leaf_sig_key_hash_hex: hex::encode(signed.leaf_sig_key_hash),
            record_digest: hex::encode(signed.record_digest_v2),
        };
        Ok((stored, server_key_id))
    }

    fn sign_own_push_removal_v2(
        &self,
        account_id_hex: &str,
        group_id: &GroupId,
        group_id_hex: &str,
        ctx: &marmot_session::GroupPushV2Context,
        target: PushRemovalTarget<'_>,
    ) -> Result<notifications::StoredPushTokenTombstoneV2, AppError> {
        let (server_pubkey, fingerprint, owner_ts) = self.prepare_own_v2_signing_inputs(
            account_id_hex,
            group_id_hex,
            ctx,
            target.platform,
            target.token_fingerprint,
            target.server_pubkey_hex,
        )?;
        let signed = self.runtime.sign_push_record_v2(
            group_id,
            target.platform.platform_byte(),
            server_pubkey,
            fingerprint,
            owner_ts,
            PushSignedRecordV2Payload::Removal,
        )?;
        Ok(notifications::StoredPushTokenTombstoneV2 {
            leaf_sig_key_hash_hex: hex::encode(signed.leaf_sig_key_hash),
            record_digest: hex::encode(signed.record_digest_v2),
            removal: notifications::push_v2::PushTokenRemovalRecordV2 {
                member_id_hex: account_id_hex.to_owned(),
                leaf_index: signed.leaf_index,
                leaf_instance_id_hex: hex::encode(signed.leaf_instance_id.as_bytes()),
                platform: target.platform,
                token_fingerprint: target.token_fingerprint.to_owned(),
                server_pubkey_hex: target.server_pubkey_hex.to_owned(),
                owner_ts,
                owner_sig: signed.owner_sig,
            },
        })
    }

    async fn publish_v1_push_removal(
        &mut self,
        group_id: &GroupId,
        group_id_hex: &str,
        member_id_hex: &str,
        leaf_index: u32,
        target: PushRemovalTarget<'_>,
        nostr_signer: &Arc<dyn transport_nostr_peeler::MarmotNostrSigner>,
    ) -> Result<bool, AppError> {
        let (payload, removal_record) = notifications::local_token_removal_payload(
            group_id_hex,
            member_id_hex.to_owned(),
            leaf_index,
            target.platform,
            target.token_fingerprint.to_owned(),
            target.server_pubkey_hex.to_owned(),
            nostr_signer.as_ref(),
        )
        .await?;
        let content = serde_json::to_string(&payload)?;
        match self
            .send_app_event(
                group_id,
                AppMessageIntent::PushTokenRemoval {
                    version: PushGossipVersion::V1,
                    content,
                },
            )
            .await
        {
            Ok((_event, summary))
                if summary.accept_disposition == cgka_traits::SendAcceptDisposition::Published =>
            {
                let label = self.state.label.clone();
                self.app
                    .apply_local_push_removal(&label, group_id_hex, &removal_record)?;
                Ok(true)
            }
            Ok((_event, _summary)) => Ok(false),
            Err(err) => Err(err),
        }
    }

    pub(crate) async fn share_push_registration(
        &mut self,
    ) -> Result<notifications::PushRegistrationShareOutcome, AppError> {
        let account = self.app.account_home().account(&self.state.label)?;
        let settings = self.app.notification_settings(&account.label)?;
        let registration = self.app.stored_push_registration(&account.label)?;
        let pending_removals = self
            .app
            .pending_push_registration_removals(&account.label)?;
        if registration.is_none() && pending_removals.is_empty() {
            return Ok(notifications::PushRegistrationShareOutcome::from_counts(
                0, 0, 0, 0,
            ));
        }
        let mut cached_nostr_signer: Option<Arc<dyn transport_nostr_peeler::MarmotNostrSigner>> =
            None;
        let mut attempted_groups = HashSet::new();

        for (group_id_hex, retired_registration) in pending_removals {
            attempted_groups.insert(group_id_hex.clone());
            self.app.mark_push_registration_removal_attempted(
                &account.label,
                &group_id_hex,
                &retired_registration,
                notifications::unix_now_ms(),
            )?;
            let Ok(group_id_bytes) = hex::decode(&group_id_hex) else {
                tracing::warn!(
                    target: "marmot_app::notifications",
                    method = "share_push_registration",
                    skipped_groups = 1_u64,
                    "push token removal skipped because its group id is invalid",
                );
                continue;
            };
            let group_id = GroupId::new(group_id_bytes);
            let Ok(ctx) = self.runtime.group_push_v2_context(&group_id) else {
                tracing::warn!(
                    target: "marmot_app::notifications",
                    method = "share_push_registration",
                    skipped_groups = 1_u64,
                    "push token removal skipped because group push context is unavailable",
                );
                continue;
            };
            let policy = self.push_group_policy(&ctx);
            let own_binding = PushV2LeafBinding::own(&account.account_id_hex, &ctx);

            let own_v2_token_fingerprint = own_binding.as_ref().and_then(|own| {
                self.app
                    .active_group_push_tokens_v2(&account.label, &group_id_hex)
                    .ok()
                    .and_then(|tokens| {
                        tokens.into_iter().find_map(|stored| {
                            (own.holds_token(&stored)
                                && stored.record.platform == retired_registration.platform
                                && stored.record.server_pubkey_hex
                                    == retired_registration.server_pubkey_hex)
                                .then_some(stored.record.token_fingerprint)
                        })
                    })
            });
            let has_own_v2_token = own_v2_token_fingerprint.is_some();
            let has_server_kem = self
                .app
                .push_server_kem_config(&account.label, &retired_registration.server_pubkey_hex)
                .ok()
                .flatten()
                .is_some();
            let fallback_removal_fingerprint = || -> Result<String, AppError> {
                if let Some(current) = &registration
                    && current.registration.platform == retired_registration.platform
                    && current.registration.server_pubkey_hex
                        == retired_registration.server_pubkey_hex
                    && current.registration.token_fingerprint
                        == retired_registration.token_fingerprint
                {
                    return notifications::push_token_fingerprint(
                        group_id.as_slice(),
                        &account.account_id_hex,
                        retired_registration.platform,
                        &current.token_bytes,
                    );
                }
                notifications::removal_fallback_push_token_fingerprint(
                    group_id.as_slice(),
                    &account.account_id_hex,
                    retired_registration.platform,
                    &retired_registration.token_fingerprint,
                )
            };
            let v2_removal_fingerprint = match own_v2_token_fingerprint {
                Some(fp) => Ok(fp),
                None => fallback_removal_fingerprint(),
            };
            let retired_updated_at_ms =
                u64::try_from(retired_registration.updated_at_ms.max(0)).unwrap_or(0);
            let already_v2_tombstoned = own_binding.as_ref().is_some_and(|own| {
                let target_fp = v2_removal_fingerprint.as_deref().ok();
                self.app
                    .active_group_push_token_tombstones_v2(&account.label, &group_id_hex)
                    .map(|tombs| {
                        tombs.iter().any(|tomb| {
                            own.holds_tombstone(tomb)
                                && tomb.removal.platform == retired_registration.platform
                                && tomb.removal.server_pubkey_hex
                                    == retired_registration.server_pubkey_hex
                                && (target_fp
                                    .is_some_and(|fp| tomb.removal.token_fingerprint == fp)
                                    || (!has_own_v2_token
                                        && tomb.removal.owner_ts >= retired_updated_at_ms))
                        })
                    })
                    .unwrap_or(false)
            });

            let need_v2_removal = own_binding.is_some()
                && !already_v2_tombstoned
                && (has_own_v2_token || policy == PushGroupPolicy::V2Only || has_server_kem);
            let mut v2_done = !need_v2_removal;
            if need_v2_removal {
                let v2_removal_fp = match v2_removal_fingerprint {
                    Ok(fp) => fp,
                    Err(err) => {
                        tracing::warn!(
                            target: "marmot_app::notifications",
                            method = "share_push_registration",
                            error_kind = err.privacy_safe_kind(),
                            "push v2 removal fingerprint derivation failed",
                        );
                        continue;
                    }
                };
                let tombstone = match self.sign_own_push_removal_v2(
                    &account.account_id_hex,
                    &group_id,
                    &group_id_hex,
                    &ctx,
                    PushRemovalTarget {
                        platform: retired_registration.platform,
                        token_fingerprint: &v2_removal_fp,
                        server_pubkey_hex: &retired_registration.server_pubkey_hex,
                    },
                ) {
                    Ok(t) => t,
                    Err(err) => {
                        tracing::warn!(
                            target: "marmot_app::notifications",
                            method = "share_push_registration",
                            error_kind = err.privacy_safe_kind(),
                            "push v2 removal preparation failed",
                        );
                        continue;
                    }
                };
                let content = match serde_json::to_string(
                    &notifications::push_v2::PushTokenRemovalPayloadV2 {
                        v: notifications::push_v2::PUSH_VERSION_V2.to_owned(),
                        removals: vec![tombstone.removal.to_entry()],
                    },
                ) {
                    Ok(c) => c,
                    Err(err) => {
                        tracing::warn!(
                            target: "marmot_app::notifications",
                            method = "share_push_registration",
                            error_kind = AppError::from(err).privacy_safe_kind(),
                            "push v2 removal serialization failed",
                        );
                        continue;
                    }
                };
                match self
                    .send_app_event(
                        &group_id,
                        AppMessageIntent::PushTokenRemoval {
                            version: PushGossipVersion::V2,
                            content,
                        },
                    )
                    .await
                {
                    Ok((_event, summary))
                        if summary.accept_disposition
                            == cgka_traits::SendAcceptDisposition::Published =>
                    {
                        if let Err(err) = self.app.apply_group_push_token_v2_tombstone(
                            &account.label,
                            &group_id_hex,
                            &tombstone,
                        ) {
                            tracing::warn!(
                                target: "marmot_app::notifications",
                                method = "share_push_registration",
                                error_kind = err.privacy_safe_kind(),
                                "push v2 removal local projection failed",
                            );
                            continue;
                        }
                        v2_done = true;
                    }
                    Ok((_event, _summary)) => {
                        tracing::debug!(
                            target: "marmot_app::notifications",
                            method = "share_push_registration",
                            "push v2 removal remains durable while publication is unresolved",
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            target: "marmot_app::notifications",
                            method = "share_push_registration",
                            error_kind = err.privacy_safe_kind(),
                            "push v2 removal gossip publish failed",
                        );
                    }
                }
            }

            let own_v1_token_fingerprint = if policy == PushGroupPolicy::Coexistence {
                self.app
                    .group_push_tokens(&account.label, &group_id_hex)
                    .ok()
                    .and_then(|tokens| {
                        tokens.into_iter().find_map(|t| {
                            (t.member_id_hex == account.account_id_hex
                                && t.leaf_index == ctx.own_leaf_index
                                && t.platform == retired_registration.platform
                                && t.server_pubkey_hex == retired_registration.server_pubkey_hex)
                                .then_some(t.token_fingerprint)
                        })
                    })
            } else {
                None
            };
            let has_own_v1_token = own_v1_token_fingerprint.is_some();
            let need_v1_removal = policy == PushGroupPolicy::Coexistence
                && (has_own_v1_token || (!has_own_v2_token && !has_server_kem));
            let mut v1_done = !need_v1_removal;
            if need_v1_removal {
                let v1_removal_fp = match own_v1_token_fingerprint {
                    Some(fp) => Ok(fp),
                    None => fallback_removal_fingerprint(),
                };
                let v1_removal_fp = match v1_removal_fp {
                    Ok(fp) => fp,
                    Err(err) => {
                        tracing::warn!(
                            target: "marmot_app::notifications",
                            method = "share_push_registration",
                            error_kind = err.privacy_safe_kind(),
                            "push token removal fingerprint derivation failed",
                        );
                        continue;
                    }
                };
                let nostr_signer = self
                    .resolve_nostr_signer(&account, &mut cached_nostr_signer)?
                    .clone();
                match self
                    .publish_v1_push_removal(
                        &group_id,
                        &group_id_hex,
                        &account.account_id_hex,
                        ctx.own_leaf_index,
                        PushRemovalTarget {
                            platform: retired_registration.platform,
                            token_fingerprint: &v1_removal_fp,
                            server_pubkey_hex: &retired_registration.server_pubkey_hex,
                        },
                        &nostr_signer,
                    )
                    .await
                {
                    Ok(published) => v1_done = published,
                    Err(err) => {
                        tracing::warn!(
                            target: "marmot_app::notifications",
                            method = "share_push_registration",
                            error_kind = err.privacy_safe_kind(),
                            "push token removal gossip publish failed",
                        );
                    }
                }
            }

            if v2_done && v1_done {
                let _ = self.app.complete_push_registration_removal(
                    &account.label,
                    &group_id_hex,
                    &retired_registration,
                )?;
            }
        }

        let mut pending_share_groups = Vec::new();
        if settings.native_push_enabled
            && let Some(registration) = &registration
        {
            pending_share_groups = self.app.pending_push_registration_shares(
                &account.label,
                &registration.registration.token_fingerprint,
                registration.registration.updated_at_ms,
            )?;
            let server_kem = self.app.push_server_kem_config(
                &account.label,
                &registration.registration.server_pubkey_hex,
            )?;
            'groups: for group_id_hex in &pending_share_groups {
                attempted_groups.insert(group_id_hex.clone());
                self.app.mark_push_registration_share_attempted(
                    &account.label,
                    group_id_hex,
                    &registration.registration.token_fingerprint,
                    registration.registration.updated_at_ms,
                    notifications::unix_now_ms(),
                )?;
                let Ok(group_id_bytes) = hex::decode(group_id_hex) else {
                    tracing::warn!(
                        target: "marmot_app::notifications",
                        method = "share_push_registration",
                        skipped_groups = 1_u64,
                        "push token update skipped because its group id is invalid",
                    );
                    continue;
                };
                let group_id = GroupId::new(group_id_bytes);
                let Ok(ctx) = self.runtime.group_push_v2_context(&group_id) else {
                    tracing::warn!(
                        target: "marmot_app::notifications",
                        method = "share_push_registration",
                        skipped_groups = 1_u64,
                        "push token update skipped because group push context is unavailable",
                    );
                    continue;
                };
                let policy = self.push_group_policy(&ctx);
                let mut v2_published = false;
                let can_publish_v2 = server_kem.is_some() && ctx.own_leaf_instance_id.is_some();

                // A v2 preparation failure falls through: V2Only groups then fail
                // closed below, coexistence groups fall back to the v1 share.
                'v2: {
                    let Some(kem) = server_kem.as_ref().filter(|_| can_publish_v2) else {
                        break 'v2;
                    };
                    let (stored_v2, server_key_id) = match self.sign_own_push_token_v2(
                        &account.account_id_hex,
                        &group_id,
                        group_id_hex,
                        &ctx,
                        registration,
                        kem,
                    ) {
                        Ok(val) => val,
                        Err(err) => {
                            tracing::warn!(
                                target: "marmot_app::notifications",
                                method = "share_push_registration",
                                error_kind = err.privacy_safe_kind(),
                                "push v2 token preparation failed",
                            );
                            break 'v2;
                        }
                    };
                    if !self.push_share_ready(
                        &group_id,
                        PushShareTarget::V2 {
                            stored: &stored_v2,
                            server_key_id,
                        },
                    ) {
                        continue 'groups;
                    }
                    let content =
                        serde_json::to_string(&notifications::push_v2::PushTokenGossipPayloadV2 {
                            v: notifications::push_v2::PUSH_VERSION_V2.to_owned(),
                            tokens: vec![stored_v2.record.to_entry()],
                        })
                        .map_err(AppError::from);
                    let content = match content {
                        Ok(c) => c,
                        Err(err) => {
                            tracing::warn!(
                                target: "marmot_app::notifications",
                                method = "share_push_registration",
                                error_kind = err.privacy_safe_kind(),
                                "push v2 token gossip serialization failed",
                            );
                            break 'v2;
                        }
                    };
                    match self
                        .send_app_event(
                            &group_id,
                            AppMessageIntent::PushTokenUpdate {
                                version: PushGossipVersion::V2,
                                content,
                            },
                        )
                        .await
                    {
                        Ok((_event, summary))
                            if summary.accept_disposition
                                == cgka_traits::SendAcceptDisposition::Published =>
                        {
                            if let Err(err) = self
                                .app
                                .apply_group_push_token_v2(&account.label, &stored_v2)
                            {
                                tracing::warn!(
                                    target: "marmot_app::notifications",
                                    method = "share_push_registration",
                                    error_kind = err.privacy_safe_kind(),
                                    "push v2 token local projection failed",
                                );
                                continue 'groups;
                            }
                            v2_published = true;
                        }
                        Ok(_) => continue 'groups,
                        Err(err) => {
                            tracing::warn!(
                                target: "marmot_app::notifications",
                                method = "share_push_registration",
                                error_kind = err.privacy_safe_kind(),
                                "push v2 token gossip publish failed",
                            );
                            continue 'groups;
                        }
                    }
                }

                if policy == PushGroupPolicy::V2Only {
                    if v2_published {
                        let _ = self.app.complete_push_registration_share(
                            &account.label,
                            group_id_hex,
                            &registration.registration.token_fingerprint,
                            registration.registration.updated_at_ms,
                        )?;
                    } else {
                        tracing::debug!(
                            target: "marmot_app::notifications",
                            method = "share_push_registration",
                            "strict push v2-only group awaits authenticated server KEM / LeafNode[0x8013]"
                        );
                    }
                    continue;
                }

                // Coexistence: publish v1 only if v2 could not be published OR
                // any canonical leaf lacks `0xf2e3`; otherwise retire own v1 record.
                let need_v1_share = !v2_published || !ctx.all_leaves_advertise_push_v2;
                let mut v1_done = true;
                if need_v1_share {
                    v1_done = false;
                    let nostr_signer = self
                        .resolve_nostr_signer(&account, &mut cached_nostr_signer)?
                        .clone();
                    let payload_and_record = notifications::local_token_gossip_payload(
                        group_id_hex.clone(),
                        account.account_id_hex.clone(),
                        ctx.own_leaf_index,
                        registration,
                        nostr_signer.as_ref(),
                    )
                    .await;
                    let (payload, record) = match payload_and_record {
                        Ok(value) => value,
                        Err(err) => {
                            tracing::warn!(
                                target: "marmot_app::notifications",
                                method = "share_push_registration",
                                error_kind = err.privacy_safe_kind(),
                                "push token gossip preparation failed",
                            );
                            continue;
                        }
                    };
                    // A published v2 share already recorded any announce owed.
                    if !v2_published
                        && !self.push_share_ready(&group_id, PushShareTarget::V1(&record))
                    {
                        continue;
                    }
                    let content = match serde_json::to_string(&payload).map_err(AppError::from) {
                        Ok(content) => content,
                        Err(err) => {
                            tracing::warn!(
                                target: "marmot_app::notifications",
                                method = "share_push_registration",
                                error_kind = err.privacy_safe_kind(),
                                "push token gossip serialization failed",
                            );
                            continue;
                        }
                    };
                    match self
                        .send_app_event(
                            &group_id,
                            AppMessageIntent::PushTokenUpdate {
                                version: PushGossipVersion::V1,
                                content,
                            },
                        )
                        .await
                    {
                        Ok((_event, summary))
                            if summary.accept_disposition
                                == cgka_traits::SendAcceptDisposition::Published =>
                        {
                            if let Err(err) =
                                self.app.upsert_group_push_token(&account.label, &record)
                            {
                                tracing::warn!(
                                    target: "marmot_app::notifications",
                                    method = "share_push_registration",
                                    error_kind = err.privacy_safe_kind(),
                                    "push token local projection failed",
                                );
                                continue;
                            }
                            v1_done = true;
                        }
                        Ok(_) => {}
                        Err(err) => {
                            tracing::warn!(
                                target: "marmot_app::notifications",
                                method = "share_push_registration",
                                error_kind = err.privacy_safe_kind(),
                                "push token gossip publish failed",
                            );
                        }
                    }
                } else if v2_published && ctx.all_leaves_advertise_push_v2 {
                    let existing_v1_reg = self
                        .app
                        .group_push_tokens(&account.label, group_id_hex)?
                        .into_iter()
                        .find(|t| {
                            t.member_id_hex == account.account_id_hex
                                && t.leaf_index == ctx.own_leaf_index
                                && t.platform == registration.registration.platform
                                && t.server_pubkey_hex
                                    == registration.registration.server_pubkey_hex
                        });
                    if let Some(stale_v1) = existing_v1_reg {
                        let nostr_signer = self
                            .resolve_nostr_signer(&account, &mut cached_nostr_signer)?
                            .clone();
                        match self
                            .publish_v1_push_removal(
                                &group_id,
                                group_id_hex,
                                &account.account_id_hex,
                                ctx.own_leaf_index,
                                PushRemovalTarget {
                                    platform: registration.registration.platform,
                                    token_fingerprint: &stale_v1.token_fingerprint,
                                    server_pubkey_hex: &registration.registration.server_pubkey_hex,
                                },
                                &nostr_signer,
                            )
                            .await
                        {
                            Ok(true) => {}
                            Ok(false) => v1_done = false,
                            Err(err) => {
                                tracing::warn!(
                                    target: "marmot_app::notifications",
                                    method = "share_push_registration",
                                    error_kind = err.privacy_safe_kind(),
                                    "push v1 retirement removal publish failed",
                                );
                                v1_done = false;
                            }
                        }
                    }
                }

                if v1_done {
                    let _ = self.app.complete_push_registration_share(
                        &account.label,
                        group_id_hex,
                        &registration.registration.token_fingerprint,
                        registration.registration.updated_at_ms,
                    )?;
                }
            }
        }

        // Shares carry records only. An announce one of them owed goes out
        // through `send_push_announce`, the one path that builds announces.
        if !pending_share_groups.is_empty() {
            self.send_due_push_announces().await;
        }
        let remaining_share_groups = if let Some(registration) = &registration {
            self.app.pending_push_registration_shares(
                &account.label,
                &registration.registration.token_fingerprint,
                registration.registration.updated_at_ms,
            )?
        } else {
            Vec::new()
        };
        if remaining_share_groups.is_empty()
            && !pending_share_groups.is_empty()
            && let Some(registration) = &registration
        {
            let _ = self.app.mark_push_registration_shared(
                &account.label,
                &registration.registration.token_fingerprint,
                registration.registration.updated_at_ms,
                notifications::unix_now_ms(),
            )?;
        }
        let remaining_removal_groups = self
            .app
            .pending_push_registration_removals(&account.label)?
            .into_iter()
            .map(|(group_id_hex, _)| group_id_hex);
        let pending_groups = remaining_share_groups
            .into_iter()
            .chain(remaining_removal_groups)
            .collect::<HashSet<_>>();
        let failed_groups = attempted_groups.intersection(&pending_groups).count();
        let succeeded_groups = attempted_groups.len().saturating_sub(failed_groups);
        Ok(notifications::PushRegistrationShareOutcome::from_counts(
            attempted_groups.len(),
            succeeded_groups,
            failed_groups,
            pending_groups.len(),
        ))
    }

    pub(crate) async fn retry_pending_push_registration_shares_best_effort(&mut self) -> bool {
        // A device signing out or running a Frozen wake-collection pass (NSE)
        // announces no push token; its retries wait for an Advance runtime
        // (mdk#2628 D67).
        if self.signing_out() || self.app.cursor_persistence() == crate::CursorPersistence::Frozen {
            return false;
        }
        let snapshots_pending = self.send_owed_push_snapshots().await;
        let shares_pending = self.retry_pending_push_registration_shares().await;
        // After the shares: one sent after a join window ends is the announce.
        let announces_pending = self.send_due_push_announces().await;
        // After the announces, which look at the fetch clock first. A repair
        // reply is not an announce and settles no announce owed.
        let repairs_pending = self.send_due_push_repairs().await;
        snapshots_pending || shares_pending || announces_pending || repairs_pending
    }

    async fn retry_pending_push_registration_shares(&mut self) -> bool {
        match self.share_push_registration().await {
            Ok(outcome) if outcome.failed_groups > 0 => {
                tracing::warn!(
                    target: "marmot_app::notifications",
                    method = "retry_pending_push_registration_shares_best_effort",
                    attempted_groups = outcome.attempted_groups,
                    succeeded_groups = outcome.succeeded_groups,
                    failed_groups = outcome.failed_groups,
                    pending_groups = outcome.pending_groups,
                    "push token gossip remains pending",
                );
                outcome.pending_groups > 0
            }
            Ok(outcome) => outcome.pending_groups > 0,
            Err(err) => {
                tracing::warn!(
                    target: "marmot_app::notifications",
                    method = "retry_pending_push_registration_shares_best_effort",
                    error_kind = err.privacy_safe_kind(),
                    "push token gossip retry failed",
                );
                true
            }
        }
    }

    pub(crate) fn has_pending_push_registration_work(&self) -> bool {
        if self.app.cursor_persistence() == crate::CursorPersistence::Frozen {
            return false;
        }
        match self
            .app
            .has_pending_push_registration_work(&self.state.label)
        {
            Ok(pending) => {
                pending
                    || self.has_due_push_snapshot()
                    || self.has_due_push_announce()
                    || self.has_due_push_repair()
            }
            Err(err) => {
                tracing::warn!(
                    target: "marmot_app::notifications",
                    method = "has_pending_push_registration_work",
                    error_kind = err.privacy_safe_kind(),
                    "push token gossip pending-state read failed",
                );
                true
            }
        }
    }

    /// A merged Commit added a member, who cannot read this device's earlier
    /// shares: queue the current registration for the group again. One queue
    /// row per group absorbs every add in a batch.
    pub(crate) fn queue_push_registration_share_after_member_added(
        &mut self,
        group_id: &GroupId,
    ) -> Result<(), AppError> {
        if self
            .runtime
            .leave_in_progress(group_id)
            .map_err(marmot_session::SessionError::from)?
        {
            return Ok(());
        }
        let queued = self.app.queue_current_push_registration_share_for_group(
            &self.state.label,
            &hex::encode(group_id.as_slice()),
        )?;
        if queued {
            self.push_registration_share_queued = true;
            tracing::debug!(
                target: "marmot_app::notifications",
                method = "queue_push_registration_share_after_member_added",
                queued_groups = 1_u64,
                "push token share queued for a member add",
            );
        }
        Ok(())
    }

    /// Queue one share per group that `events` may have grown. A
    /// group whose queue write fails is kept for the account worker to retry.
    pub(crate) fn queue_push_registration_shares_for_member_adds(
        &mut self,
        events: &[cgka_traits::engine::GroupEvent],
    ) {
        for event in events {
            if let Some(group_id) = member_add_group(event) {
                self.pending_member_add_push_shares.insert(group_id.clone());
            }
            self.note_own_member_add(event);
        }
        self.retry_pending_member_add_push_shares();
    }

    /// Record the snapshots owed for own member adds whose earlier write
    /// failed.
    fn retry_pending_own_add_push_snapshots(&mut self) {
        let snapshots: Vec<_> = self
            .pending_own_add_push_snapshots
            .iter()
            .map(|(group_id, after_epoch)| (group_id.clone(), *after_epoch))
            .collect();
        for (group_id, after_epoch) in snapshots {
            match self.app.record_group_push_snapshot_owed(
                &self.state.label,
                &hex::encode(group_id.as_slice()),
                after_epoch,
            ) {
                Ok(recorded) => {
                    self.pending_own_add_push_snapshots.remove(&group_id);
                    self.push_registration_share_queued |= recorded;
                }
                Err(error) => tracing::warn!(
                    target: "marmot_app::notifications",
                    method = "retry_pending_own_add_push_snapshots",
                    error_kind = error.privacy_safe_kind(),
                    "push snapshot owed after a member add was not recorded"
                ),
            }
        }
    }

    /// Queue the shares owed for member adds whose earlier queue write failed,
    /// and record the snapshots owed for own adds whose earlier write failed.
    pub(crate) fn retry_pending_member_add_push_shares(&mut self) {
        if self.pending_member_add_push_shares.is_empty()
            && self.pending_own_add_push_snapshots.is_empty()
        {
            return;
        }
        // The retries write push rows on the worker's turn (mdk#3805).
        self.open_read_state_unit();
        self.retry_pending_own_add_push_snapshots();
        let groups: Vec<_> = self
            .pending_member_add_push_shares
            .iter()
            .cloned()
            .collect();
        for group_id in groups {
            match self.queue_push_registration_share_after_member_added(&group_id) {
                Ok(()) => {
                    self.pending_member_add_push_shares.remove(&group_id);
                }
                Err(error) => tracing::warn!(
                    target: "marmot_app::notifications",
                    method = "retry_pending_member_add_push_shares",
                    error_kind = error.privacy_safe_kind(),
                    "push token share after a member add was not queued"
                ),
            }
        }
    }

    /// Whether a member add queued a share or owed a snapshot since the last
    /// call.
    pub(crate) fn take_queued_push_registration_share(&mut self) -> bool {
        std::mem::take(&mut self.push_registration_share_queued)
    }

    /// Record that `event`, if it is a merged Commit by this account adding a
    /// member, owes the group a push snapshot. The invite command recorded it
    /// before staging or queueing the Commit; this records the epoch the
    /// Commit started from, which a queued invite cannot know in advance, and
    /// wakes the account worker to send it. A failed write is retried with
    /// the member-add shares.
    pub(crate) fn note_own_member_add(&mut self, event: &cgka_traits::engine::GroupEvent) {
        if let Some((group_id, after_epoch)) = own_member_add(event, &self.runtime.self_id()) {
            let owed = self
                .pending_own_add_push_snapshots
                .entry(group_id.clone())
                .or_insert(after_epoch);
            *owed = (*owed).max(after_epoch);
            self.retry_pending_own_add_push_snapshots();
        }
    }

    /// Record, before a Commit that adds leaves is published from
    /// `source_epoch`, that this device owes the group a push snapshot once the
    /// Commit merges.
    pub(crate) fn record_push_snapshot_owed(
        &self,
        group_id: &GroupId,
        source_epoch: u64,
    ) -> Result<RecordedPushSnapshot, AppError> {
        let group_id_hex = hex::encode(group_id.as_slice());
        let previous = self
            .app
            .group_push_snapshot_owed(&self.state.label, &group_id_hex)?;
        let recorded = previous.map_or(source_epoch, |previous| previous.max(source_epoch));
        self.app
            .record_group_push_snapshot_owed(&self.state.label, &group_id_hex, source_epoch)?;
        Ok(RecordedPushSnapshot {
            group_id_hex,
            previous,
            recorded,
        })
    }

    /// Put back the owed snapshot that `snapshot` replaced: its Commit will
    /// never merge. Best effort, since a snapshot that stays owed is sent once
    /// the group's epoch next passes, to members who already hold it.
    pub(crate) fn restore_push_snapshot_owed(&self, snapshot: RecordedPushSnapshot) {
        if snapshot.previous == Some(snapshot.recorded) {
            return;
        }
        if let Err(error) = self.app.replace_group_push_snapshot_owed(
            &self.state.label,
            &snapshot.group_id_hex,
            snapshot.recorded,
            snapshot.previous,
        ) {
            tracing::warn!(
                target: "marmot_app::notifications",
                method = "restore_push_snapshot_owed",
                error_kind = error.privacy_safe_kind(),
                "owed push snapshot of an unmerged commit was not restored"
            );
        }
    }

    /// Sample or return the jittered send deadline (Unix ms) for an inviter's
    /// owed push snapshot once its adding Commit has merged.
    fn push_snapshot_due_at_ms(&self, group_id_hex: &str, after_epoch: u64, now_ms: i64) -> i64 {
        let max_dur = self.push_announce_timing.snapshot_jitter_max;
        if max_dur.is_zero()
            || self
                .runtime
                .maintenance_timing()
                .contention_jitter_max
                .is_zero()
        {
            return now_ms;
        }
        let key = (group_id_hex.to_owned(), after_epoch);
        let mut map = self
            .push_snapshot_due_at_ms
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(&due_at) = map.get(&key) {
            return due_at;
        }
        map.retain(|(group, _), _| group != group_id_hex);
        let max_ms = u64::try_from(max_dur.as_millis()).unwrap_or(u64::MAX);
        let min_ms = u64::try_from(self.push_announce_timing.snapshot_jitter_min.as_millis())
            .unwrap_or(u64::MAX)
            .min(max_ms);
        let delay_ms =
            cgka_traits::EntropySource::sample_inclusive(&cgka_traits::OsEntropy, min_ms, max_ms);
        let due_at = now_ms.saturating_add(i64::try_from(delay_ms).unwrap_or(i64::MAX));
        map.insert(key, due_at);
        due_at
    }

    fn clear_push_snapshot_jitter(&self, group_id_hex: &str) {
        self.push_snapshot_due_at_ms
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(group, _), _| group != group_id_hex);
    }

    /// Whether any owed push snapshot is ready to send once its jitter window
    /// finishes, so the worker's `Job::Push` timer stays armed until it comes due.
    pub(crate) fn has_pending_push_snapshot_jitter(&self) -> bool {
        let now_ms = self.push_now_ms();
        match self.app.owed_group_push_snapshots(&self.state.label) {
            Ok(owed) => owed.into_iter().any(|(group_id_hex, after_epoch)| {
                matches!(
                    self.push_gossip_gate(&group_id_hex, Some(after_epoch)),
                    PushGossipGate::Due
                ) && self.push_snapshot_due_at_ms(&group_id_hex, after_epoch, now_ms) > now_ms
            }),
            Err(_) => true,
        }
    }

    /// Earliest strictly future wait until a jittered push snapshot or repair
    /// reply comes due in an actionable (`PushGossipGate::Due`) group, so
    /// `Job::Push` wakes when it is ready instead of waiting for the next 15 s
    /// fallback tick. Already-due work and held groups return `None` so
    /// `Job::Push` falls back to the retry timer instead of busy-looping.
    pub(crate) fn next_push_jitter_wait(&self) -> Option<std::time::Duration> {
        let now_ms = self.push_now_ms();
        let mut earliest: Option<i64> = self.next_future_push_repair_due_at_ms(now_ms);
        if let Ok(owed) = self.app.owed_group_push_snapshots(&self.state.label) {
            for (group_id_hex, after_epoch) in owed {
                if matches!(
                    self.push_gossip_gate(&group_id_hex, Some(after_epoch)),
                    PushGossipGate::Due
                ) {
                    let due_at = self.push_snapshot_due_at_ms(&group_id_hex, after_epoch, now_ms);
                    if due_at > now_ms {
                        earliest = Some(earliest.map_or(due_at, |cur| cur.min(due_at)));
                    }
                }
            }
        }
        earliest.map(|due_at| {
            let remaining_ms = u64::try_from(due_at.saturating_sub(now_ms))
                .unwrap_or(1)
                .max(1);
            std::time::Duration::from_millis(remaining_ms)
        })
    }

    /// Whether a snapshot this device owes can be sent now.
    pub(crate) fn has_due_push_snapshot(&self) -> bool {
        let now_ms = self.push_now_ms();
        match self.app.owed_group_push_snapshots(&self.state.label) {
            Ok(owed) => owed.into_iter().any(|(group_id_hex, after_epoch)| {
                match self.push_gossip_gate(&group_id_hex, Some(after_epoch)) {
                    PushGossipGate::NotYet => false,
                    PushGossipGate::Void => true,
                    PushGossipGate::Due => {
                        self.push_snapshot_due_at_ms(&group_id_hex, after_epoch, now_ms) <= now_ms
                    }
                }
            }),
            Err(error) => {
                tracing::warn!(
                    target: "marmot_app::notifications",
                    method = "has_due_push_snapshot",
                    error_kind = error.privacy_safe_kind(),
                    "owed push snapshot read failed",
                );
                true
            }
        }
    }

    /// Whether `group_id_hex` can take push gossip now, and for an owed
    /// snapshot, whether the group's merged epoch has passed `after_epoch`.
    ///
    /// Leaving the group, or losing membership, deletes its owed snapshot and
    /// join window with the rest of its gossip state, so a row here belongs to
    /// a group this device is still in, though perhaps not hydrated yet.
    fn push_gossip_gate(&self, group_id_hex: &str, after_epoch: Option<u64>) -> PushGossipGate {
        let Ok(group_id) = hex::decode(group_id_hex).map(GroupId::new) else {
            return PushGossipGate::Void;
        };
        match self.runtime.epoch_state(&group_id) {
            Some(
                cgka_traits::EpochState::Disbanded(_) | cgka_traits::EpochState::Reinitialized(_),
            ) => {
                return PushGossipGate::Void;
            }
            Some(cgka_traits::EpochState::Stable { epoch })
                if after_epoch.is_none_or(|after_epoch| epoch.0 > after_epoch) => {}
            // Not hydrated or quarantined, still resolving a publish, or
            // recovering.
            _ => return PushGossipGate::NotYet,
        }
        if self
            .runtime
            .group_record(&group_id)
            .is_ok_and(|group| group.is_terminal())
        {
            return PushGossipGate::Void;
        }
        // A queued invite, or one convergence superseded that waits for fresh
        // KeyPackages, has not added its members yet, and a disband or block
        // can still be undone.
        let waiting = self.runtime.leave_in_progress(&group_id).unwrap_or(true)
            || self
                .runtime
                .disbanding_in_progress(&group_id)
                .unwrap_or(true)
            || self
                .runtime
                .has_queued_outbound_intents(&group_id)
                .unwrap_or(true)
            || self
                .runtime
                .pending_reinvites()
                .map(|reinvites| reinvites.iter().any(|record| record.group_id == group_id))
                .unwrap_or(true)
            || self
                .app
                .account_storage(&self.state.label)
                .and_then(|storage| {
                    Ok(storage
                        .app_storage()
                        .direct_conversation_has_blocked_user(group_id_hex)?)
                })
                .unwrap_or(true);
        if waiting {
            PushGossipGate::NotYet
        } else {
            PushGossipGate::Due
        }
    }

    /// Send every owed push snapshot whose adding Commit has merged: kind 448
    /// lists of the token records this device holds in the group, then kind
    /// 449 lists of its relayable tombstones. A device that holds neither sends
    /// nothing. Returns whether a snapshot that could be sent remains owed.
    ///
    /// A list counts as sent once the runtime accepts it, including into the
    /// group's durable outbox. A snapshot that fails part way is sent whole
    /// again later; recipients apply what they already hold as a no-op.
    pub(crate) async fn send_owed_push_snapshots(&mut self) -> bool {
        let owed = match self.app.owed_group_push_snapshots(&self.state.label) {
            Ok(owed) => owed,
            Err(error) => {
                tracing::warn!(
                    target: "marmot_app::notifications",
                    method = "send_owed_push_snapshots",
                    error_kind = error.privacy_safe_kind(),
                    "owed push snapshot read failed",
                );
                return true;
            }
        };
        let now_ms = self.push_now_ms();
        let mut pending = false;
        for (group_id_hex, after_epoch) in owed {
            let settle = match self.push_gossip_gate(&group_id_hex, Some(after_epoch)) {
                PushGossipGate::NotYet => continue,
                PushGossipGate::Void => true,
                PushGossipGate::Due => {
                    if self.push_snapshot_due_at_ms(&group_id_hex, after_epoch, now_ms) > now_ms {
                        continue;
                    }
                    match self.send_push_snapshot(&group_id_hex).await {
                        Ok(()) => true,
                        // The group's state changed since it was checked; the
                        // next check settles or sends the snapshot.
                        Err(
                            AppError::GroupRemoved(_)
                            | AppError::GroupDisbanding(_)
                            | AppError::UserBlocked,
                        ) => false,
                        Err(error) => {
                            tracing::warn!(
                                target: "marmot_app::notifications",
                                method = "send_owed_push_snapshots",
                                error_kind = error.privacy_safe_kind(),
                                "push snapshot remains owed",
                            );
                            pending = true;
                            false
                        }
                    }
                }
            };
            if settle {
                self.clear_push_snapshot_jitter(&group_id_hex);
                if let Err(error) = self.app.replace_group_push_snapshot_owed(
                    &self.state.label,
                    &group_id_hex,
                    after_epoch,
                    None,
                ) {
                    tracing::warn!(
                        target: "marmot_app::notifications",
                        method = "send_owed_push_snapshots",
                        error_kind = error.privacy_safe_kind(),
                        "sent push snapshot was not settled",
                    );
                    pending = true;
                }
            }
        }
        pending
    }

    async fn send_push_snapshot(&mut self, group_id_hex: &str) -> Result<(), AppError> {
        let group_id = GroupId::new(
            hex::decode(group_id_hex)
                .map_err(|_| AppError::InvalidPushGossip("invalid group id".into()))?,
        );
        self.reconcile_push_token_leaves(&group_id)?;
        let ctx = self.runtime.group_push_v2_context(&group_id)?;
        let policy = self.push_group_policy(&ctx);
        let canonical = canonical_push_binding_set(&ctx);
        let sender_hex = self
            .app
            .account_home()
            .account(&self.state.label)?
            .account_id_hex;

        let v2_tokens = self
            .app
            .active_group_push_tokens_v2(&self.state.label, group_id_hex)?
            .into_iter()
            .filter(|stored| push_v2_token_matches_canonical(stored, &canonical))
            .collect::<Vec<_>>();
        let v2_tombstones = self
            .app
            .active_group_push_token_tombstones_v2(&self.state.label, group_id_hex)?
            .into_iter()
            .filter(|tombstone| push_v2_tombstone_matches_canonical(tombstone, &canonical))
            .collect::<Vec<_>>();
        let lists_v2 = notifications::push_gossip_lists_v2(
            &v2_tokens,
            &v2_tombstones,
            &sender_hex,
            ctx.ciphersuite_id,
            group_id.as_slice().len(),
        )?;
        self.send_snapshot_lists(&group_id, PushGossipVersion::V2, lists_v2)
            .await?;

        if policy == PushGroupPolicy::Coexistence {
            let tokens = self
                .app
                .stored_group_push_tokens(&self.state.label, group_id_hex)?;
            let tombstones = self
                .app
                .group_push_token_tombstones(&self.state.label, group_id_hex)?;
            let lists_v1 = notifications::push_gossip_lists(
                &tokens,
                &tombstones,
                &sender_hex,
                group_id.as_slice().len(),
            )?;
            self.send_snapshot_lists(&group_id, PushGossipVersion::V1, lists_v1)
                .await?;
        }
        Ok(())
    }

    async fn send_snapshot_lists(
        &mut self,
        group_id: &GroupId,
        version: PushGossipVersion,
        lists: notifications::PushGossipLists,
    ) -> Result<(), AppError> {
        if lists.unverified_records + lists.unsigned_tombstones + lists.oversized_entries > 0 {
            tracing::debug!(
                target: "marmot_app::notifications",
                method = "send_push_snapshot",
                unverified_records = lists.unverified_records,
                unsigned_tombstones = lists.unsigned_tombstones,
                oversized_entries = lists.oversized_entries,
                "push snapshot leaves out entries it cannot relay",
            );
        }
        let token_lists = lists.token_lists.len();
        let removal_lists = lists.removal_lists.len();
        let intents = lists
            .token_lists
            .into_iter()
            .map(|content| AppMessageIntent::PushTokenList { version, content })
            .chain(
                lists
                    .removal_lists
                    .into_iter()
                    .map(|content| AppMessageIntent::PushTokenRemoval { version, content }),
            );
        for intent in intents {
            self.send_app_event(group_id, intent).await?;
        }
        if token_lists + removal_lists > 0 {
            tracing::debug!(
                target: "marmot_app::notifications",
                method = "send_push_snapshot",
                token_lists,
                removal_lists,
                "push snapshot sent",
            );
        }
        Ok(())
    }

    pub(crate) fn ingest_push_gossip_for_group(
        &mut self,
        message: &crate::ReceivedMessage,
        sender_leaf: Option<u32>,
        group_metadata: Option<&cgka_traits::Group>,
    ) {
        let Some(version) =
            notifications::peek_push_gossip_version(&message.tags, &message.plaintext)
        else {
            tracing::warn!(
                target: "marmot_app::notifications",
                method = "ingest_push_gossip_for_group",
                "ignoring malformed or version-mismatched push token gossip"
            );
            return;
        };
        let ctx = match self.runtime.group_push_v2_context(&message.group_id) {
            Ok(ctx) => ctx,
            Err(err) => {
                tracing::warn!(
                    target: "marmot_app::notifications",
                    method = "ingest_push_gossip_for_group",
                    error_kind = AppError::from(err).privacy_safe_kind(),
                    "ignoring push token gossip without live group context"
                );
                return;
            }
        };
        let policy = self.push_group_policy(&ctx);
        let active_leaves = ctx
            .leaves
            .iter()
            .map(|leaf| cgka_traits::engine::GroupMemberLeaf {
                member: leaf.member.clone(),
                leaf_index: leaf.leaf_index,
            })
            .collect::<Vec<_>>();

        match version {
            PushGossipVersion::V1 => {
                if policy == PushGroupPolicy::V2Only {
                    tracing::warn!(
                        target: "marmot_app::notifications",
                        method = "ingest_push_gossip_for_group",
                        "rejecting marmot-push-v1 gossip in strict v2-only group"
                    );
                    return;
                }
                let Some(profile) = group_metadata.map(|group| group.protocol_profile) else {
                    tracing::warn!(
                        target: "marmot_app::notifications",
                        method = "ingest_push_gossip_for_group",
                        "ignoring v1 push gossip without group profile"
                    );
                    return;
                };
                match self.app.ingest_push_gossip_message(
                    &self.state.label,
                    message,
                    &active_leaves,
                    profile,
                ) {
                    Ok(_)
                        if message.kind
                            == notifications::MARMOT_APP_EVENT_KIND_PUSH_TOKEN_UPDATE =>
                    {
                        self.note_received_push_repair_ask(
                            message,
                            sender_leaf,
                            PushGossipVersion::V1,
                            &active_leaves,
                        );
                    }
                    Ok(action) => {
                        self.note_push_repair_cover(
                            &message.group_id,
                            message.source_epoch,
                            &action,
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            target: "marmot_app::notifications",
                            method = "ingest_push_gossip_for_group",
                            error_kind = err.privacy_safe_kind(),
                            "ignoring malformed v1 push token gossip"
                        );
                    }
                }
            }
            PushGossipVersion::V2 => {
                let group_id_hex = hex::encode(message.group_id.as_slice());
                let action = match notifications::push_v2::parse_push_gossip_v2(
                    message.kind,
                    &group_id_hex,
                    &message.plaintext,
                ) {
                    Ok(action) => action,
                    Err(err) => {
                        tracing::warn!(
                            target: "marmot_app::notifications",
                            method = "ingest_push_gossip_for_group",
                            error_kind = err.privacy_safe_kind(),
                            "ignoring malformed v2 push token gossip"
                        );
                        return;
                    }
                };
                let now_ms = u64::try_from(notifications::unix_now_ms().max(0)).unwrap_or(0);
                let mut verified_tokens = Vec::new();
                let mut verified_removals = Vec::new();
                match action {
                    notifications::push_v2::PushGossipActionV2::Upsert(records) => {
                        for record in records {
                            if !notifications::push_v2::is_push_v2_owner_ts_within_future_skew(
                                record.owner_ts,
                                now_ms,
                            ) {
                                continue;
                            }
                            let Ok(member_id) = notifications::push_v2::decode_lowercase_hex_32(
                                &record.member_id_hex,
                                "member_id",
                            ) else {
                                continue;
                            };
                            let Ok(leaf_instance_id) =
                                cgka_traits::app_components::LeafInstanceV1::from_hex(
                                    &record.leaf_instance_id_hex,
                                )
                            else {
                                continue;
                            };
                            let Ok(server_pubkey) = notifications::push_v2::decode_lowercase_hex_32(
                                &record.server_pubkey_hex,
                                "server_pubkey",
                            ) else {
                                continue;
                            };
                            let Ok(fingerprint) =
                                notifications::fingerprint_bytes(&record.token_fingerprint)
                            else {
                                continue;
                            };
                            let Ok(encrypted_arr): Result<
                                &[u8; cgka_traits::push_notifications::PUSH_ENCRYPTED_TOKEN_V2_LEN],
                                _,
                            > = record.encrypted_token.as_slice().try_into() else {
                                continue;
                            };
                            let input = marmot_session::PushRecordV2VerificationInput {
                                member_id,
                                leaf_index: record.leaf_index,
                                leaf_instance_id,
                                platform: record.platform.platform_byte(),
                                server_pubkey,
                                token_fingerprint: fingerprint,
                                owner_ts: record.owner_ts,
                                payload: PushSignedRecordV2Payload::Token {
                                    relay_hint: record.relay_hint.as_deref(),
                                    encrypted_token: encrypted_arr,
                                },
                            };
                            let Ok(Some(verified)) = self.runtime.verify_push_record_v2(
                                &message.group_id,
                                &input,
                                &record.owner_sig,
                            ) else {
                                continue;
                            };
                            let stored = notifications::StoredGroupPushTokenV2 {
                                record,
                                leaf_sig_key_hash_hex: hex::encode(verified.leaf_sig_key_hash),
                                record_digest: hex::encode(verified.record_digest_v2),
                            };
                            match self
                                .app
                                .apply_group_push_token_v2(&self.state.label, &stored)
                            {
                                Ok(_) => verified_tokens.push(stored),
                                Err(err) => {
                                    tracing::warn!(
                                        target: "marmot_app::notifications",
                                        method = "ingest_push_gossip_for_group",
                                        error_kind = err.privacy_safe_kind(),
                                        "push v2 token apply failed"
                                    );
                                }
                            }
                        }
                    }
                    notifications::push_v2::PushGossipActionV2::Remove(removals) => {
                        for removal in removals {
                            if !notifications::push_v2::is_push_v2_owner_ts_within_future_skew(
                                removal.owner_ts,
                                now_ms,
                            ) {
                                continue;
                            }
                            let Ok(member_id) = notifications::push_v2::decode_lowercase_hex_32(
                                &removal.member_id_hex,
                                "member_id",
                            ) else {
                                continue;
                            };
                            let Ok(leaf_instance_id) =
                                cgka_traits::app_components::LeafInstanceV1::from_hex(
                                    &removal.leaf_instance_id_hex,
                                )
                            else {
                                continue;
                            };
                            let Ok(server_pubkey) = notifications::push_v2::decode_lowercase_hex_32(
                                &removal.server_pubkey_hex,
                                "server_pubkey",
                            ) else {
                                continue;
                            };
                            let Ok(fingerprint) =
                                notifications::fingerprint_bytes(&removal.token_fingerprint)
                            else {
                                continue;
                            };
                            let input = marmot_session::PushRecordV2VerificationInput {
                                member_id,
                                leaf_index: removal.leaf_index,
                                leaf_instance_id,
                                platform: removal.platform.platform_byte(),
                                server_pubkey,
                                token_fingerprint: fingerprint,
                                owner_ts: removal.owner_ts,
                                payload: PushSignedRecordV2Payload::Removal,
                            };
                            let Ok(Some(verified)) = self.runtime.verify_push_record_v2(
                                &message.group_id,
                                &input,
                                &removal.owner_sig,
                            ) else {
                                continue;
                            };
                            let tombstone = notifications::StoredPushTokenTombstoneV2 {
                                leaf_sig_key_hash_hex: hex::encode(verified.leaf_sig_key_hash),
                                record_digest: hex::encode(verified.record_digest_v2),
                                removal,
                            };
                            match self.app.apply_group_push_token_v2_tombstone(
                                &self.state.label,
                                &group_id_hex,
                                &tombstone,
                            ) {
                                Ok(_) => verified_removals.push(tombstone),
                                Err(err) => {
                                    tracing::warn!(
                                        target: "marmot_app::notifications",
                                        method = "ingest_push_gossip_for_group",
                                        error_kind = err.privacy_safe_kind(),
                                        "push v2 removal apply failed"
                                    );
                                }
                            }
                        }
                    }
                }
                if message.kind == notifications::MARMOT_APP_EVENT_KIND_PUSH_TOKEN_UPDATE {
                    self.note_received_push_repair_ask(
                        message,
                        sender_leaf,
                        PushGossipVersion::V2,
                        &active_leaves,
                    );
                } else {
                    self.note_push_repair_cover_v2(
                        &message.group_id,
                        message.source_epoch,
                        &verified_tokens,
                        &verified_removals,
                    );
                }
            }
        }
    }

    pub(crate) fn queue_current_push_registration_removal_for_group(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<crate::PushRegistration>, AppError> {
        let group_id_hex = hex::encode(group_id.as_slice());
        let registration = self.app.push_registration(&self.state.label)?;
        if let Some(registration) = &registration {
            self.app.queue_push_registration_removal_for_group(
                &self.state.label,
                &group_id_hex,
                registration,
            )?;
        }
        Ok(registration)
    }

    pub(crate) async fn drain_push_registration_removal_before_departure(
        &mut self,
        group_id: &GroupId,
    ) -> Result<Option<crate::PushRegistration>, AppError> {
        let registration = self.queue_current_push_registration_removal_for_group(group_id)?;
        self.drain_existing_push_registration_removals_for_group(group_id)
            .await?;
        Ok(registration)
    }

    pub(crate) async fn drain_existing_push_registration_removals_for_group(
        &mut self,
        group_id: &GroupId,
    ) -> Result<(), AppError> {
        let group_id_hex = hex::encode(group_id.as_slice());
        let had_pending_removal = self
            .app
            .pending_push_registration_removals(&self.state.label)?
            .iter()
            .any(|(pending_group_id, _)| pending_group_id == &group_id_hex);
        if !had_pending_removal {
            return Ok(());
        }
        let _ = self.share_push_registration().await?;
        let remains_pending = self
            .app
            .pending_push_registration_removals(&self.state.label)?
            .iter()
            .any(|(pending_group_id, _)| pending_group_id == &group_id_hex);
        if remains_pending {
            return Err(AppError::Transport(
                cgka_traits::TransportAdapterError::Publish(
                    "push registration removal remains pending".to_owned(),
                ),
            ));
        }
        Ok(())
    }

    pub(crate) fn compensate_group_push_registration_removal(
        &self,
        group_id: &GroupId,
        registration: Option<&crate::PushRegistration>,
    ) {
        let Some(registration) = registration else {
            return;
        };
        let group_id_hex = hex::encode(group_id.as_slice());
        if let Err(err) = self.app.queue_push_registration_share_for_group(
            &self.state.label,
            &group_id_hex,
            registration,
        ) {
            tracing::warn!(
                target: "marmot_app::notifications",
                method = "compensate_group_push_registration_removal",
                error_kind = err.privacy_safe_kind(),
                "push token gossip compensation queue failed",
            );
        }
    }

    pub(crate) async fn remove_push_registration(
        &mut self,
        registration: crate::PushRegistration,
    ) -> Result<usize, AppError> {
        self.app
            .queue_push_registration_removals(&self.state.label, registration)?;
        Ok(self.share_push_registration().await?.succeeded_groups as usize)
    }

    pub(crate) async fn clear_and_share_push_registration(
        &mut self,
    ) -> Result<notifications::PushRegistrationShareOutcome, AppError> {
        self.app.clear_push_registration(&self.state.label)?;
        self.share_push_registration().await
    }

    pub(crate) fn snapshot_group_push_tokens_for_members(
        &self,
        group_id: &GroupId,
        member_id_hexes: &[String],
    ) -> GroupPushTriggerSnapshot {
        let filter: HashSet<&str> = member_id_hexes.iter().map(String::as_str).collect();
        self.select_trigger_snapshot(group_id, Some(&filter))
            .unwrap_or_default()
    }

    pub(crate) async fn publish_targeted_group_state_wake_best_effort(
        &self,
        _group_id: &GroupId,
        mut snapshot: GroupPushTriggerSnapshot,
        events: &[cgka_traits::engine::GroupEvent],
    ) {
        let Ok(account) = self.app.account_home().account(&self.state.label) else {
            return;
        };
        let wake_ids: HashSet<String> =
            notifications::wake_member_ids_from_group_events(&account.account_id_hex, events)
                .into_iter()
                .collect();
        snapshot
            .v2_tokens
            .retain(|stored| wake_ids.contains(&stored.record.member_id_hex));
        snapshot
            .v1_tokens
            .retain(|token| wake_ids.contains(&token.member_id_hex));
        if snapshot.is_empty() {
            return;
        }
        self.publish_notification_trigger_snapshot_best_effort(snapshot)
            .await;
    }

    pub(crate) async fn publish_notification_trigger_best_effort(
        &self,
        group_id: &GroupId,
        trigger: notifications::NotificationTrigger,
    ) {
        if let Err(err) = self.publish_notification_trigger(group_id, trigger).await {
            tracing::warn!(
                target: "marmot_app::notifications",
                method = "publish_notification_trigger_best_effort",
                error_kind = err.privacy_safe_kind(),
                "notification trigger publish failed",
            );
        }
    }

    async fn publish_notification_trigger_snapshot_best_effort(
        &self,
        snapshot: GroupPushTriggerSnapshot,
    ) {
        if let Err(err) = self.publish_notification_trigger_snapshot(snapshot).await {
            tracing::warn!(
                target: "marmot_app::notifications",
                method = "publish_notification_trigger_snapshot_best_effort",
                error_kind = err.privacy_safe_kind(),
                "notification trigger publish failed",
            );
        }
    }

    async fn publish_notification_trigger(
        &self,
        group_id: &GroupId,
        _trigger: notifications::NotificationTrigger,
    ) -> Result<(), AppError> {
        let snapshot = self.select_trigger_snapshot(group_id, None)?;
        self.publish_notification_trigger_snapshot(snapshot).await
    }

    /// Pre-validate stored v2/v1 push tokens against the current canonical
    /// ratchet tree before emitting `kind 446` triggers. Strictly prefers active
    /// `marmot-push-v2` records per `(member, leaf, platform, server)`, falls
    /// back to v1 only in coexistence groups for uncovered targets, and never
    /// emits v1 in strict v2-only groups.
    fn select_trigger_snapshot(
        &self,
        group_id: &GroupId,
        member_filter: Option<&HashSet<&str>>,
    ) -> Result<GroupPushTriggerSnapshot, AppError> {
        let account = self.app.account_home().account(&self.state.label)?;
        let group_id_hex = hex::encode(group_id.as_slice());
        let ctx = self.runtime.group_push_v2_context(group_id)?;
        let policy = self.push_group_policy(&ctx);
        let canonical = canonical_push_binding_set(&ctx);

        let v2_tokens = self
            .app
            .active_group_push_tokens_v2(&account.label, &group_id_hex)?
            .into_iter()
            .filter(|stored| {
                stored.record.member_id_hex != account.account_id_hex
                    && member_filter
                        .is_none_or(|f| f.contains(stored.record.member_id_hex.as_str()))
                    && push_v2_token_matches_canonical(stored, &canonical)
            })
            .collect::<Vec<_>>();

        let v2_covered: HashSet<(String, u32, notifications::PushPlatform, String)> = v2_tokens
            .iter()
            .map(|stored| {
                (
                    stored.record.member_id_hex.clone(),
                    stored.record.leaf_index,
                    stored.record.platform,
                    stored.record.server_pubkey_hex.clone(),
                )
            })
            .collect();

        let v1_tokens = if policy == PushGroupPolicy::Coexistence {
            // Pre-trigger validation: a record whose leaf departed may outlive a
            // failed best-effort cleanup, so check it against the live roster.
            let live_leaves: HashSet<(String, u32)> = ctx
                .leaves
                .iter()
                .map(|leaf| (hex::encode(leaf.member.as_slice()), leaf.leaf_index))
                .collect();
            self.app
                .group_push_tokens(&account.label, &group_id_hex)?
                .into_iter()
                .filter(|token| {
                    token.member_id_hex != account.account_id_hex
                        && live_leaves.contains(&(token.member_id_hex.clone(), token.leaf_index))
                        && member_filter.is_none_or(|f| f.contains(token.member_id_hex.as_str()))
                        && !v2_covered.contains(&(
                            token.member_id_hex.clone(),
                            token.leaf_index,
                            token.platform,
                            token.server_pubkey_hex.clone(),
                        ))
                })
                .collect()
        } else {
            Vec::new()
        };

        Ok(GroupPushTriggerSnapshot {
            v2_tokens,
            v1_tokens,
        })
    }

    pub(crate) async fn publish_notification_trigger_snapshot(
        &self,
        snapshot: GroupPushTriggerSnapshot,
    ) -> Result<(), AppError> {
        let mut first_error = None;
        if !snapshot.v2_tokens.is_empty()
            && let Err(err) = self
                .publish_notification_trigger_v2_tokens(snapshot.v2_tokens)
                .await
        {
            first_error.get_or_insert(err);
        }
        if !snapshot.v1_tokens.is_empty()
            && let Err(err) = self
                .publish_notification_trigger_tokens(snapshot.v1_tokens)
                .await
        {
            first_error.get_or_insert(err);
        }
        first_error.map_or(Ok(()), Err)
    }

    /// Publish one already-signed ephemeral `kind:1059` gift wrap (push
    /// triggers or device pairing) without NIP-42 account authentication,
    /// enforcing the unlinked-account stop first (mdk#2628 D67).
    pub(crate) async fn publish_anonymous_gift_wrap(
        &self,
        endpoints: &[TransportEndpoint],
        event: &transport_nostr_peeler::NostrTransportEvent,
    ) -> Result<transport_nostr_adapter::NostrPublishOutcome, AppError> {
        if self.device_unlinked {
            return Err(AppError::AccountHome(
                marmot_account::AccountHomeError::AccountUnlinked(self.state.label.clone()),
            ));
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "this helper refuses an unlinked account above and the adapter carries the account publish gate"
        )]
        self.adapter
            .publish_signed_event(endpoints, event, 1)
            .await
            .map_err(AppError::Transport)
    }

    async fn publish_notification_trigger_v2_tokens(
        &self,
        tokens: Vec<notifications::StoredGroupPushTokenV2>,
    ) -> Result<(), AppError> {
        // An unlinked account wakes no one (mdk#2628 D67).
        if self.device_unlinked {
            return Err(AppError::AccountHome(
                marmot_account::AccountHomeError::AccountUnlinked(self.state.label.clone()),
            ));
        }
        let account = self.app.account_home().account(&self.state.label)?;
        let by_server = notifications::token_records_by_server_v2(tokens, &account.account_id_hex);
        if by_server.is_empty() {
            return Ok(());
        }
        let mut first_error = None;
        for (server_pubkey_hex, records) in by_server {
            let endpoints = self.notification_trigger_target_relays(
                &server_pubkey_hex,
                records.iter().map(|s| s.record.relay_hint.as_deref()),
            )?;
            let endpoints = self
                .relay_plane
                .sanitize_relay_endpoints(endpoints, "notification trigger publish")
                .map_err(|err| {
                    AppError::Transport(cgka_traits::TransportAdapterError::Publish(err))
                })?;
            if endpoints.is_empty() {
                // No relay hint and no published kind-10050 inbox list for this
                // server: it is unreachable, so skip it as the genuine last
                // resort.
                continue;
            }
            let encrypted_tokens: Vec<Vec<u8>> = records
                .into_iter()
                .map(|s| s.record.encrypted_token)
                .collect();
            let chunks =
                notifications::push_v2::padded_notification_trigger_chunks_v2(&encrypted_tokens);
            if let Some(err) = self
                .publish_trigger_chunks_for_server(
                    &server_pubkey_hex,
                    &endpoints,
                    chunks,
                    PushGossipVersion::V2,
                )
                .await
            {
                first_error.get_or_insert(err);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    pub(crate) async fn publish_notification_trigger_tokens(
        &self,
        tokens: Vec<notifications::GroupPushTokenRecord>,
    ) -> Result<(), AppError> {
        // An unlinked account wakes no one (mdk#2628 D67).
        if self.device_unlinked {
            return Err(AppError::AccountHome(
                marmot_account::AccountHomeError::AccountUnlinked(self.state.label.clone()),
            ));
        }
        let account = self.app.account_home().account(&self.state.label)?;
        let by_server = notifications::token_records_by_server(tokens, &account.account_id_hex);
        if by_server.is_empty() {
            return Ok(());
        }
        let mut first_error = None;
        for (server_pubkey_hex, records) in by_server {
            let endpoints = self.notification_trigger_target_relays(
                &server_pubkey_hex,
                records.iter().map(|r| r.relay_hint.as_deref()),
            )?;
            let endpoints = self
                .relay_plane
                .sanitize_relay_endpoints(endpoints, "notification trigger publish")
                .map_err(|err| {
                    AppError::Transport(cgka_traits::TransportAdapterError::Publish(err))
                })?;
            if endpoints.is_empty() {
                // No relay hint and no published kind-10050 inbox list for this
                // server: it is unreachable, so skip it as the genuine last
                // resort.
                continue;
            }
            let encrypted_tokens: Vec<Vec<u8>> = records
                .into_iter()
                .map(|record| record.encrypted_token)
                .collect();
            let chunks = notifications::padded_notification_trigger_chunks(&encrypted_tokens);
            if let Some(err) = self
                .publish_trigger_chunks_for_server(
                    &server_pubkey_hex,
                    &endpoints,
                    chunks,
                    PushGossipVersion::V1,
                )
                .await
            {
                first_error.get_or_insert(err);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    async fn publish_trigger_chunks_for_server(
        &self,
        server_pubkey_hex: &str,
        endpoints: &[TransportEndpoint],
        mut chunks: impl Iterator<Item = Vec<Vec<u8>>>,
        version: PushGossipVersion,
    ) -> Option<AppError> {
        let mut first_error = None;
        // Keep each event's relay race independent; SDK batch pre-connect
        // waits for every endpoint, including unreachable relay hints.
        let mut publishes = FuturesUnordered::new();
        loop {
            while publishes.len() < PUSH_PUBLISH_CONCURRENCY {
                let Some(chunk) = chunks.next() else { break };
                publishes.push(async move {
                    let event = match version {
                        PushGossipVersion::V1 => {
                            notifications::build_notification_gift_wrap(server_pubkey_hex, &chunk)
                                .await?
                        }
                        PushGossipVersion::V2 => {
                            notifications::push_v2::build_notification_gift_wrap_v2(
                                server_pubkey_hex,
                                &chunk,
                            )
                            .await?
                        }
                    };
                    let observation = self.app.inner.product_analytics.begin(
                        crate::ProductFamily::Notification,
                        "trigger",
                        crate::ProductUnit::Attempt,
                    );
                    let result = self.publish_anonymous_gift_wrap(endpoints, &event).await;
                    if let Some(observation) = observation {
                        observation.finish(if result.is_ok() {
                            "confirmed"
                        } else {
                            "failure"
                        });
                    }
                    result.map(|_| ())
                });
            }
            let Some(result) = publishes.next().await else {
                break;
            };
            if let Err(err) = result {
                first_error.get_or_insert(err);
            }
        }
        first_error
    }

    /// Relays to publish the gift-wrapped trigger to for `server_pubkey_hex`.
    /// Prefers the relay hints carried in the stored token records; when none
    /// exist, falls back to the server account's published kind-10050 NIP-17
    /// inbox relays (cached in the user directory). Returns empty when neither
    /// is available, i.e. the server is unreachable.
    fn notification_trigger_target_relays<'a>(
        &self,
        server_pubkey_hex: &str,
        relay_hints: impl Iterator<Item = Option<&'a str>>,
    ) -> Result<Vec<TransportEndpoint>, AppError> {
        let record_relay_hints = relay_hints.flatten().map(str::to_owned).collect::<Vec<_>>();
        let server_inbox_relays = if record_relay_hints.is_empty() {
            self.app
                .directory()
                .directory_entry_for_account_id(server_pubkey_hex)?
                .map(|entry| entry.relay_lists.inbox.relays)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        Ok(self.app.retain_safe_discovered_endpoints(
            notifications::select_notification_trigger_relays(
                &record_relay_hints,
                &server_inbox_relays,
            )
            .into_iter()
            .map(TransportEndpoint)
            .collect(),
            "notification trigger relay discovery",
        ))
    }

    /// Diagnostics only: reads stored active v2/v1 push tokens and annotates
    /// them against the canonical leaf roster. Uses the same canonical leaf
    /// roster that push-token leaf reconciliation uses.
    pub(crate) fn group_push_debug_info(
        &self,
        group_id: &GroupId,
    ) -> Result<notifications::GroupPushDebugInfo, AppError> {
        let group_id = &self.resolve_group_id(group_id)?;
        self.ensure_group(group_id)?;
        let membership = self.runtime.canonical_group_membership(group_id)?;
        let local_leaf_index = if membership.local_leaf_active {
            Some(self.runtime.own_leaf_index(group_id)?)
        } else {
            None
        };
        self.app.group_push_debug_info(
            &self.state.label,
            &hex::encode(group_id.as_slice()),
            &membership.member_leaves,
            local_leaf_index,
        )
    }

    pub(crate) fn cleanup_stale_push_tokens_best_effort(&mut self, group_id: &GroupId) {
        match self.reconcile_push_token_leaves(group_id) {
            Ok(()) => {
                self.pending_push_leaf_reconciliations.remove(group_id);
                self.pending_push_v2_leaf_reconciliations.remove(group_id);
            }
            Err(_) => {
                self.pending_push_leaf_reconciliations
                    .insert(group_id.clone());
                tracing::warn!(target: "marmot_app::push",
                    method = "cleanup_stale_push_tokens_best_effort",
                    error_code = "leaf_reconciliation_failed",
                    "retained canonical push reconciliation for retry");
            }
        }
    }

    pub(crate) fn cleanup_stale_push_v2_tokens_best_effort(&mut self, group_id: &GroupId) {
        match self.reconcile_push_v2_leaves(group_id) {
            Ok(()) => {
                self.pending_push_v2_leaf_reconciliations.remove(group_id);
            }
            Err(_) => {
                self.pending_push_v2_leaf_reconciliations
                    .insert(group_id.clone());
                tracing::warn!(target: "marmot_app::push",
                    method = "cleanup_stale_push_v2_tokens_best_effort",
                    error_code = "leaf_reconciliation_failed",
                    "retained canonical push v2 reconciliation for retry");
            }
        }
    }

    /// Read current membership and canonical ratchet tree again on retry; never
    /// turn an unavailable tree into an empty roster or hard-delete v2 records
    /// within the rollback horizon (`marmot#460`).
    fn reconcile_push_token_leaves(&mut self, group_id: &GroupId) -> Result<(), AppError> {
        let record = self.runtime.group_record(group_id)?;
        if record.removed || record.is_terminal() {
            return Ok(());
        }
        let group_id_hex = hex::encode(group_id.as_slice());
        let ctx = self.runtime.group_push_v2_context(group_id)?;
        let member_leaves = ctx
            .leaves
            .iter()
            .map(|leaf| cgka_traits::engine::GroupMemberLeaf {
                member: leaf.member.clone(),
                leaf_index: leaf.leaf_index,
            })
            .collect::<Vec<_>>();
        self.app.reconcile_group_push_token_leaves(
            &self.state.label,
            &group_id_hex,
            &member_leaves,
        )?;
        self.reconcile_push_v2_with_context(&group_id_hex, &ctx)
    }

    fn reconcile_push_v2_leaves(&mut self, group_id: &GroupId) -> Result<(), AppError> {
        let record = self.runtime.group_record(group_id)?;
        if record.removed || record.is_terminal() {
            return Ok(());
        }
        let group_id_hex = hex::encode(group_id.as_slice());
        let ctx = self.runtime.group_push_v2_context(group_id)?;
        self.reconcile_push_v2_with_context(&group_id_hex, &ctx)
    }

    pub(crate) fn reconcile_push_v2_with_context(
        &mut self,
        group_id_hex: &str,
        ctx: &marmot_session::GroupPushV2Context,
    ) -> Result<(), AppError> {
        let bindings = canonical_push_bindings_v2(ctx);
        self.app.reconcile_group_push_v2_leaves(
            &self.state.label,
            group_id_hex,
            &bindings,
            ctx.epoch,
            ctx.max_rewind_commits,
        )?;

        let account = self.app.account_home().account(&self.state.label)?;
        let settings = self.app.notification_settings(&account.label)?;
        if settings.native_push_enabled
            && let Some(stored_reg) = self.app.stored_push_registration(&account.label)?
        {
            let reg = &stored_reg.registration;
            let kem_opt = self
                .app
                .push_server_kem_config(&account.label, &reg.server_pubkey_hex)?;
            let needs_share = if let (Some(own), Some(kem)) = (
                PushV2LeafBinding::own(&account.account_id_hex, ctx),
                kem_opt.as_ref(),
            ) {
                let group_id_bytes = hex::decode(group_id_hex)
                    .map_err(|_| AppError::InvalidPushGossip("group id must be hex".into()))?;
                let group_token_fingerprint = notifications::push_token_fingerprint(
                    &group_id_bytes,
                    &account.account_id_hex,
                    reg.platform,
                    &stored_reg.token_bytes,
                )?;
                let active_v2 = self
                    .app
                    .active_group_push_tokens_v2(&account.label, group_id_hex)?;
                let has_current_v2 = active_v2.iter().any(|existing| {
                    own.holds_share(
                        existing,
                        reg.platform,
                        &reg.server_pubkey_hex,
                        &group_token_fingerprint,
                        &reg.relay_hint,
                        &kem.server_key_id_hex,
                    )
                });
                let has_retirable_v1 = self.push_group_policy(ctx) == PushGroupPolicy::Coexistence
                    && ctx.all_leaves_advertise_push_v2
                    && has_current_v2
                    && self
                        .app
                        .group_push_tokens(&account.label, group_id_hex)?
                        .iter()
                        .any(|t| {
                            t.member_id_hex == account.account_id_hex
                                && t.leaf_index == ctx.own_leaf_index
                                && t.platform == reg.platform
                                && t.server_pubkey_hex == reg.server_pubkey_hex
                        });
                !has_current_v2 || has_retirable_v1
            } else {
                false
            };
            if needs_share {
                let pending = self.app.pending_push_registration_shares(
                    &account.label,
                    &reg.token_fingerprint,
                    reg.updated_at_ms,
                )?;
                if !pending.iter().any(|g| g == group_id_hex)
                    && self.app.queue_current_push_registration_share_for_group(
                        &account.label,
                        group_id_hex,
                    )?
                {
                    self.push_registration_share_queued = true;
                }
            }
        }
        Ok(())
    }

    /// Retry only groups whose earlier canonical sweep failed.
    pub(crate) fn retry_pending_push_leaf_reconciliations(&mut self) -> Result<(), AppError> {
        let full_groups = self
            .pending_push_leaf_reconciliations
            .iter()
            .cloned()
            .collect::<Vec<_>>();
        let mut first_error = None;
        for group_id in full_groups {
            match self.reconcile_push_token_leaves(&group_id) {
                Ok(()) => {
                    self.pending_push_leaf_reconciliations.remove(&group_id);
                    self.pending_push_v2_leaf_reconciliations.remove(&group_id);
                }
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        let v2_groups = self
            .pending_push_v2_leaf_reconciliations
            .iter()
            .cloned()
            .collect::<Vec<_>>();
        for group_id in v2_groups {
            match self.reconcile_push_v2_leaves(&group_id) {
                Ok(()) => {
                    self.pending_push_v2_leaf_reconciliations.remove(&group_id);
                }
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

/// Whether sending this encoded event wakes the group's members. A chat
/// message, a poll or a thread message does, except the agent's remarks
/// during a turn (D-078) and its words in a thread under one of its own items
/// (D-122). An agent item, or a new version of one, does only while it needs a
/// person or when its turn failed (D-024). Nothing else does. Read from the
/// event itself, so a send and its resumption after a restart decide alike.
pub(crate) fn event_wakes_members(kind: u64, tags: &[Vec<String>], sender_hex: &str) -> bool {
    use cgka_traits::MARMOT_APP_EVENT_KIND_POLL;
    use cgka_traits::app_event::{
        MARMOT_APP_EVENT_KIND_AGENT_ITEM, MARMOT_APP_EVENT_KIND_CHAT, MARMOT_APP_EVENT_KIND_EDIT,
    };
    match kind {
        MARMOT_APP_EVENT_KIND_CHAT => !cgka_traits::agent_events::is_agent_commentary(tags),
        MARMOT_APP_EVENT_KIND_POLL => true,
        // A chat edit's tags never read as an agent item.
        MARMOT_APP_EVENT_KIND_AGENT_ITEM | MARMOT_APP_EVENT_KIND_EDIT => {
            cgka_traits::AgentItem::from_tags(tags).is_ok_and(|item| item.alerts())
        }
        _ => {
            cgka_traits::thread_message_parent(kind, tags).is_some()
                && !cgka_traits::is_agent_own_thread_comment(kind, tags, sender_hex)
        }
    }
}
