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
pub(crate) mod triggers;

/// A future for each push pass that resolves once a durable send waits for
/// the account worker, or the account stops.
pub(crate) type WaitingSend =
    Arc<dyn Fn() -> futures::future::BoxFuture<'static, ()> + Send + Sync>;

use announce::PushShareTarget;
pub(crate) use announce::{AcceptedPushAnnounce, PushAnnounceTiming, PushFetchClock};
#[cfg(test)]
pub(crate) use announce::{TestPushNowGuard, TestPushOverride, TestPushOverrideGuard};
pub(crate) use repair::PushRepairs;
pub(crate) use triggers::{
    PendingWake, PushServerRelayLookupRegistry, PushTriggerState, TriggerFollowUp,
    TriggerPublishFailureClass, TriggerPublisher, TriggerRetryMode, classify_trigger_publish_error,
    resolve_notification_trigger_endpoints,
};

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

    /// Add the devices of `newer`, whose tokens replace the ones here for
    /// each member it names.
    fn merge(&mut self, newer: Self) {
        let renewed: HashSet<&str> = newer
            .v2_tokens
            .iter()
            .map(|stored| stored.record.member_id_hex.as_str())
            .chain(
                newer
                    .v1_tokens
                    .iter()
                    .map(|token| token.member_id_hex.as_str()),
            )
            .collect();
        self.v2_tokens
            .retain(|stored| !renewed.contains(stored.record.member_id_hex.as_str()));
        self.v1_tokens
            .retain(|token| !renewed.contains(token.member_id_hex.as_str()));
        self.v2_tokens.extend(newer.v2_tokens);
        self.v1_tokens.extend(newer.v1_tokens);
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

/// Identity of the compensating push share atomically queued alongside a
/// pre-departure removal so successful sign-out leaves that return before
/// `SelfMembership::Left` can clear it and refresh `last_shared_at_ms` when
/// another group's share completed during the drain.
pub(crate) struct PendingPushRemovalCompensation {
    pub(crate) token_fingerprint: String,
    pub(crate) registration_updated_at_ms: i64,
    pub(crate) drained_other_share: bool,
}

struct PushRemovalTarget<'a> {
    platform: notifications::PushPlatform,
    token_fingerprint: &'a str,
    server_pubkey_hex: &'a str,
}

fn account_unlinked(label: &str) -> AppError {
    AppError::AccountHome(marmot_account::AccountHomeError::AccountUnlinked(
        label.to_owned(),
    ))
}

fn push_warning(method: &'static str, error: &AppError, message: &'static str) {
    tracing::warn!(
        target: "marmot_app::notifications",
        method = method,
        error_kind = error.privacy_safe_kind(),
        "{message}",
    );
}

/// Upper bound on the follow-up send to a push server's `kind 10050` inbox
/// relays when only a non-10050 token `relay_hint` acknowledged the initial
/// one-ACK quorum race.
pub(super) const SERVER_INBOX_CONFIRM_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(5);

pub(super) fn same_trigger_endpoint(a: &TransportEndpoint, b: &TransportEndpoint) -> bool {
    transport_nostr::same_relay(a.as_str(), b.as_str())
}

/// Return the server-listed `kind 10050` inbox endpoints that still need one
/// bounded follow-up confirmation send because only a non-10050 token
/// `relay_hint` acknowledged `outcome` (skipping any inbox relay that already
/// failed permanently in `outcome`).
fn remaining_server_inbox_endpoints_to_confirm(
    outcome: &transport_nostr_adapter::NostrPublishOutcome,
    server_inbox_endpoints: &[TransportEndpoint],
) -> Vec<TransportEndpoint> {
    if server_inbox_endpoints.is_empty()
        || outcome.accepted.iter().any(|receipt| {
            server_inbox_endpoints
                .iter()
                .any(|inbox| same_trigger_endpoint(&receipt.endpoint, inbox))
        })
    {
        return Vec::new();
    }
    server_inbox_endpoints
        .iter()
        .filter(|inbox| {
            !outcome.failed.iter().any(|failure| {
                triggers::is_permanent_trigger_endpoint_failure(failure)
                    && same_trigger_endpoint(&failure.endpoint, inbox)
            })
        })
        .cloned()
        .collect()
}

/// Single chokepoint for publishing an already-signed ephemeral `kind:1059`
/// gift wrap on an account adapter after checking the unlinked-account stop
/// (mdk#2628 D67).
pub(super) async fn publish_anonymous_gift_wrap_on_adapter(
    adapter: &transport_nostr::MarmotRelayPlaneAccountAdapter,
    endpoints: &[TransportEndpoint],
    event: &transport_nostr_peeler::NostrTransportEvent,
) -> Result<transport_nostr_adapter::NostrPublishOutcome, AppError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "callers refuse an unlinked account before calling and the adapter carries the account publish gate"
    )]
    adapter
        .publish_signed_event(endpoints, event, 1)
        .await
        .map_err(AppError::Transport)
}

/// Publish a `kind 446` trigger gift wrap and keep one bounded follow-up send
/// to the push server's `kind 10050` inbox relays whenever only a non-10050
/// token `relay_hint` acknowledged before server-listed relays finished.
pub(super) async fn publish_trigger_gift_wrap_on_adapter(
    adapter: &transport_nostr::MarmotRelayPlaneAccountAdapter,
    endpoints: &[TransportEndpoint],
    server_inbox_endpoints: &[TransportEndpoint],
    event: &transport_nostr_peeler::NostrTransportEvent,
) -> Result<transport_nostr_adapter::NostrPublishOutcome, AppError> {
    let mut outcome = publish_anonymous_gift_wrap_on_adapter(adapter, endpoints, event).await?;
    let remaining_inboxes =
        remaining_server_inbox_endpoints_to_confirm(&outcome, server_inbox_endpoints);
    if remaining_inboxes.is_empty() {
        return Ok(outcome);
    }

    match tokio::time::timeout(
        SERVER_INBOX_CONFIRM_TIMEOUT,
        publish_anonymous_gift_wrap_on_adapter(adapter, &remaining_inboxes, event),
    )
    .await
    {
        Ok(Ok(inbox_outcome)) => {
            for receipt in inbox_outcome.accepted {
                if !outcome
                    .accepted
                    .iter()
                    .any(|existing| same_trigger_endpoint(&existing.endpoint, &receipt.endpoint))
                {
                    outcome.accepted.push(receipt);
                }
            }
        }
        Ok(Err(err)) => {
            push_warning(
                "confirm_notification_trigger_server_inbox",
                &err,
                "notification trigger hint acknowledged but server inbox follow-up failed",
            );
        }
        Err(_) => {
            tracing::warn!(
                target: "marmot_app::notifications",
                method = "confirm_notification_trigger_server_inbox",
                "notification trigger hint acknowledged but server inbox follow-up timed out",
            );
        }
    }
    Ok(outcome)
}

fn share_result<T>(result: Result<T, AppError>, message: &'static str) -> Option<T> {
    result
        .inspect_err(|error| push_warning("share_push_registration", error, message))
        .ok()
}

impl notifications::PushGossipLists {
    fn intents(self, version: PushGossipVersion) -> impl Iterator<Item = AppMessageIntent> {
        self.token_lists
            .into_iter()
            .map(move |content| AppMessageIntent::PushTokenList { version, content })
            .chain(
                self.removal_lists
                    .into_iter()
                    .map(move |content| AppMessageIntent::PushTokenRemoval { version, content }),
            )
    }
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
        let now_ms = u64::try_from(self.wall_now_ms().max(0)).unwrap_or(0);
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

    fn next_own_v1_owner_ts(
        &self,
        group_id_hex: &str,
        member_id_hex: &str,
        leaf_index: u32,
        platform: notifications::PushPlatform,
        server_pubkey_hex: &str,
    ) -> Result<i64, AppError> {
        let storage = self.app.account_storage(&self.state.label)?;
        let app_storage = storage.app_storage();
        let platform_byte = platform.platform_byte();
        let prev_live = app_storage
            .group_push_tokens(group_id_hex)?
            .into_iter()
            .filter(|t| {
                t.member_id_hex == member_id_hex
                    && t.leaf_index == leaf_index
                    && t.platform == platform_byte
                    && t.server_pubkey_hex == server_pubkey_hex
            })
            .map(|t| t.owner_ts);
        let prev_tomb = app_storage
            .group_push_token_tombstones(group_id_hex)?
            .into_iter()
            .filter(|t| {
                t.member_id_hex == member_id_hex
                    && t.leaf_index == leaf_index
                    && t.platform == platform_byte
                    && t.server_pubkey_hex == server_pubkey_hex
            })
            .map(|t| t.owner_ts);
        let now_ms = self.wall_now_ms().max(0);
        Ok(prev_live
            .chain(prev_tomb)
            .max()
            .map_or(now_ms, |prev| now_ms.max(prev.saturating_add(1))))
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
        let owner_ts = self.next_own_v1_owner_ts(
            group_id_hex,
            member_id_hex,
            leaf_index,
            target.platform,
            target.server_pubkey_hex,
        )?;
        let (payload, removal_record) = notifications::local_token_removal_payload(
            group_id_hex,
            notifications::PushTokenRemovalRecord {
                member_id_hex: member_id_hex.to_owned(),
                leaf_index,
                platform: target.platform,
                token_fingerprint: target.token_fingerprint.to_owned(),
                server_pubkey_hex: target.server_pubkey_hex.to_owned(),
                owner_ts,
                owner_sig: String::new(),
            },
            nostr_signer.as_ref(),
        )
        .await?;
        let content = serde_json::to_string(&payload)?;
        let (_, summary) = self
            .send_app_event(
                group_id,
                AppMessageIntent::PushTokenRemoval {
                    version: PushGossipVersion::V1,
                    content,
                },
            )
            .await?;
        let published = summary.accept_disposition == cgka_traits::SendAcceptDisposition::Published;
        if published {
            self.app
                .apply_local_push_removal(&self.state.label, group_id_hex, &removal_record)?;
        }
        Ok(published)
    }

    async fn send_push_update(
        &mut self,
        group_id: &GroupId,
        version: PushGossipVersion,
        content: String,
    ) -> Result<Option<String>, AppError> {
        let (event, summary) = self
            .send_app_event(
                group_id,
                AppMessageIntent::PushTokenUpdate { version, content },
            )
            .await?;
        Ok(
            (summary.accept_disposition != cgka_traits::SendAcceptDisposition::Published)
                .then_some(event.id),
        )
    }

    /// Whether the user has yet to answer the invitation to `group_id_hex`.
    /// Until they accept, the group gets no push gossip from this device: a
    /// token it shared could wake the device even after it leaves (mdk#4672).
    fn invitation_unanswered(&self, group_id_hex: &str) -> bool {
        self.state
            .groups
            .get_hex(group_id_hex)
            .is_some_and(|group| group.pending_confirmation)
    }

    fn active_push_member(&self, group_id_hex: &str) -> bool {
        self.state
            .groups
            .get_hex(group_id_hex)
            .is_some_and(|group| {
                group.self_membership == crate::SelfMembership::Member
                    && !group.pending_confirmation
                    && group.leave_requested_at_ms.is_none()
                    && !group.disbanding
                    && !group.disbanded
                    && !group.reinitialized
            })
    }

    /// Let this push pass give way to a durable send that waits for the
    /// worker, until the returned guard drops. A push pass that a command
    /// needs finished, such as the removal before a leave, takes none.
    fn give_way_to_durable_sends(&self) -> Option<marmot_session::PublicationProgressGuard> {
        let waiting_send = self.waiting_send.as_ref()?;
        Some(self.runtime.yield_relay_waits_to(waiting_send()))
    }

    pub(crate) async fn share_push_registration(
        &mut self,
    ) -> Result<notifications::PushRegistrationShareOutcome, AppError> {
        let _pass = self.give_way_to_durable_sends();
        self.share_push_registration_inner(None, false)
            .await
            .map(|(outcome, _)| outcome)
    }

    /// Whether this pass leaves a share or removal owed to `group_id_hex` to
    /// the group's outbox, which gets an earlier attempt out by itself: another
    /// copy would only pile up beside it (mdk#5101). Once the outbox is through,
    /// a later pass sends it afresh, for the epoch the group is in by then, and
    /// settles it. When the outbox cannot be read, it waits for that pass too.
    fn left_to_outbox(&self, group_id_hex: &str) -> bool {
        let Ok(group_id) = hex::decode(group_id_hex).map(GroupId::new) else {
            return false;
        };
        self.runtime
            .outbox_will_send_push_gossip(&group_id)
            .unwrap_or_else(|error| {
                push_warning(
                    "left_to_outbox",
                    &AppError::from(error),
                    "unsent push gossip read failed",
                );
                true
            })
    }

    /// Send the shares and removals owed. A command about to leave or delete
    /// `departing_group` waits for what that group is owed, so it goes out even
    /// beside a copy in the group's outbox; a leave skips its share.
    async fn share_push_registration_inner(
        &mut self,
        departing_group: Option<&str>,
        skip_its_share: bool,
    ) -> Result<(notifications::PushRegistrationShareOutcome, bool), AppError> {
        let skip_share_group = departing_group.filter(|_| skip_its_share);
        let account = self.app.account_home().account(&self.state.label)?;
        let settings = self.app.notification_settings(&account.label)?;
        let registration = self.app.stored_push_registration(&account.label)?;
        let pending_removals = self
            .app
            .pending_push_registration_removals(&account.label)?;
        if registration.is_none() && pending_removals.is_empty() {
            return Ok((
                notifications::PushRegistrationShareOutcome::from_counts(0, 0, 0, 0),
                false,
            ));
        }
        let pending_share_groups_before_removals: HashSet<String> = if !pending_removals.is_empty()
            && settings.native_push_enabled
            && let Some(registration) = &registration
        {
            self.app
                .pending_push_registration_shares(
                    &account.label,
                    &registration.registration.token_fingerprint,
                    registration.registration.updated_at_ms,
                )?
                .into_iter()
                .collect()
        } else {
            HashSet::new()
        };
        let mut cached_nostr_signer: Option<Arc<dyn transport_nostr_peeler::MarmotNostrSigner>> =
            None;
        let mut attempted_groups = HashSet::new();
        let mut completed_removals = vec![false; pending_removals.len()];

        for (removal_idx, (group_id_hex, retired_registration)) in
            pending_removals.iter().enumerate()
        {
            if self.runtime.relay_wait_yield_requested() {
                break;
            }
            let first_attempt = self.app.mark_push_registration_removal_attempted(
                &account.label,
                group_id_hex,
                retired_registration,
                self.wall_now_ms(),
            )?;
            if !first_attempt
                && departing_group != Some(group_id_hex.as_str())
                && self.left_to_outbox(group_id_hex)
            {
                continue;
            }
            attempted_groups.insert(group_id_hex.clone());
            // An older removal for the same platform and server whose newer
            // replacement share already completed is superseded; publishing it
            // would look up and retire the active token instead (mdk#4985).
            // Require strictly older `updated_at_ms` so departure and explicit
            // current-registration removals still publish.
            if settings.native_push_enabled
                && registration.as_ref().is_some_and(|current| {
                    current.registration.platform == retired_registration.platform
                        && current.registration.server_pubkey_hex
                            == retired_registration.server_pubkey_hex
                        && retired_registration.updated_at_ms < current.registration.updated_at_ms
                })
                && self.active_push_member(group_id_hex)
                && !pending_share_groups_before_removals.contains(group_id_hex)
            {
                let _ = self.app.complete_push_registration_removal(
                    &account.label,
                    group_id_hex,
                    retired_registration,
                )?;
                completed_removals[removal_idx] = true;
                continue;
            }
            let Ok(group_id_bytes) = hex::decode(group_id_hex) else {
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

            let own_v2_token = own_binding.as_ref().map_or(Ok(None), |own| {
                self.app
                    .active_group_push_tokens_v2(&account.label, group_id_hex)
                    .map(|tokens| {
                        tokens.into_iter().find_map(|stored| {
                            (own.holds_token(&stored)
                                && stored.record.platform == retired_registration.platform
                                && stored.record.server_pubkey_hex
                                    == retired_registration.server_pubkey_hex)
                                .then_some(stored.record.token_fingerprint)
                        })
                    })
            });
            let own_v1_token = if policy == PushGroupPolicy::Coexistence {
                self.app
                    .group_push_tokens(&account.label, group_id_hex)
                    .map(|tokens| {
                        tokens.into_iter().find_map(|t| {
                            (t.member_id_hex == account.account_id_hex
                                && t.leaf_index == ctx.own_leaf_index
                                && t.platform == retired_registration.platform
                                && t.server_pubkey_hex == retired_registration.server_pubkey_hex)
                                .then_some(t.token_fingerprint)
                        })
                    })
            } else {
                Ok(None)
            };
            if self.invitation_unanswered(group_id_hex) {
                match (&own_v2_token, &own_v1_token) {
                    // This registration never went to the group, so its
                    // removal would be the first the group hears of it.
                    (Ok(None), Ok(None)) => {
                        let _ = self.app.complete_push_registration_removal(
                            &account.label,
                            group_id_hex,
                            retired_registration,
                        )?;
                        completed_removals[removal_idx] = true;
                        continue;
                    }
                    // Unknown: publish nothing, and look again on the retry.
                    (Err(error), _) | (_, Err(error)) => {
                        push_warning(
                            "share_push_registration",
                            error,
                            "push token removal held because its token lookup failed",
                        );
                        continue;
                    }
                    // An earlier version shared it here: withdraw it.
                    (Ok(Some(_)), _) | (_, Ok(Some(_))) => {}
                }
            }
            let own_v2_token_fingerprint = own_v2_token.ok().flatten();
            let has_own_v2_token = own_v2_token_fingerprint.is_some();
            let own_v1_token_fingerprint = own_v1_token.ok().flatten();
            let has_own_v1_token = own_v1_token_fingerprint.is_some();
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
            let v2_removal_fingerprint =
                own_v2_token_fingerprint.map_or_else(fallback_removal_fingerprint, Ok);
            let retired_updated_at_ms =
                u64::try_from(retired_registration.updated_at_ms.max(0)).unwrap_or(0);
            let already_v2_tombstoned = own_binding.as_ref().is_some_and(|own| {
                let target_fp = v2_removal_fingerprint.as_deref().ok();
                self.app
                    .active_group_push_token_tombstones_v2(&account.label, group_id_hex)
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
                let Some(v2_removal_fp) = share_result(
                    v2_removal_fingerprint,
                    "push v2 removal fingerprint derivation failed",
                ) else {
                    continue;
                };
                let tombstone = self.sign_own_push_removal_v2(
                    &account.account_id_hex,
                    &group_id,
                    group_id_hex,
                    &ctx,
                    PushRemovalTarget {
                        platform: retired_registration.platform,
                        token_fingerprint: &v2_removal_fp,
                        server_pubkey_hex: &retired_registration.server_pubkey_hex,
                    },
                );
                let Some(tombstone) = share_result(tombstone, "push v2 removal preparation failed")
                else {
                    continue;
                };
                let content =
                    serde_json::to_string(&notifications::push_v2::PushTokenRemovalPayloadV2 {
                        v: notifications::push_v2::PUSH_VERSION_V2.to_owned(),
                        removals: vec![tombstone.removal.to_entry()],
                    });
                let Some(content) = share_result(
                    content.map_err(AppError::from),
                    "push v2 removal serialization failed",
                ) else {
                    continue;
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
                            group_id_hex,
                            &tombstone,
                        ) {
                            push_warning(
                                "share_push_registration",
                                &err,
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
                        push_warning(
                            "share_push_registration",
                            &err,
                            "push v2 removal gossip publish failed",
                        );
                    }
                }
            }

            let need_v1_removal = policy == PushGroupPolicy::Coexistence
                && (has_own_v1_token || (!has_own_v2_token && !has_server_kem));
            let mut v1_done = !need_v1_removal;
            if need_v1_removal {
                let fingerprint =
                    own_v1_token_fingerprint.map_or_else(fallback_removal_fingerprint, Ok);
                let Some(v1_removal_fp) = share_result(
                    fingerprint,
                    "push token removal fingerprint derivation failed",
                ) else {
                    continue;
                };
                let nostr_signer = self
                    .resolve_nostr_signer(&account, &mut cached_nostr_signer)?
                    .clone();
                let published = self
                    .publish_v1_push_removal(
                        &group_id,
                        group_id_hex,
                        &account.account_id_hex,
                        ctx.own_leaf_index,
                        PushRemovalTarget {
                            platform: retired_registration.platform,
                            token_fingerprint: &v1_removal_fp,
                            server_pubkey_hex: &retired_registration.server_pubkey_hex,
                        },
                        &nostr_signer,
                    )
                    .await;
                v1_done = share_result(published, "push token removal gossip publish failed")
                    .unwrap_or(false);
            }

            if v2_done && v1_done {
                let _ = self.app.complete_push_registration_removal(
                    &account.label,
                    group_id_hex,
                    retired_registration,
                )?;
                completed_removals[removal_idx] = true;
            }
        }

        let mut had_pending_share_groups = false;
        let mut completed_published_share = false;
        if settings.native_push_enabled
            && let Some(registration) = &registration
        {
            let pending_share_groups = self.app.pending_push_registration_shares(
                &account.label,
                &registration.registration.token_fingerprint,
                registration.registration.updated_at_ms,
            )?;
            had_pending_share_groups = !pending_share_groups.is_empty();
            let server_kem = self.app.push_server_kem_config(
                &account.label,
                &registration.registration.server_pubkey_hex,
            )?;
            'groups: for group_id_hex in &pending_share_groups {
                // Skip the departing group's pre-departure compensating share
                // while draining its removal, and unanswered invitations.
                if skip_share_group == Some(group_id_hex.as_str())
                    || self.invitation_unanswered(group_id_hex)
                {
                    continue;
                }
                if hex::decode(group_id_hex).ok().is_some_and(|bytes| {
                    self.runtime
                        .leave_in_progress(&GroupId::new(bytes))
                        .unwrap_or(false)
                }) {
                    // A durable LeaveRequest is already recorded in the engine
                    // (for example, after a crash before departure cleanup ran).
                    // Retire the stale share so push retry neither resurrects
                    // the token nor spins indefinitely while the leave is pending.
                    let _ = self.app.complete_push_registration_share(
                        &account.label,
                        group_id_hex,
                        &registration.registration.token_fingerprint,
                        registration.registration.updated_at_ms,
                    )?;
                    continue;
                }
                if self.runtime.relay_wait_yield_requested() {
                    break;
                }
                let first_attempt = self.app.mark_push_registration_share_attempted(
                    &account.label,
                    group_id_hex,
                    &registration.registration.token_fingerprint,
                    registration.registration.updated_at_ms,
                    self.wall_now_ms(),
                )?;
                if !first_attempt
                    && departing_group != Some(group_id_hex.as_str())
                    && self.left_to_outbox(group_id_hex)
                {
                    continue;
                }
                attempted_groups.insert(group_id_hex.clone());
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

                // A v2 preparation failure falls through: V2Only groups then fail
                // closed below, coexistence groups fall back to the v1 share.
                'v2: {
                    let Some(kem) = server_kem
                        .as_ref()
                        .filter(|_| ctx.own_leaf_instance_id.is_some())
                    else {
                        break 'v2;
                    };
                    let signed = self.sign_own_push_token_v2(
                        &account.account_id_hex,
                        &group_id,
                        group_id_hex,
                        &ctx,
                        registration,
                        kem,
                    );
                    let Some((stored_v2, server_key_id)) =
                        share_result(signed, "push v2 token preparation failed")
                    else {
                        break 'v2;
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
                    let Some(content) =
                        share_result(content, "push v2 token gossip serialization failed")
                    else {
                        break 'v2;
                    };
                    let sent = self
                        .send_push_update(&group_id, PushGossipVersion::V2, content)
                        .await;
                    let Some(None) = share_result(sent, "push v2 token gossip publish failed")
                    else {
                        continue 'groups;
                    };
                    let applied = self
                        .app
                        .apply_group_push_token_v2(&account.label, &stored_v2);
                    if share_result(applied, "push v2 token local projection failed").is_none() {
                        continue 'groups;
                    }
                    v2_published = true;
                }

                // Coexistence: publish v1 only if v2 could not be published OR
                // any canonical leaf lacks `0xf2e3`; otherwise retire own v1 record.
                if policy == PushGroupPolicy::V2Only {
                    if !v2_published {
                        tracing::debug!(
                            target: "marmot_app::notifications",
                            method = "share_push_registration",
                            "strict push v2-only group awaits authenticated server KEM / LeafNode[0x8013]"
                        );
                        continue;
                    }
                } else if !v2_published || !ctx.all_leaves_advertise_push_v2 {
                    let nostr_signer = self
                        .resolve_nostr_signer(&account, &mut cached_nostr_signer)?
                        .clone();
                    let owner_ts = self.next_own_v1_owner_ts(
                        group_id_hex,
                        &account.account_id_hex,
                        ctx.own_leaf_index,
                        registration.registration.platform,
                        &registration.registration.server_pubkey_hex,
                    );
                    let Some(owner_ts) =
                        share_result(owner_ts, "push token timestamp preparation failed")
                    else {
                        continue;
                    };
                    let payload_and_record = notifications::local_token_gossip_payload(
                        group_id_hex.clone(),
                        account.account_id_hex.clone(),
                        ctx.own_leaf_index,
                        registration,
                        owner_ts,
                        nostr_signer.as_ref(),
                    )
                    .await;
                    let Some((payload, record)) =
                        share_result(payload_and_record, "push token gossip preparation failed")
                    else {
                        continue;
                    };
                    // A published v2 share already recorded any announce owed.
                    if !v2_published
                        && !self.push_share_ready(&group_id, PushShareTarget::V1(&record))
                    {
                        continue;
                    }
                    let content = serde_json::to_string(&payload).map_err(AppError::from);
                    let Some(content) =
                        share_result(content, "push token gossip serialization failed")
                    else {
                        continue;
                    };
                    let sent = self
                        .send_push_update(&group_id, PushGossipVersion::V1, content)
                        .await;
                    let Some(None) = share_result(sent, "push token gossip publish failed") else {
                        continue;
                    };
                    let applied = self.app.apply_local_push_token(&account.label, &record);
                    if share_result(applied, "push token local projection failed").is_none() {
                        continue;
                    }
                } else {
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
                        let published = self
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
                            .await;
                        if !share_result(published, "push v1 retirement removal publish failed")
                            .unwrap_or(false)
                        {
                            continue;
                        }
                    }
                }

                // Clear any still-pending removals for this group on the same
                // platform and server before marking the share complete: a
                // crash between the two deletes leaves the share pending to
                // re-publish idempotently instead of leaving a stale removal
                // behind to retire the newly shared token (mdk#4985).
                for (removal_idx, (removal_group_id_hex, retired_registration)) in
                    pending_removals.iter().enumerate()
                {
                    if !completed_removals[removal_idx]
                        && removal_group_id_hex == group_id_hex
                        && retired_registration.platform == registration.registration.platform
                        && retired_registration.server_pubkey_hex
                            == registration.registration.server_pubkey_hex
                    {
                        let _ = self.app.complete_push_registration_removal(
                            &account.label,
                            removal_group_id_hex,
                            retired_registration,
                        )?;
                        completed_removals[removal_idx] = true;
                    }
                }

                let _ = self.app.complete_push_registration_share(
                    &account.label,
                    group_id_hex,
                    &registration.registration.token_fingerprint,
                    registration.registration.updated_at_ms,
                )?;
                completed_published_share = true;
            }
        }

        // Shares carry records only. An announce one of them owed goes out
        // through `send_push_announce`, the one path that builds announces.
        // Skip announces during a pre-departure removal drain so nothing extra
        // publishes to the departing group.
        if skip_share_group.is_none() && had_pending_share_groups {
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
            && completed_published_share
            && let Some(registration) = &registration
        {
            let _ = self.app.mark_push_registration_shared(
                &account.label,
                &registration.registration.token_fingerprint,
                registration.registration.updated_at_ms,
                self.wall_now_ms(),
            )?;
        }
        let remaining_removal_groups = self
            .app
            .pending_push_registration_removals(&account.label)?
            .into_iter()
            .map(|(group_id_hex, _)| group_id_hex);
        let pending_groups = remaining_share_groups
            .into_iter()
            .filter(|group_id_hex| skip_share_group != Some(group_id_hex.as_str()))
            .chain(remaining_removal_groups)
            .collect::<HashSet<_>>();
        let failed_groups = attempted_groups.intersection(&pending_groups).count();
        let succeeded_groups = attempted_groups.len().saturating_sub(failed_groups);
        Ok((
            notifications::PushRegistrationShareOutcome::from_counts(
                attempted_groups.len(),
                succeeded_groups,
                failed_groups,
                pending_groups.len(),
            ),
            completed_published_share,
        ))
    }

    /// Whether this client holds back its announces, snapshots, repair replies
    /// and share retries: its device is signing out, or it is a `Frozen`
    /// wake-collection pass (NSE), whose retries wait for an `Advance` runtime
    /// (mdk#2628 D67). What sends them and what schedules them both read this:
    /// work that is scheduled but not sent would be scheduled again after
    /// every turn (mdk#4857). A host's own push command still shares or
    /// removes its token.
    pub(crate) fn push_gossip_held(&self) -> bool {
        self.signing_out() || self.app.cursor_persistence() == crate::CursorPersistence::Frozen
    }

    pub(crate) async fn retry_pending_push_registration_shares_best_effort(&mut self) -> bool {
        if self.push_gossip_held() {
            return false;
        }
        let _pass = self.give_way_to_durable_sends();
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
                push_warning(
                    "retry_pending_push_registration_shares_best_effort",
                    &err,
                    "push token gossip retry failed",
                );
                true
            }
        }
    }

    pub(crate) fn has_pending_push_registration_work(&self) -> bool {
        if self.push_gossip_held() {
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
                push_warning(
                    "has_pending_push_registration_work",
                    &err,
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
        self.pending_own_add_push_snapshots
            .retain(|group_id, after_epoch| {
                match self.app.record_group_push_snapshot_owed(
                    &self.state.label,
                    &hex::encode(group_id.as_slice()),
                    *after_epoch,
                ) {
                    Ok(recorded) => {
                        self.push_registration_share_queued |= recorded;
                        false
                    }
                    Err(error) => {
                        push_warning(
                            "retry_pending_own_add_push_snapshots",
                            &error,
                            "push snapshot owed after a member add was not recorded",
                        );
                        true
                    }
                }
            });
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
                Err(error) => push_warning(
                    "retry_pending_member_add_push_shares",
                    &error,
                    "push token share after a member add was not queued",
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
            push_warning(
                "restore_push_snapshot_owed",
                &error,
                "owed push snapshot of an unmerged commit was not restored",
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
        if self.push_gossip_held() {
            return false;
        }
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
        if self.push_gossip_held() {
            return None;
        }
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
        if self.push_gossip_held() {
            return false;
        }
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
                push_warning(
                    "has_due_push_snapshot",
                    &error,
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
        // The user has not answered this group's invitation. A queued invite,
        // or one convergence superseded that waits for fresh KeyPackages, has
        // not added its members yet, and a disband or block can still be
        // undone.
        let waiting = self.invitation_unanswered(group_id_hex)
            || self.runtime.leave_in_progress(&group_id).unwrap_or(true)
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
                push_warning(
                    "send_owed_push_snapshots",
                    &error,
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
                    if self.runtime.relay_wait_yield_requested() {
                        return true;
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
                            push_warning(
                                "send_owed_push_snapshots",
                                &error,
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
                    push_warning(
                        "send_owed_push_snapshots",
                        &error,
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
        for intent in lists.intents(version) {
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
                        let has_verified_entries = match &action {
                            notifications::PushGossipAction::Upsert(records) => !records.is_empty(),
                            notifications::PushGossipAction::Remove(removals) => {
                                !removals.is_empty()
                            }
                        };
                        if sender_leaf != Some(ctx.own_leaf_index) && has_verified_entries {
                            self.clear_push_announce_retry_best_effort(&message.group_id);
                        }
                    }
                    Err(err) => {
                        push_warning(
                            "ingest_push_gossip_for_group",
                            &err,
                            "ignoring malformed v1 push token gossip",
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
                        push_warning(
                            "ingest_push_gossip_for_group",
                            &err,
                            "ignoring malformed v2 push token gossip",
                        );
                        return;
                    }
                };
                let now_ms = u64::try_from(self.wall_now_ms().max(0)).unwrap_or(0);
                let decode = |member: &str,
                              instance: &str,
                              server: &str,
                              fingerprint: &str,
                              owner_ts| {
                    if !notifications::push_v2::is_push_v2_owner_ts_within_future_skew(
                        owner_ts, now_ms,
                    ) {
                        return None;
                    }
                    Some((
                        notifications::push_v2::decode_lowercase_hex_32(member, "member_id")
                            .ok()?,
                        cgka_traits::app_components::LeafInstanceV1::from_hex(instance).ok()?,
                        notifications::push_v2::decode_lowercase_hex_32(server, "server_pubkey")
                            .ok()?,
                        notifications::fingerprint_bytes(fingerprint).ok()?,
                    ))
                };
                let mut verified_tokens = Vec::new();
                let mut verified_removals = Vec::new();
                match action {
                    notifications::push_v2::PushGossipActionV2::Upsert(records) => {
                        for record in records {
                            let Some((
                                member_id,
                                leaf_instance_id,
                                server_pubkey,
                                token_fingerprint,
                            )) = decode(
                                &record.member_id_hex,
                                &record.leaf_instance_id_hex,
                                &record.server_pubkey_hex,
                                &record.token_fingerprint,
                                record.owner_ts,
                            )
                            else {
                                continue;
                            };
                            let Ok(encrypted_arr) = record.encrypted_token.as_slice().try_into()
                            else {
                                continue;
                            };
                            let input = marmot_session::PushRecordV2VerificationInput {
                                member_id,
                                leaf_index: record.leaf_index,
                                leaf_instance_id,
                                platform: record.platform.platform_byte(),
                                server_pubkey,
                                token_fingerprint,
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
                                    push_warning(
                                        "ingest_push_gossip_for_group",
                                        &err,
                                        "push v2 token apply failed",
                                    );
                                }
                            }
                        }
                    }
                    notifications::push_v2::PushGossipActionV2::Remove(removals) => {
                        for removal in removals {
                            let Some((
                                member_id,
                                leaf_instance_id,
                                server_pubkey,
                                token_fingerprint,
                            )) = decode(
                                &removal.member_id_hex,
                                &removal.leaf_instance_id_hex,
                                &removal.server_pubkey_hex,
                                &removal.token_fingerprint,
                                removal.owner_ts,
                            )
                            else {
                                continue;
                            };
                            let input = marmot_session::PushRecordV2VerificationInput {
                                member_id,
                                leaf_index: removal.leaf_index,
                                leaf_instance_id,
                                platform: removal.platform.platform_byte(),
                                server_pubkey,
                                token_fingerprint,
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
                                    push_warning(
                                        "ingest_push_gossip_for_group",
                                        &err,
                                        "push v2 removal apply failed",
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
                    if sender_leaf != Some(ctx.own_leaf_index)
                        && (!verified_tokens.is_empty() || !verified_removals.is_empty())
                    {
                        self.clear_push_announce_retry_best_effort(&message.group_id);
                    }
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
    ) -> Result<Option<PendingPushRemovalCompensation>, AppError> {
        let group_id_hex = hex::encode(group_id.as_slice());
        let mut compensation = self
            .app
            .queue_pre_departure_push_registration_removal(&self.state.label, &group_id_hex)?
            .map(|(token_fingerprint, registration_updated_at_ms)| {
                PendingPushRemovalCompensation {
                    token_fingerprint,
                    registration_updated_at_ms,
                    drained_other_share: false,
                }
            });
        // Skip publishing the compensating share for the departing group while
        // draining its pre-departure removal so only the removal publishes
        // during the leave attempt. If the drain fails or the process crashes,
        // the compensating share is already durably committed in SQLite.
        let drained_other_share = self
            .drain_existing_push_registration_removals_for_group_inner(group_id, true)
            .await?;
        if let Some(comp) = compensation.as_mut() {
            comp.drained_other_share = drained_other_share;
        }
        Ok(compensation)
    }

    pub(crate) async fn drain_existing_push_registration_removals_for_group(
        &mut self,
        group_id: &GroupId,
    ) -> Result<(), AppError> {
        let _ = self
            .drain_existing_push_registration_removals_for_group_inner(group_id, false)
            .await?;
        Ok(())
    }

    fn has_pending_push_share_restoring_own_removal(
        &self,
        group_id: &GroupId,
        group_id_hex: &str,
    ) -> Result<bool, AppError> {
        if self.invitation_unanswered(group_id_hex)
            || self.runtime.leave_in_progress(group_id).unwrap_or(false)
        {
            return Ok(false);
        }
        let account = self.app.account_home().account(&self.state.label)?;
        if !self
            .app
            .notification_settings(&account.label)?
            .native_push_enabled
        {
            return Ok(false);
        }
        let Some(reg) = self.app.push_registration(&account.label)? else {
            return Ok(false);
        };
        if !self
            .app
            .pending_push_registration_shares(
                &account.label,
                &reg.token_fingerprint,
                reg.updated_at_ms,
            )?
            .iter()
            .any(|pending| pending == group_id_hex)
        {
            return Ok(false);
        }
        let updated_at_ms_u64 = u64::try_from(reg.updated_at_ms.max(0)).unwrap_or(0);
        let v2_tombstones: Vec<_> = self
            .app
            .active_group_push_token_tombstones_v2(&account.label, group_id_hex)?
            .into_iter()
            .filter(|tomb| {
                tomb.removal.member_id_hex == account.account_id_hex
                    && tomb.removal.platform == reg.platform
                    && tomb.removal.server_pubkey_hex == reg.server_pubkey_hex
                    && tomb.removal.owner_ts >= updated_at_ms_u64
            })
            .collect();
        let storage = self.app.account_storage(&account.label)?;
        let platform_byte = reg.platform.platform_byte();
        let v1_tombstones: Vec<_> = storage
            .app_storage()
            .group_push_token_tombstones(group_id_hex)?
            .into_iter()
            .filter(|tomb| {
                tomb.member_id_hex == account.account_id_hex
                    && tomb.platform == platform_byte
                    && tomb.server_pubkey_hex == reg.server_pubkey_hex
                    && tomb.owner_ts >= reg.updated_at_ms
            })
            .collect();
        if v2_tombstones.is_empty() && v1_tombstones.is_empty() {
            return Ok(false);
        }
        let ctx = match self.runtime.group_push_v2_context(group_id) {
            Ok(ctx) => ctx,
            Err(err) => {
                let app_err = AppError::from(err);
                if matches!(
                    app_err.as_engine_error(),
                    Some(cgka_traits::EngineError::UnknownGroup(_))
                ) {
                    return Ok(false);
                }
                return Err(app_err);
            }
        };
        let policy = self.push_group_policy(&ctx);
        if policy == PushGroupPolicy::V2Only
            && (ctx.own_leaf_instance_id.is_none()
                || self
                    .app
                    .push_server_kem_config(&account.label, &reg.server_pubkey_hex)?
                    .is_none())
        {
            return Ok(false);
        }
        let own_binding = PushV2LeafBinding::own(&account.account_id_hex, &ctx);
        let has_own_v2_tombstone = own_binding
            .as_ref()
            .is_some_and(|own| v2_tombstones.iter().any(|tomb| own.holds_tombstone(tomb)));
        let has_own_v1_tombstone = policy == PushGroupPolicy::Coexistence
            && v1_tombstones
                .iter()
                .any(|tomb| tomb.leaf_index == ctx.own_leaf_index);
        if !has_own_v2_tombstone && !has_own_v1_tombstone {
            return Ok(false);
        }
        let has_own_live_v2 = match own_binding.as_ref() {
            Some(own) => self
                .app
                .active_group_push_tokens_v2(&account.label, group_id_hex)?
                .iter()
                .any(|stored| {
                    own.holds_token(stored)
                        && stored.record.platform == reg.platform
                        && stored.record.server_pubkey_hex == reg.server_pubkey_hex
                }),
            None => false,
        };
        let has_own_live_v1 = if policy == PushGroupPolicy::Coexistence {
            self.app
                .group_push_tokens(&account.label, group_id_hex)?
                .iter()
                .any(|t| {
                    t.member_id_hex == account.account_id_hex
                        && t.leaf_index == ctx.own_leaf_index
                        && t.platform == reg.platform
                        && t.server_pubkey_hex == reg.server_pubkey_hex
                })
        } else {
            false
        };
        Ok(!has_own_live_v2 && !has_own_live_v1)
    }

    async fn drain_existing_push_registration_removals_for_group_inner(
        &mut self,
        group_id: &GroupId,
        skip_its_share: bool,
    ) -> Result<bool, AppError> {
        let group_id_hex = hex::encode(group_id.as_slice());
        let had_pending_removal = self
            .app
            .pending_push_registration_removals(&self.state.label)?
            .iter()
            .any(|(pending_group_id, _)| pending_group_id == &group_id_hex);
        let check_share = !skip_its_share;
        let had_restoring_share = check_share
            && self.has_pending_push_share_restoring_own_removal(group_id, &group_id_hex)?;
        if !had_pending_removal && !had_restoring_share {
            return Ok(false);
        }
        let (_, completed_published_share) = match self
            .share_push_registration_inner(Some(&group_id_hex), skip_its_share)
            .await
        {
            Ok(result) => result,
            Err(err) => {
                self.push_registration_share_queued = true;
                return Err(err);
            }
        };
        let remains_pending = self
            .app
            .pending_push_registration_removals(&self.state.label)?
            .iter()
            .any(|(pending_group_id, _)| pending_group_id == &group_id_hex);
        if remains_pending {
            self.push_registration_share_queued = true;
            return Err(AppError::Transport(
                cgka_traits::TransportAdapterError::Publish(
                    "push registration removal remains pending".to_owned(),
                ),
            ));
        }
        if check_share
            && self.has_pending_push_share_restoring_own_removal(group_id, &group_id_hex)?
        {
            self.push_registration_share_queued = true;
            return Err(AppError::Transport(
                cgka_traits::TransportAdapterError::Publish(
                    "push registration share remains pending".to_owned(),
                ),
            ));
        }
        Ok(completed_published_share)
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
        &mut self,
        group_id: &GroupId,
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
        self.publish_notification_trigger_snapshot_best_effort(
            group_id,
            snapshot,
            Vec::new(),
            false,
        )
        .await;
    }

    /// `sends` names the accepted sends this wake announces, each held with
    /// `hold_message_wake` until its attempt 1 has ended. `resumed` sends come
    /// from a retained fanout, not from a command that just answered.
    pub(crate) async fn publish_notification_trigger_best_effort(
        &mut self,
        group_id: &GroupId,
        _trigger: notifications::NotificationTrigger,
        sends: Vec<String>,
        resumed: bool,
    ) {
        let snapshot = match self.select_trigger_snapshot(group_id, None) {
            Ok(snapshot) => snapshot,
            Err(err) => {
                push_warning(
                    "publish_notification_trigger_best_effort",
                    &err,
                    "notification trigger publish failed",
                );
                self.release_message_wakes(group_id, &sends);
                return;
            }
        };
        self.publish_notification_trigger_snapshot_best_effort(group_id, snapshot, sends, resumed)
            .await;
    }

    /// Wake the devices `snapshot` names. A managed worker hands the wake to
    /// `PushTriggerRuns`, so no push relay holds its lane or its caller. A
    /// direct `AppClient` sends it here.
    async fn publish_notification_trigger_snapshot_best_effort(
        &mut self,
        group_id: &GroupId,
        snapshot: GroupPushTriggerSnapshot,
        sends: Vec<String>,
        resumed: bool,
    ) {
        if snapshot.is_empty() {
            self.release_message_wakes(group_id, &sends);
            return;
        }
        let publisher = self.trigger_publisher();
        if self.push_triggers.detached {
            let wake = PendingWake::new(group_id.clone(), publisher, snapshot, sends);
            let wake = if resumed { wake.resumed() } else { wake };
            self.push_triggers.queue_wake(wake);
            return;
        }
        let follow_up = publisher.publish_best_effort(snapshot).await;
        self.finish_trigger_follow_up(follow_up).await;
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

        let v1_tokens = if policy == PushGroupPolicy::Coexistence {
            let v2_covered: HashSet<_> = v2_tokens
                .iter()
                .map(|stored| {
                    let record = &stored.record;
                    (
                        &record.member_id_hex,
                        record.leaf_index,
                        record.platform,
                        &record.server_pubkey_hex,
                    )
                })
                .collect();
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
                            &token.member_id_hex,
                            token.leaf_index,
                            token.platform,
                            &token.server_pubkey_hex,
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

    /// Publish one already-signed ephemeral `kind:1059` gift wrap (push
    /// triggers or device pairing) without NIP-42 account authentication,
    /// enforcing the unlinked-account stop first (mdk#2628 D67).
    pub(crate) async fn publish_anonymous_gift_wrap(
        &self,
        endpoints: &[TransportEndpoint],
        event: &transport_nostr_peeler::NostrTransportEvent,
    ) -> Result<transport_nostr_adapter::NostrPublishOutcome, AppError> {
        if self.device_unlinked {
            return Err(account_unlinked(&self.state.label));
        }
        publish_anonymous_gift_wrap_on_adapter(&self.adapter, endpoints, event).await
    }

    pub(crate) fn trigger_publisher(&self) -> TriggerPublisher {
        TriggerPublisher {
            app: self.app.clone(),
            adapter: self.adapter.clone(),
            relay_plane: self.relay_plane.clone(),
            account_label: self.state.label.clone(),
            device_unlinked: self.device_unlinked,
            detached: self.push_triggers.detached,
        }
    }
}

impl TriggerPublisher {
    /// Send attempt 1 of each trigger and return the follow-up work it left.
    pub(crate) async fn publish_best_effort(
        &self,
        snapshot: GroupPushTriggerSnapshot,
    ) -> TriggerFollowUp {
        let mut follow_up = TriggerFollowUp::default();
        if let Err(err) = self
            .publish_notification_trigger_snapshot_with_follow_up(snapshot, Some(&mut follow_up))
            .await
        {
            push_warning(
                "publish_notification_trigger_snapshot_best_effort",
                &err,
                "notification trigger publish failed",
            );
        }
        follow_up
    }

    async fn publish_notification_trigger_snapshot_with_follow_up(
        &self,
        snapshot: GroupPushTriggerSnapshot,
        mut follow_up: Option<&mut TriggerFollowUp>,
    ) -> Result<(), AppError> {
        let v2 = if snapshot.v2_tokens.is_empty() {
            Ok(())
        } else {
            self.publish_notification_trigger_v2_tokens_with_follow_up(
                snapshot.v2_tokens,
                follow_up.as_deref_mut(),
            )
            .await
        };
        if snapshot.v1_tokens.is_empty() {
            return v2;
        }
        v2.and(
            self.publish_notification_trigger_tokens_with_follow_up(snapshot.v1_tokens, follow_up)
                .await,
        )
    }

    fn ensure_linked_for_anonymous_publish(&self) -> Result<(), AppError> {
        // Beside the worker, an unlink after the hand-off shows only in the
        // account's publish stop.
        let unlinked = self.device_unlinked
            || (self.detached
                && self.app.account_publishing_stopped(&hex::encode(
                    self.adapter.account_id().as_slice(),
                )));
        if unlinked {
            return Err(account_unlinked(&self.account_label));
        }
        Ok(())
    }

    #[cfg(test)]
    async fn publish_notification_trigger_v2_tokens(
        &self,
        tokens: Vec<notifications::StoredGroupPushTokenV2>,
    ) -> Result<(), AppError> {
        self.publish_notification_trigger_v2_tokens_with_follow_up(tokens, None)
            .await
    }

    async fn publish_notification_trigger_v2_tokens_with_follow_up(
        &self,
        tokens: Vec<notifications::StoredGroupPushTokenV2>,
        follow_up: Option<&mut TriggerFollowUp>,
    ) -> Result<(), AppError> {
        self.publish_triggers_by_server(
            tokens,
            PushGossipVersion::V2,
            notifications::token_records_by_server_v2,
            |stored| stored.record.relay_hint.as_deref(),
            |stored| stored.record.encrypted_token,
            follow_up,
        )
        .await
    }

    #[cfg(test)]
    pub(crate) async fn publish_notification_trigger_tokens(
        &self,
        tokens: Vec<notifications::GroupPushTokenRecord>,
    ) -> Result<(), AppError> {
        self.publish_notification_trigger_tokens_with_follow_up(tokens, None)
            .await
    }

    async fn publish_notification_trigger_tokens_with_follow_up(
        &self,
        tokens: Vec<notifications::GroupPushTokenRecord>,
        follow_up: Option<&mut TriggerFollowUp>,
    ) -> Result<(), AppError> {
        self.publish_triggers_by_server(
            tokens,
            PushGossipVersion::V1,
            notifications::token_records_by_server,
            |record| record.relay_hint.as_deref(),
            |record| record.encrypted_token,
            follow_up,
        )
        .await
    }

    async fn publish_triggers_by_server<T>(
        &self,
        tokens: Vec<T>,
        version: PushGossipVersion,
        group: impl FnOnce(Vec<T>, &str) -> std::collections::BTreeMap<String, Vec<T>>,
        relay_hint: impl Fn(&T) -> Option<&str>,
        encrypted_token: impl Fn(T) -> Vec<u8>,
        mut follow_up: Option<&mut TriggerFollowUp>,
    ) -> Result<(), AppError> {
        // An unlinked account wakes no one (mdk#2628 D67).
        self.ensure_linked_for_anonymous_publish()?;
        let account = self.app.account_home().account(&self.account_label)?;
        let started_at = tokio::time::Instant::now();
        let mut first_error = None;
        for (server_pubkey_hex, records) in group(tokens, &account.account_id_hex) {
            let record_relay_hints: Arc<[String]> =
                notifications::dedup_non_empty_relays_iter(records.iter().filter_map(&relay_hint))
                    .into();
            let resolved = resolve_notification_trigger_endpoints(
                &self.app,
                &self.relay_plane,
                &server_pubkey_hex,
                &record_relay_hints,
            )?;
            let mut lookup_active = false;
            if let Some(follow_up) = follow_up.as_deref_mut() {
                if let Some(lookup) = self.try_claim_push_server_relay_lookup(
                    &account.account_id_hex,
                    &server_pubkey_hex,
                    resolved.safe_hints,
                ) {
                    follow_up.push_lookup(lookup);
                    lookup_active = true;
                } else {
                    lookup_active = self
                        .app
                        .inner
                        .push_server_relay_lookups
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .is_in_flight(&server_pubkey_hex);
                }
            }
            let encrypted = records
                .into_iter()
                .map(&encrypted_token)
                .collect::<Vec<_>>();
            if resolved.endpoints.is_empty() {
                if lookup_active && let Some(follow_up) = follow_up.as_deref_mut() {
                    let err = self
                        .queue_trigger_chunks_for_discovery_retry(
                            &account.account_id_hex,
                            &server_pubkey_hex,
                            &record_relay_hints,
                            &encrypted,
                            version,
                            started_at,
                            follow_up,
                        )
                        .await;
                    if let Some(err) = err {
                        first_error.get_or_insert(err);
                    }
                }
                // No relay hint and no cached kind-10050 inbox list (and no
                // discovery lookup in flight): skip as the genuine last resort.
                continue;
            }
            let error = match version {
                PushGossipVersion::V1 => {
                    self.publish_trigger_chunks_for_server(
                        &account.account_id_hex,
                        &server_pubkey_hex,
                        &record_relay_hints,
                        &resolved.endpoints,
                        &resolved.server_inbox_endpoints,
                        notifications::padded_notification_trigger_chunks(&encrypted),
                        version,
                        started_at,
                        follow_up.as_deref_mut(),
                    )
                    .await
                }
                PushGossipVersion::V2 => {
                    self.publish_trigger_chunks_for_server(
                        &account.account_id_hex,
                        &server_pubkey_hex,
                        &record_relay_hints,
                        &resolved.endpoints,
                        &resolved.server_inbox_endpoints,
                        notifications::push_v2::padded_notification_trigger_chunks_v2(&encrypted),
                        version,
                        started_at,
                        follow_up.as_deref_mut(),
                    )
                    .await
                }
            };
            if let Some(err) = error {
                first_error.get_or_insert(err);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "builds trigger gift wraps for a server whose kind-10050 discovery lookup is in flight"
    )]
    async fn queue_trigger_chunks_for_discovery_retry(
        &self,
        account_id_hex: &str,
        server_pubkey_hex: &str,
        record_relay_hints: &Arc<[String]>,
        encrypted: &[Vec<u8>],
        version: PushGossipVersion,
        started_at: tokio::time::Instant,
        follow_up: &mut TriggerFollowUp,
    ) -> Option<AppError> {
        let chunks: Vec<Vec<Vec<u8>>> = match version {
            PushGossipVersion::V1 => {
                notifications::padded_notification_trigger_chunks(encrypted).collect()
            }
            PushGossipVersion::V2 => {
                notifications::push_v2::padded_notification_trigger_chunks_v2(encrypted).collect()
            }
        };
        let mut first_error = None;
        for chunk in chunks {
            let event = match version {
                PushGossipVersion::V1 => {
                    notifications::build_notification_gift_wrap(server_pubkey_hex, &chunk).await
                }
                PushGossipVersion::V2 => {
                    notifications::push_v2::build_notification_gift_wrap_v2(
                        server_pubkey_hex,
                        &chunk,
                    )
                    .await
                }
            };
            match event {
                Ok(event) => follow_up.push_retry(self.prepare_trigger_retry(
                    account_id_hex,
                    server_pubkey_hex,
                    Arc::clone(record_relay_hints),
                    event,
                    TriggerRetryMode::AwaitingServerDiscovery,
                    started_at,
                )),
                Err(err) => {
                    first_error.get_or_insert(err);
                }
            }
        }
        first_error
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "carries server target metadata and optional bounded retry collector without duplicating chunk publication"
    )]
    async fn publish_trigger_chunks_for_server(
        &self,
        account_id_hex: &str,
        server_pubkey_hex: &str,
        record_relay_hints: &Arc<[String]>,
        endpoints: &[TransportEndpoint],
        server_inbox_endpoints: &[TransportEndpoint],
        mut chunks: impl Iterator<Item = Vec<Vec<u8>>>,
        version: PushGossipVersion,
        started_at: tokio::time::Instant,
        mut follow_up: Option<&mut TriggerFollowUp>,
    ) -> Option<AppError> {
        let mut first_error = None;
        // On managed workers, hand any hint-only server-inbox confirmation off
        // to `PushTriggerRuns` so a stalled/unreachable cached inbox relay
        // never blocks sends or holds the serialized account worker lane.
        let detach_inbox_confirm = self.detached && follow_up.is_some();
        // Keep each event's relay race independent; SDK batch pre-connect
        // waits for every endpoint, including unreachable relay hints.
        let mut publishes = FuturesUnordered::new();
        loop {
            while publishes.len() < PUSH_PUBLISH_CONCURRENCY {
                let Some(chunk) = chunks.next() else { break };
                publishes.push(async move {
                    let event = match version {
                        PushGossipVersion::V1 => match notifications::build_notification_gift_wrap(
                            server_pubkey_hex,
                            &chunk,
                        )
                        .await
                        {
                            Ok(event) => event,
                            Err(err) => return Err((err, None)),
                        },
                        PushGossipVersion::V2 => {
                            match notifications::push_v2::build_notification_gift_wrap_v2(
                                server_pubkey_hex,
                                &chunk,
                            )
                            .await
                            {
                                Ok(event) => event,
                                Err(err) => return Err((err, None)),
                            }
                        }
                    };
                    let observation = self.app.inner.product_analytics.begin(
                        crate::ProductFamily::Notification,
                        "trigger",
                        crate::ProductUnit::Attempt,
                    );
                    let result = if let Err(err) = self.ensure_linked_for_anonymous_publish() {
                        Err(err)
                    } else if detach_inbox_confirm {
                        publish_anonymous_gift_wrap_on_adapter(&self.adapter, endpoints, &event)
                            .await
                    } else {
                        publish_trigger_gift_wrap_on_adapter(
                            &self.adapter,
                            endpoints,
                            server_inbox_endpoints,
                            &event,
                        )
                        .await
                    };
                    if let Some(observation) = observation {
                        observation.finish(if result.is_ok() {
                            "confirmed"
                        } else {
                            "failure"
                        });
                    }
                    match result {
                        Ok(outcome) => Ok((outcome, event)),
                        Err(err) => Err((err, Some(event))),
                    }
                });
            }
            let Some(result) = publishes.next().await else {
                break;
            };
            match result {
                Ok((outcome, event)) => {
                    if detach_inbox_confirm
                        && let Some(follow_up) = follow_up.as_deref_mut()
                        && !self.device_unlinked
                        && !self.app.account_publishing_stopped(account_id_hex)
                    {
                        let remaining_inboxes = remaining_server_inbox_endpoints_to_confirm(
                            &outcome,
                            server_inbox_endpoints,
                        );
                        if !remaining_inboxes.is_empty() {
                            follow_up.push_retry(self.prepare_trigger_retry(
                                account_id_hex,
                                server_pubkey_hex,
                                Arc::clone(record_relay_hints),
                                event,
                                TriggerRetryMode::ConfirmServerInbox { remaining_inboxes },
                                started_at,
                            ));
                        }
                    }
                }
                Err((err, event)) => {
                    if let (Some(follow_up), Some(event)) = (follow_up.as_deref_mut(), event)
                        && !self.device_unlinked
                        && !self.app.account_publishing_stopped(account_id_hex)
                        && let TriggerPublishFailureClass::Transient {
                            permanent_endpoints,
                        } = classify_trigger_publish_error(&err)
                    {
                        follow_up.push_retry(self.prepare_trigger_retry(
                            account_id_hex,
                            server_pubkey_hex,
                            Arc::clone(record_relay_hints),
                            event,
                            TriggerRetryMode::AfterTransientFailure {
                                permanently_failed_endpoints: permanent_endpoints,
                            },
                            started_at,
                        ));
                    }
                    first_error.get_or_insert(err);
                }
            }
        }
        first_error
    }
}

impl AppClient {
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
                let v1_needs_reconcile = has_current_v2
                    && self.push_group_policy(ctx) == PushGroupPolicy::Coexistence
                    && {
                        let v1_tokens = self.app.group_push_tokens(&account.label, group_id_hex)?;
                        if ctx.all_leaves_advertise_push_v2 {
                            v1_tokens.iter().any(|t| {
                                t.member_id_hex == account.account_id_hex
                                    && t.leaf_index == ctx.own_leaf_index
                                    && t.platform == reg.platform
                                    && t.server_pubkey_hex == reg.server_pubkey_hex
                            })
                        } else {
                            let normalized_reg_relay_hint =
                                notifications::normalized_relay_hint(reg.relay_hint.as_deref());
                            !v1_tokens.iter().any(|t| {
                                t.member_id_hex == account.account_id_hex
                                    && t.leaf_index == ctx.own_leaf_index
                                    && t.platform == reg.platform
                                    && t.server_pubkey_hex == reg.server_pubkey_hex
                                    && t.token_fingerprint == group_token_fingerprint
                                    && notifications::normalized_relay_hint(t.relay_hint.as_deref())
                                        == normalized_reg_relay_hint
                            })
                        }
                    };
                !has_current_v2 || v1_needs_reconcile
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
