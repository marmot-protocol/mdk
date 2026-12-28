//! What an account's database keeps about push: this device's registration with
//! its server's key, the shares and removals it owes, the tokens that each
//! chat's members published, and this device's part in each chat's gossip. The
//! calls check the account and convert between the app's types and storage's.
//! `client/push.rs` sends and receives the gossip.
use crate::conversions::{
    self, account_group_push_token_from_app, account_group_push_token_v2_from_app,
    account_push_registration_from_app, account_push_server_kem_config_from_app,
    account_push_token_tombstone_v2_from_app, group_push_token_from_account,
    notification_settings_from_account, pending_push_registration_removal_from_account,
    push_server_kem_config_from_account, stored_group_push_token_v2_from_account,
    stored_push_registration_from_account, stored_push_token_tombstone_v2_from_account,
};
use crate::{
    AppError, GroupPushDebugInfo, GroupPushTokenRecord, MarmotApp, PushPlatform, PushRegistration,
    PushServerKemConfig, ReceivedMessage, local_push_token_fingerprint, notifications,
    parse_provider_token,
};
use cgka_traits::MemberId;
use nostr_sdk::prelude::PublicKey;

impl MarmotApp {
    pub fn push_registration(
        &self,
        account_ref: &str,
    ) -> Result<Option<PushRegistration>, AppError> {
        Ok(self
            .stored_push_registration(account_ref)?
            .map(|stored| stored.registration))
    }

    pub(crate) fn stored_push_registration(
        &self,
        account_ref: &str,
    ) -> Result<Option<notifications::StoredPushRegistration>, AppError> {
        let (account, storage) = self.account_and_storage(account_ref)?;
        storage
            .push_registration(&account.label)?
            .map(stored_push_registration_from_account)
            .transpose()
    }

    fn prepare_push_registration(
        &self,
        account_ref: &str,
        platform: PushPlatform,
        raw_token: &str,
        server_pubkey_hex: &str,
        relay_hint: Option<String>,
    ) -> Result<(String, PushRegistration, Vec<u8>), AppError> {
        let account = self.ready_account(account_ref)?;
        let token_bytes = parse_provider_token(platform, raw_token)?;
        let server_pubkey = PublicKey::parse(server_pubkey_hex)
            .map_err(|_| AppError::InvalidPushServer("server pubkey must be valid".into()))?;
        let now = self.wall_now_ms();
        let registration = PushRegistration {
            account_ref: account.label.clone(),
            account_id_hex: account.account_id_hex.clone(),
            platform,
            token_fingerprint: local_push_token_fingerprint(
                &account.account_id_hex,
                platform,
                &token_bytes,
            )?,
            server_pubkey_hex: server_pubkey.to_hex(),
            relay_hint: relay_hint.and_then(|relay| {
                let relay = relay.trim().to_owned();
                (!relay.is_empty()).then_some(relay)
            }),
            created_at_ms: now,
            updated_at_ms: now,
            last_shared_at_ms: None,
        };
        Ok((account.label, registration, token_bytes))
    }

    pub fn upsert_push_registration(
        &self,
        account_ref: &str,
        platform: PushPlatform,
        raw_token: &str,
        server_pubkey_hex: &str,
        relay_hint: Option<String>,
    ) -> Result<PushRegistration, AppError> {
        let (label, registration, token_bytes) = self.prepare_push_registration(
            account_ref,
            platform,
            raw_token,
            server_pubkey_hex,
            relay_hint,
        )?;
        let stored = self
            .account_storage(&label)?
            .app_storage()
            .upsert_push_registration(
                account_push_registration_from_app(registration),
                token_bytes,
            )?;
        Ok(stored_push_registration_from_account(stored)?.registration)
    }

    pub fn upsert_push_registration_v2(
        &self,
        account_ref: &str,
        platform: PushPlatform,
        raw_token: &str,
        server_pubkey_hex: &str,
        server_kem_pk: Option<&[u8]>,
        relay_hint: Option<String>,
    ) -> Result<PushRegistration, AppError> {
        let (label, registration, token_bytes) = self.prepare_push_registration(
            account_ref,
            platform,
            raw_token,
            server_pubkey_hex,
            relay_hint,
        )?;
        let kem_config = match server_kem_pk {
            Some(pk) => {
                let (normalized_server, key_id) =
                    notifications::push_v2::validate_server_kem_public_key(
                        &registration.server_pubkey_hex,
                        pk,
                    )?;
                Some(storage_sqlite::AccountPushServerKemConfig {
                    server_pubkey_hex: normalized_server,
                    server_kem_pk: pk.to_vec(),
                    server_key_id_hex: hex::encode(key_id),
                    updated_at_ms: registration.updated_at_ms,
                })
            }
            None => None,
        };
        let stored = self
            .account_storage(&label)?
            .app_storage()
            .upsert_push_registration_with_kem(
                account_push_registration_from_app(registration),
                token_bytes,
                kem_config.as_ref(),
            )?;
        Ok(stored_push_registration_from_account(stored)?.registration)
    }

    /// The `marmot-push-v2` key this account encrypts its token to for
    /// `server_pubkey_hex`: the one the host pinned, else the deployment's
    /// ([`crate::MarmotDeployment::push_server_kems`]).
    pub fn push_server_kem_config(
        &self,
        account_ref: &str,
        server_pubkey_hex: &str,
    ) -> Result<Option<PushServerKemConfig>, AppError> {
        let account = self.ready_account(account_ref)?;
        let normalized = PublicKey::parse(server_pubkey_hex)
            .map_err(|_| AppError::InvalidPushServer("server pubkey must be valid".into()))?
            .to_hex();
        let pinned = self
            .account_storage(&account.label)?
            .app_storage()
            .push_server_kem_config(&normalized)?;
        Ok(match pinned {
            Some(pinned) => Some(push_server_kem_config_from_account(pinned)),
            None => self.inner.config.deployment.push_server_kem(&normalized),
        })
    }

    pub fn set_push_server_kem_public_key(
        &self,
        account_ref: &str,
        server_pubkey_hex: &str,
        server_kem_pk: &[u8],
    ) -> Result<PushServerKemConfig, AppError> {
        let account = self.ready_account(account_ref)?;
        let (normalized_server, key_id) = notifications::push_v2::validate_server_kem_public_key(
            server_pubkey_hex,
            server_kem_pk,
        )?;
        let config = PushServerKemConfig {
            server_pubkey_hex: normalized_server,
            server_kem_pk: server_kem_pk.to_vec(),
            server_key_id_hex: hex::encode(key_id),
            updated_at_ms: self.wall_now_ms(),
        };
        let (stored, _changed) = self
            .account_storage(&account.label)?
            .app_storage()
            .upsert_push_server_kem_config(&account_push_server_kem_config_from_app(&config))?;
        Ok(push_server_kem_config_from_account(stored))
    }

    pub fn clear_push_registration(&self, account_ref: &str) -> Result<(), AppError> {
        let (account, storage) = self.account_and_storage(account_ref)?;
        storage.clear_push_registration(&account.label)?;
        Ok(())
    }

    pub(crate) fn mark_push_registration_shared(
        &self,
        account_ref: &str,
        token_fingerprint: &str,
        registration_updated_at_ms: i64,
        shared_at_ms: i64,
    ) -> Result<bool, AppError> {
        let (account, storage) = self.account_and_storage(account_ref)?;
        Ok(storage.mark_push_registration_shared(
            &account.label,
            token_fingerprint,
            registration_updated_at_ms,
            shared_at_ms,
        )?)
    }

    pub(crate) fn pending_push_registration_shares(
        &self,
        account_ref: &str,
        token_fingerprint: &str,
        registration_updated_at_ms: i64,
    ) -> Result<Vec<String>, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .pending_push_registration_shares(token_fingerprint, registration_updated_at_ms)?)
    }

    pub(crate) fn mark_push_registration_share_attempted(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        token_fingerprint: &str,
        registration_updated_at_ms: i64,
        attempted_at_ms: i64,
    ) -> Result<bool, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .mark_push_registration_share_attempted(
                group_id_hex,
                token_fingerprint,
                registration_updated_at_ms,
                attempted_at_ms,
            )?)
    }

    pub(crate) fn complete_push_registration_share(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        token_fingerprint: &str,
        registration_updated_at_ms: i64,
    ) -> Result<bool, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .complete_push_registration_share(
                group_id_hex,
                token_fingerprint,
                registration_updated_at_ms,
            )?)
    }

    pub(crate) fn queue_push_registration_removals(
        &self,
        account_ref: &str,
        registration: PushRegistration,
    ) -> Result<usize, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .queue_push_registration_removals(
                &account_push_registration_from_app(registration),
                self.wall_now_ms(),
            )?)
    }

    pub(crate) fn queue_push_registration_removal_for_group(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        registration: &PushRegistration,
    ) -> Result<(), AppError> {
        self.app_storage_for(account_ref)?
            .queue_push_registration_removal_for_group(
                group_id_hex,
                &account_push_registration_from_app(registration.clone()),
                self.wall_now_ms(),
            )?;
        Ok(())
    }

    pub(crate) fn queue_pre_departure_push_registration_removal(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<Option<(String, i64)>, AppError> {
        let (account, storage) = self.account_and_storage(account_ref)?;
        Ok(storage
            .queue_pre_departure_push_registration_removal(
                &account.label,
                group_id_hex,
                self.wall_now_ms(),
            )?
            .and_then(|(registration, compensation_queued)| {
                compensation_queued
                    .then_some((registration.token_fingerprint, registration.updated_at_ms))
            }))
    }

    /// Queue the current registration for one joined group again; see
    /// `queue_current_push_registration_share_for_group` in storage.
    pub(crate) fn queue_current_push_registration_share_for_group(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<bool, AppError> {
        let (account, storage) = self.account_and_storage(account_ref)?;
        Ok(storage.queue_current_push_registration_share_for_group(
            &account.label,
            group_id_hex,
            self.wall_now_ms(),
        )?)
    }

    pub(crate) fn has_pending_push_registration_work(
        &self,
        account_ref: &str,
    ) -> Result<bool, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .has_pending_push_registration_work()?)
    }

    pub(crate) fn pending_push_registration_removals(
        &self,
        account_ref: &str,
    ) -> Result<Vec<(String, PushRegistration)>, AppError> {
        self.app_storage_for(account_ref)?
            .pending_push_registration_removals()?
            .into_iter()
            .map(pending_push_registration_removal_from_account)
            .collect()
    }

    pub(crate) fn mark_push_registration_removal_attempted(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        registration: &PushRegistration,
        attempted_at_ms: i64,
    ) -> Result<bool, AppError> {
        let account = self.ready_account(account_ref)?;
        let pending = storage_sqlite::AccountPendingPushRegistrationRemoval {
            group_id_hex: group_id_hex.to_owned(),
            registration: account_push_registration_from_app(registration.clone()),
            last_attempted_at_ms: None,
        };
        Ok(self
            .account_storage(&account.label)?
            .app_storage()
            .mark_push_registration_removal_attempted(&pending, attempted_at_ms)?)
    }

    pub(crate) fn complete_push_registration_removal(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        registration: &PushRegistration,
    ) -> Result<bool, AppError> {
        let account = self.ready_account(account_ref)?;
        let pending = storage_sqlite::AccountPendingPushRegistrationRemoval {
            group_id_hex: group_id_hex.to_owned(),
            registration: account_push_registration_from_app(registration.clone()),
            last_attempted_at_ms: None,
        };
        Ok(self
            .account_storage(&account.label)?
            .app_storage()
            .complete_push_registration_removal(&pending)?)
    }

    #[cfg(test)]
    pub(crate) fn upsert_group_push_token(
        &self,
        account_ref: &str,
        token: &GroupPushTokenRecord,
    ) -> Result<(), AppError> {
        self.app_storage_for(account_ref)?
            .upsert_group_push_token(&account_group_push_token_from_app(token))?;
        Ok(())
    }

    pub(crate) fn apply_local_push_token(
        &self,
        account_ref: &str,
        token: &GroupPushTokenRecord,
    ) -> Result<(), AppError> {
        self.app_storage_for(account_ref)?
            .apply_group_push_token(&account_group_push_token_from_app(token))?;
        Ok(())
    }

    pub(crate) fn group_push_tokens(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<Vec<GroupPushTokenRecord>, AppError> {
        Ok(self
            .stored_group_push_tokens(account_ref, group_id_hex)?
            .into_iter()
            .map(|stored| stored.record)
            .collect())
    }

    /// Every token record stored for `group_id_hex`, each with its checked
    /// stored digest.
    pub(crate) fn stored_group_push_tokens(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<Vec<notifications::StoredGroupPushToken>, AppError> {
        self.app_storage_for(account_ref)?
            .group_push_tokens(group_id_hex)?
            .into_iter()
            .map(group_push_token_from_account)
            .collect()
    }

    /// Every tombstone stored for `group_id_hex`. Only those that kept their
    /// owner-signed removal may be relayed.
    pub(crate) fn group_push_token_tombstones(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<Vec<notifications::StoredPushTokenTombstone>, AppError> {
        self.app_storage_for(account_ref)?
            .group_push_token_tombstones(group_id_hex)?
            .into_iter()
            .map(conversions::push_token_tombstone_from_account)
            .collect()
    }

    /// The epoch after which this device owes `group_id_hex` a push snapshot,
    /// if it owes one.
    pub(crate) fn group_push_snapshot_owed(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<Option<u64>, AppError> {
        Ok(self
            .group_push_gossip_state(account_ref, group_id_hex)?
            .and_then(|state| state.snapshot_owed_after_epoch))
    }

    /// Every group this device owes a push snapshot, with the epoch its merged
    /// epoch must pass first.
    pub(crate) fn owed_group_push_snapshots(
        &self,
        account_ref: &str,
    ) -> Result<Vec<(String, u64)>, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .owed_group_push_snapshots()?
            .into_iter()
            .filter_map(|state| {
                state
                    .snapshot_owed_after_epoch
                    .map(|after_epoch| (state.group_id_hex, after_epoch))
            })
            .collect())
    }

    /// Record that this device owes `group_id_hex` a push snapshot once its
    /// merged epoch passes `after_epoch`. The later of two owed epochs wins.
    /// Returns false unless this device is a member of the projected group.
    pub(crate) fn record_group_push_snapshot_owed(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        after_epoch: u64,
    ) -> Result<bool, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .record_group_push_snapshot_owed(group_id_hex, after_epoch)?)
    }

    /// This device's push gossip state in `group_id_hex`, if it has any.
    pub(crate) fn group_push_gossip_state(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<Option<storage_sqlite::AccountGroupPushGossipState>, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .group_push_gossip_state(group_id_hex)?)
    }

    /// Every group where this device owes an announce besides the one that
    /// ends its join window.
    pub(crate) fn owed_group_push_announce_states(
        &self,
        account_ref: &str,
    ) -> Result<Vec<storage_sqlite::AccountGroupPushGossipState>, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .owed_group_push_announce_states()?)
    }

    /// Record that this device owes `group_id_hex` an announce as of
    /// `owed_at_ms`. Returns the value stored, or `None` unless this device
    /// is a member of the projected group.
    pub(crate) fn record_group_push_announce_owed(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        owed_at_ms: i64,
    ) -> Result<Option<i64>, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .record_group_push_announce_owed(group_id_hex, owed_at_ms)?)
    }

    /// Every group where this device has a push join window open, or one that
    /// ended without its announce yet.
    pub(crate) fn joining_group_push_gossip_states(
        &self,
        account_ref: &str,
    ) -> Result<Vec<storage_sqlite::AccountGroupPushGossipState>, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .joining_group_push_gossip_states()?)
    }

    /// Record when this device's join to `group_id_hex` completed. Returns
    /// false unless this device is a member of the projected group.
    pub(crate) fn record_group_push_gossip_join(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        joined_at_ms: i64,
    ) -> Result<bool, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .record_group_push_gossip_join(group_id_hex, joined_at_ms)?)
    }

    /// Count `counted_ms`, time during which this device could fetch, toward
    /// every push join window whose join has completed.
    pub(crate) fn count_push_join_window_time(
        &self,
        account_ref: &str,
        counted_ms: i64,
    ) -> Result<usize, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .count_push_join_window_time(counted_ms)?)
    }

    /// Count per-group fetch time toward each specified group whose join window
    /// is open and join-completed.
    pub(crate) fn count_push_join_window_time_for_groups(
        &self,
        account_ref: &str,
        updates: &[(&str, i64)],
    ) -> Result<usize, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .count_push_join_window_time_for_groups(updates)?)
    }

    /// Groups with an unresponded-announce retry scheduled at or before
    /// `now_ms`.
    pub(crate) fn due_group_push_announce_retry_states(
        &self,
        account_ref: &str,
        now_ms: i64,
    ) -> Result<Vec<storage_sqlite::AccountGroupPushGossipState>, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .due_group_push_announce_retry_states(now_ms)?)
    }

    /// Persist the randomized join-window jitter draw for the current join
    /// window so restarts preserve the same effective window end.
    pub(crate) fn record_group_push_join_window_jitter_draw(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        joining_since_ms: i64,
        draw: u64,
    ) -> Result<bool, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .record_group_push_join_window_jitter_draw(group_id_hex, joining_since_ms, draw)?)
    }

    /// Record that this device published, at `announced_at_ms`, an announce
    /// in `group_id_hex` built while the owed announce stood at
    /// `settles_owed`, settling it if it still does. Returns false unless
    /// this device is a member of the projected group.
    #[cfg(test)]
    pub(crate) fn record_group_push_gossip_announce(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        announced_at_ms: i64,
        settles_owed: Option<i64>,
    ) -> Result<bool, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .record_group_push_gossip_announce(group_id_hex, announced_at_ms, settles_owed)?)
    }

    /// Record a published push announce and atomically update its bounded
    /// unresponded-announce retry plan.
    pub(crate) fn record_group_push_gossip_announce_with_retry(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        announced_at_ms: i64,
        settles_owed: Option<i64>,
        retry_plan: storage_sqlite::PushAnnounceRetryPlan,
    ) -> Result<bool, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .record_group_push_gossip_announce_with_retry(
                group_id_hex,
                announced_at_ms,
                settles_owed,
                retry_plan,
            )?)
    }

    /// Cancel any scheduled unresponded-announce retry for `group_id_hex`.
    pub(crate) fn clear_group_push_announce_retry(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<bool, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .clear_group_push_announce_retry(group_id_hex)?)
    }

    /// Persist a pending push repair ask for a ranked responder.
    pub(crate) fn upsert_push_repair_ask(
        &self,
        account_ref: &str,
        ask: &storage_sqlite::StoredPushRepairAsk,
    ) -> Result<bool, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .upsert_push_repair_ask(ask)?)
    }

    /// Persist updated cover entries for a pending push repair ask.
    pub(crate) fn update_push_repair_ask_cover(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        announcer_leaf: u32,
        version: u8,
        covered_json: &str,
    ) -> Result<bool, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .update_push_repair_ask_cover(group_id_hex, announcer_leaf, version, covered_json)?)
    }

    /// Persist the reply decision (`due_at_ms` + `lacking_json`) for a pending
    /// push repair ask.
    pub(crate) fn update_push_repair_ask_decision(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        announcer_leaf: u32,
        version: u8,
        due_at_ms: i64,
        lacking_json: &str,
    ) -> Result<bool, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .update_push_repair_ask_decision(
                group_id_hex,
                announcer_leaf,
                version,
                due_at_ms,
                lacking_json,
            )?)
    }

    /// Delete a pending push repair ask.
    pub(crate) fn delete_push_repair_ask(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        announcer_leaf: u32,
        version: u8,
    ) -> Result<bool, AppError> {
        Ok(self.app_storage_for(account_ref)?.delete_push_repair_ask(
            group_id_hex,
            announcer_leaf,
            version,
        )?)
    }

    /// Atomically enforce membership + 24 h rate limit and persist the pre-send
    /// claim for one repair reply step.
    #[expect(
        clippy::too_many_arguments,
        reason = "forwards the atomic pre-send claim parameters to SQLite storage"
    )]
    pub(crate) fn claim_push_repair_send_step(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        announcer_leaf: u32,
        version: u8,
        claim_at_ms: i64,
        rate_limit_cutoff_ms: i64,
        existing_claim_at_ms: Option<i64>,
        remaining_ask: Option<&storage_sqlite::StoredPushRepairAsk>,
    ) -> Result<storage_sqlite::PushRepairClaimOutcome, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .claim_push_repair_send_step(
                group_id_hex,
                announcer_leaf,
                version,
                claim_at_ms,
                rate_limit_cutoff_ms,
                existing_claim_at_ms,
                remaining_ask,
            )?)
    }

    /// Compensate a pre-send [`Self::claim_push_repair_send_step`] claim when
    /// the claimed intent is confirmed not to have been published or accepted.
    pub(crate) fn restore_push_repair_after_send_failure(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        announcer_leaf: u32,
        version: u8,
        restore_ask: Option<&storage_sqlite::StoredPushRepairAsk>,
        restore_reply: Option<Option<i64>>,
    ) -> Result<(), AppError> {
        self.app_storage_for(account_ref)?
            .restore_push_repair_after_send_failure(
                group_id_hex,
                announcer_leaf,
                version,
                restore_ask,
                restore_reply,
            )?;
        Ok(())
    }

    /// Delete persisted repair asks and rate-limit records for departed leaves.
    pub(crate) fn delete_push_repair_state_for_leaves(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        leaves: &[u32],
    ) -> Result<(), AppError> {
        self.app_storage_for(account_ref)?
            .delete_push_repair_state_for_leaves(group_id_hex, leaves)?;
        Ok(())
    }

    /// Prune expired push repair rate-limit entries older than `cutoff_ms`.
    pub(crate) fn prune_push_repair_replies_before(
        &self,
        account_ref: &str,
        cutoff_ms: i64,
    ) -> Result<usize, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .prune_push_repair_replies_before(cutoff_ms)?)
    }

    #[cfg(all(test, feature = "test-policy-overrides"))]
    pub(crate) fn clear_all_push_repair_state(&self, account_ref: &str) -> Result<(), AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .clear_all_push_repair_state()?)
    }

    #[cfg(all(test, feature = "test-policy-overrides"))]
    pub(crate) fn age_push_repair_replies_by(
        &self,
        account_ref: &str,
        delta_ms: i64,
    ) -> Result<(), AppError> {
        self.app_storage_for(account_ref)?
            .age_push_repair_replies_by(delta_ms)?;
        Ok(())
    }

    /// Replace the owed snapshot epoch of `group_id_hex` with `replacement`
    /// (`None` settles it) while it is still `expected`.
    pub(crate) fn replace_group_push_snapshot_owed(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        expected: u64,
        replacement: Option<u64>,
    ) -> Result<bool, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .replace_group_push_snapshot_owed(group_id_hex, expected, replacement)?)
    }

    /// Ingest inbound push-token gossip (kinds 447/448/449) into
    /// `group_push_tokens`. `active_leaves` is the carrying group's current
    /// authenticated account/device roster. Owners are verified by
    /// [`notifications::verify_push_gossip_for_profile`]; token upserts must also
    /// name a live device leaf before the spec's
    /// `(owner_ts, record_digest)` ordering primitive and tombstones (enforced by
    /// the storage `apply_*` calls) decide what mutates state. Because authority
    /// comes from each record's `owner_sig`, a kind 448 may carry — and apply —
    /// records owned by members other than `message.sender`. Returns the
    /// entries that passed owner authentication and name a current member.
    pub(crate) fn ingest_push_gossip_message(
        &self,
        account_ref: &str,
        message: &ReceivedMessage,
        active_leaves: &[cgka_traits::engine::GroupMemberLeaf],
        profile: cgka_traits::group::ProtocolProfile,
    ) -> Result<notifications::PushGossipAction, AppError> {
        let account = self.ready_account(account_ref)?;
        let group_id_hex = hex::encode(message.group_id.as_slice());
        let storage = self.account_storage(&account.label)?.app_storage();
        let action =
            notifications::parse_push_gossip(message.kind, &group_id_hex, &message.plaintext)?;
        let active_leaves = active_leaves
            .iter()
            .map(|leaf| (hex::encode(leaf.member.as_slice()), leaf.leaf_index))
            .collect::<std::collections::HashSet<_>>();
        let active_member_ids = active_leaves
            .iter()
            .map(|(member, _)| member.clone())
            .collect::<Vec<_>>();
        let action = notifications::verify_push_gossip_for_profile(
            action,
            &group_id_hex,
            &active_member_ids,
            profile,
        );
        match &action {
            notifications::PushGossipAction::Upsert(records) => {
                for record in records {
                    // A valid account signature does not make a departed
                    // sibling leaf eligible for a notification destination.
                    if active_leaves.contains(&(record.member_id_hex.clone(), record.leaf_index)) {
                        storage
                            .apply_group_push_token(&account_group_push_token_from_app(record))?;
                    }
                }
            }
            notifications::PushGossipAction::Remove(removals) => {
                for removal in removals {
                    storage.apply_group_push_token_tombstone(
                        &conversions::account_push_token_tombstone_from_removal(
                            &group_id_hex,
                            removal,
                            self.wall_now_ms(),
                        )?,
                    )?;
                }
            }
        }
        Ok(action)
    }

    /// Apply immutable engine leaf-departure facts through the account-scoped storage boundary.
    pub(crate) fn remove_group_push_tokens_for_leaves(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        leaves: &[cgka_traits::engine::GroupMemberLeaf],
        departed_members: &[MemberId],
    ) -> Result<(), AppError> {
        let account = self.ready_account(account_ref)?;
        let leaves = leaves
            .iter()
            .map(|leaf| (hex::encode(leaf.member.as_slice()), leaf.leaf_index))
            .collect::<Vec<_>>();
        let departed_members = departed_members
            .iter()
            .map(|member| hex::encode(member.as_slice()))
            .collect::<Vec<_>>();
        self.account_storage(&account.label)?
            .app_storage()
            .remove_group_push_tokens_for_leaves(group_id_hex, &leaves, &departed_members)?;
        Ok(())
    }

    /// Apply our own owner-signed removal locally: tombstone the record key with
    /// the removal's `(owner_ts, record_digest)` stamp so a later stale kind 448
    /// relaying our pre-removal record cannot resurrect it.
    pub(crate) fn apply_local_push_removal(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        removal: &notifications::PushTokenRemovalRecord,
    ) -> Result<(), AppError> {
        let account = self.ready_account(account_ref)?;
        let tombstone = conversions::account_push_token_tombstone_from_removal(
            group_id_hex,
            removal,
            self.wall_now_ms(),
        )?;
        self.account_storage(&account.label)?
            .app_storage()
            .apply_group_push_token_tombstone(&tombstone)?;
        Ok(())
    }

    pub(crate) fn active_group_push_tokens_v2(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<Vec<notifications::StoredGroupPushTokenV2>, AppError> {
        self.app_storage_for(account_ref)?
            .active_group_push_tokens_v2(group_id_hex)?
            .into_iter()
            .map(stored_group_push_token_v2_from_account)
            .collect()
    }

    pub(crate) fn active_group_push_token_tombstones_v2(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<Vec<notifications::StoredPushTokenTombstoneV2>, AppError> {
        self.app_storage_for(account_ref)?
            .active_group_push_token_tombstones_v2(group_id_hex)?
            .into_iter()
            .map(stored_push_token_tombstone_v2_from_account)
            .collect()
    }

    pub(crate) fn apply_group_push_token_v2(
        &self,
        account_ref: &str,
        token: &notifications::StoredGroupPushTokenV2,
    ) -> Result<bool, AppError> {
        let account = self.ready_account(account_ref)?;
        let row = account_group_push_token_v2_from_app(token, self.wall_now_ms());
        Ok(self
            .account_storage(&account.label)?
            .app_storage()
            .apply_group_push_token_v2(&row)?)
    }

    pub(crate) fn apply_group_push_token_v2_tombstone(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        tombstone: &notifications::StoredPushTokenTombstoneV2,
    ) -> Result<bool, AppError> {
        let account = self.ready_account(account_ref)?;
        let row =
            account_push_token_tombstone_v2_from_app(group_id_hex, tombstone, self.wall_now_ms());
        Ok(self
            .account_storage(&account.label)?
            .app_storage()
            .apply_group_push_token_v2_tombstone(&row)?)
    }

    pub(crate) fn max_own_push_v2_owner_ts(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        binding: &storage_sqlite::AccountPushLeafBindingV2,
        platform: PushPlatform,
        server_pubkey_hex: &str,
    ) -> Result<Option<u64>, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .max_own_push_v2_owner_ts(
                group_id_hex,
                binding,
                platform.platform_byte(),
                server_pubkey_hex,
            )?)
    }

    pub(crate) fn reconcile_group_push_v2_leaves(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        active_bindings: &[storage_sqlite::AccountPushLeafBindingV2],
        current_epoch: u64,
        max_rewind_commits: u64,
    ) -> Result<storage_sqlite::PushV2ReconcileOutcome, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .reconcile_group_push_v2_leaves(
                group_id_hex,
                active_bindings,
                current_epoch,
                max_rewind_commits,
            )?)
    }

    /// Reconcile hydrated canonical device leaves through account-scoped storage.
    pub(crate) fn reconcile_group_push_token_leaves(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        leaves: &[cgka_traits::engine::GroupMemberLeaf],
    ) -> Result<usize, AppError> {
        let account = self.ready_account(account_ref)?;
        let leaves = leaves
            .iter()
            .map(|leaf| (hex::encode(leaf.member.as_slice()), leaf.leaf_index))
            .collect::<Vec<_>>();
        Ok(self
            .account_storage(&account.label)?
            .app_storage()
            .reconcile_group_push_token_leaves(group_id_hex, &leaves)?)
    }

    pub(crate) fn remove_stale_group_push_tokens(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        active_members: &[String],
    ) -> Result<usize, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .remove_stale_group_push_tokens(group_id_hex, active_members)?)
    }

    /// `member_leaves` is the group's canonical device roster and
    /// `local_leaf_index` this device's own leaf, both read from the live
    /// session (mdk#2622).
    pub(crate) fn group_push_debug_info(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        member_leaves: &[cgka_traits::engine::GroupMemberLeaf],
        local_leaf_index: Option<u32>,
    ) -> Result<GroupPushDebugInfo, AppError> {
        let (account, storage) = self.account_and_storage(account_ref)?;
        let settings = notification_settings_from_account(
            storage.notification_settings(&account.label, &account.account_id_hex)?,
        );
        let registration = storage
            .push_registration(&account.label)?
            .map(stored_push_registration_from_account)
            .transpose()?;
        let v1_tokens = storage
            .group_push_tokens(group_id_hex)?
            .into_iter()
            .map(|token| group_push_token_from_account(token).map(|stored| stored.record))
            .collect::<Result<Vec<_>, _>>()?;
        let v2_tokens = storage
            .active_group_push_tokens_v2(group_id_hex)?
            .into_iter()
            .map(stored_group_push_token_v2_from_account)
            .collect::<Result<Vec<_>, _>>()?;
        let mut tokens = Vec::with_capacity(v2_tokens.len() + v1_tokens.len());
        let mut covered = std::collections::HashSet::with_capacity(v2_tokens.len());
        for stored in v2_tokens {
            let record = stored.record;
            covered.insert((
                record.member_id_hex.clone(),
                record.leaf_index,
                record.platform,
                record.server_pubkey_hex.clone(),
            ));
            tokens.push(GroupPushTokenRecord {
                group_id_hex: record.group_id_hex,
                member_id_hex: record.member_id_hex,
                leaf_index: record.leaf_index,
                platform: record.platform,
                token_fingerprint: record.token_fingerprint,
                server_pubkey_hex: record.server_pubkey_hex,
                relay_hint: record.relay_hint,
                encrypted_token: Vec::new(),
                owner_ts: i64::try_from(record.owner_ts).unwrap_or(i64::MAX),
                owner_sig: String::new(),
                updated_at_ms: i64::try_from(record.owner_ts).unwrap_or(i64::MAX),
            });
        }
        for token in v1_tokens {
            let key = (
                token.member_id_hex.clone(),
                token.leaf_index,
                token.platform,
                token.server_pubkey_hex.clone(),
            );
            if !covered.contains(&key) {
                tokens.push(token);
            }
        }
        let member_leaves = member_leaves
            .iter()
            .map(|leaf| (hex::encode(leaf.member.as_slice()), leaf.leaf_index))
            .collect::<Vec<_>>();
        Ok(notifications::group_debug_info(
            settings,
            registration,
            tokens,
            &account.account_id_hex,
            &member_leaves,
            local_leaf_index,
        ))
    }
}
