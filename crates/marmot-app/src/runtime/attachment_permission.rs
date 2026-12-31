//! Runtime-only network classification and store-incarnation-scoped permission
//! leasing, paired with the durable per-account [`AutomaticFetchPolicy`] and
//! `trusted_fetch_senders` allowlist (mdk#4225, mdk#2512).
//!
//! Never restore runtime network classification or legacy host permission masks
//! from disk or infer them from durable demand.
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
};

use cgka_traits::GroupId;
use storage_sqlite::{
    AttachmentTransferStatus, AutoFetchHostPolicy, AutoFetchSenderAudience, AutomaticFetchPolicy,
    AvatarWorkFilter, PolicyBlockReason, RuntimeNetworkClass, SqliteAppStorage,
};

use super::{AttachmentCategory, AttachmentLocalTarget, MarmotAppRuntime};
use crate::{AppError, AttachmentAcquisitionMode, CursorPersistence, MarmotAppConfig};

/// Deprecated compatibility shim: runtime-only host approval by media category.
/// New clients should persist rules via `set_automatic_fetch_policy` and report
/// OS network state via `begin_network_class_update` / `set_runtime_network_class`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AttachmentAutomaticPermission {
    /// Permit image attachments.
    pub images: bool,
    /// Permit video attachments.
    pub videos: bool,
    /// Permit audio attachments.
    pub audio: bool,
    /// Permit documents and other MIME types, including APKs.
    pub files: bool,
}
impl AttachmentAutomaticPermission {
    fn allows(self, category: AttachmentCategory) -> bool {
        match category {
            AttachmentCategory::Image => self.images,
            AttachmentCategory::Video => self.videos,
            AttachmentCategory::Audio => self.audio,
            AttachmentCategory::File => self.files,
            AttachmentCategory::Rejected => false,
        }
    }
}

/// Status is authoritative at the transaction boundary; None means obsolete or
/// unavailable source. Queued does not promise network readiness.
#[derive(Debug, Clone)]
pub struct AutomaticAttachmentRequest {
    pub status: Option<AttachmentTransferStatus>,
    pub newly_queued: bool,
}

#[derive(Clone, Default)]
pub(super) struct Permissions(Arc<Mutex<HashMap<Vec<u8>, Permission>>>);

struct Permission {
    account_id: String,
    generation: Option<String>,
    applied: bool,
    /// Explicitly reported OS network class, or `None` if never reported.
    network_class: Option<RuntimeNetworkClass>,
    /// Legacy category mask set by `set_attachment_automatic_permission`.
    /// Cleared whenever `begin_network_class_update` or `set_runtime_network_class` runs.
    legacy_override: Option<AttachmentAutomaticPermission>,
    /// Monotonic counter bumped on any policy tightening, sender revocation,
    /// or network-class update so in-flight automatic leases abort immediately.
    revocation_epoch: u64,
}

/// An in-flight automatic transfer is tied to one runtime generation and policy
/// revocation epoch, not just the latest boolean.
#[derive(Clone)]
pub(crate) struct PermissionLease {
    permissions: Permissions,
    store: Vec<u8>,
    mode: AttachmentAcquisitionMode,
    generation: Option<String>,
    revocation_epoch: u64,
    policy: AutomaticFetchPolicy,
    category: AttachmentCategory,
}

impl PermissionLease {
    fn allowed_locked(&self, map: &HashMap<Vec<u8>, Permission>) -> bool {
        let Some(p) = map.get(&self.store) else {
            // If no entry exists (e.g., after poison clear or account forget),
            // a lease with a generation or non-zero revocation epoch is revoked.
            return self.generation.is_none()
                && self.revocation_epoch == 0
                && self.mode == AttachmentAcquisitionMode::NativeAutomatic
                && allows_category_with_policy(
                    self.policy,
                    RuntimeNetworkClass::Unmetered,
                    None,
                    self.category,
                );
        };
        if p.generation != self.generation || p.revocation_epoch != self.revocation_epoch {
            return false;
        }
        let network = effective_network_class_for(Some(p), self.mode);
        allows_category_with_policy(self.policy, network, p.legacy_override, self.category)
    }

    /// Check the captured approval immediately before polling network work.
    /// No permission lock is held while external futures execute.
    pub(crate) fn allowed(&self) -> bool {
        let map = self.permissions.lock();
        self.allowed_locked(&map)
    }

    /// Confirm approval and run `claim` while holding the permissions lock
    /// (preserving the permission-before-SQLite lock order used by
    /// `with_policy_revocation`, `begin_network_class_update`, and
    /// `begin_attachment_permission_update`) so no concurrent policy, network,
    /// or trust revocation can land between checking `allowed()` and executing
    /// the SQLite claim transaction.
    pub(super) fn while_allowed<T, E>(
        &self,
        claim: impl FnOnce() -> Result<Option<T>, E>,
    ) -> Result<Option<T>, E> {
        let map = self.permissions.lock();
        if !self.allowed_locked(&map) {
            return Ok(None);
        }
        claim()
    }
}

fn effective_network_class_for(
    entry: Option<&Permission>,
    mode: AttachmentAcquisitionMode,
) -> RuntimeNetworkClass {
    match entry.and_then(|p| p.network_class) {
        Some(class) => class,
        None => match mode {
            AttachmentAcquisitionMode::HostManaged => RuntimeNetworkClass::Unknown,
            AttachmentAcquisitionMode::NativeAutomatic => RuntimeNetworkClass::Unmetered,
        },
    }
}

fn allows_category_with_policy(
    policy: AutomaticFetchPolicy,
    network: RuntimeNetworkClass,
    legacy_override: Option<AttachmentAutomaticPermission>,
    category: AttachmentCategory,
) -> bool {
    if let Some(legacy) = legacy_override {
        return legacy.allows(category);
    }
    match category {
        AttachmentCategory::Image => policy.images.allows(network),
        AttachmentCategory::Video => policy.videos.allows(network),
        AttachmentCategory::Audio => policy.audio.allows(network),
        AttachmentCategory::File => policy.files.allows(network),
        AttachmentCategory::Rejected => false,
    }
}

/// Whether `config`'s deployment has at least one usable media server endpoint
/// whose `.bin` fetch URL passes V2 base-URL, host-safety, and length rules for
/// automatic `TrustedServersOnly` attachment fetches.
pub(crate) fn deployment_has_usable_media_endpoint(config: &MarmotAppConfig) -> bool {
    !crate::media::usable_deployment_fetch_endpoints(
        &config.deployment.new_group_media_endpoints,
        config.allow_loopback_blob_endpoints,
    )
    .is_empty()
}

/// Trusted origin strings for `RemoteImage` avatar host-policy checks:
/// deployment media endpoints, the deployment group-image endpoint, and the
/// deployment profile-image endpoint.
pub(crate) fn deployment_trusted_avatar_origins(config: &MarmotAppConfig) -> Vec<String> {
    let mut origins = Vec::new();
    for raw in config
        .deployment
        .new_group_media_endpoints
        .iter()
        .chain(config.deployment.group_image_endpoint.iter())
        .chain(config.deployment.profile_image_endpoint.iter())
    {
        if let Ok(url) = url::Url::parse(raw)
            && crate::media::validate_blossom_fetch_url(&url, config.allow_loopback_blob_endpoints)
                .is_ok()
        {
            let origin = url.origin().ascii_serialization();
            if !origins.contains(&origin) {
                origins.push(origin);
            }
        }
    }
    origins
}

fn cached_followed_accounts(
    app: &crate::MarmotApp,
    own_account_id_hex: &str,
) -> std::collections::HashSet<String> {
    app.directory()
        .cached_follows_for_account_id(own_account_id_hex)
        .map(|follows| {
            follows
                .into_iter()
                .map(|pk| pk.to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default()
}

impl Permissions {
    /// A poisoned update revokes all approvals once; a fresh host generation can
    /// recover. Never silently disable the runtime for its remaining lifetime.
    ///
    /// Do not hold this mutex across SQLite work except where the epoch fence
    /// requires it (`with_policy_revocation`, `with_conditional_policy_revocation`,
    /// `PermissionLease::while_allowed`, `begin_network_class_update`, and the
    /// `HostManaged` holders): `PermissionLease::allowed()` acquires it on
    /// Tokio worker threads.
    fn lock(&self) -> MutexGuard<'_, HashMap<Vec<u8>, Permission>> {
        match self.0.lock() {
            Ok(map) => map,
            Err(poisoned) => {
                let mut map = poisoned.into_inner();
                map.clear();
                self.0.clear_poison();
                map
            }
        }
    }

    #[cfg(test)]
    pub(super) fn is_locked_for_test(&self) -> bool {
        matches!(self.0.try_lock(), Err(std::sync::TryLockError::WouldBlock))
    }

    /// Effective OS network class for `store` under `mode`.
    pub(super) fn effective_network_class(
        &self,
        store: &[u8],
        mode: AttachmentAcquisitionMode,
    ) -> RuntimeNetworkClass {
        let map = self.lock();
        effective_network_class_for(map.get(store), mode)
    }

    /// Category mask `[images, videos, audio, files]` for indexed readmission
    /// of parked demand, never new demand.
    pub(super) fn categories(
        &self,
        store: &[u8],
        mode: AttachmentAcquisitionMode,
        policy: AutomaticFetchPolicy,
    ) -> [bool; 4] {
        let map = self.lock();
        let entry = map.get(store);
        if let Some(legacy) = entry.and_then(|p| p.legacy_override) {
            return [legacy.images, legacy.videos, legacy.audio, legacy.files];
        }
        let network = effective_network_class_for(entry, mode);
        policy.allowed_categories(network)
    }

    /// Whether `RemoteImage` avatars may be fetched automatically on the
    /// current runtime network class under `policy`.
    pub(super) fn allows_remote_avatars(
        &self,
        store: &[u8],
        mode: AttachmentAcquisitionMode,
        policy: AutomaticFetchPolicy,
    ) -> bool {
        let network = self.effective_network_class(store, mode);
        policy.remote_avatars.allows(network)
    }

    /// Build the [`AvatarWorkFilter`] for scheduling, claiming, or presenting
    /// avatars under the account's current durable policy, runtime network
    /// class, and locally cached Nostr follow list.
    pub(super) fn avatar_work_filter(
        &self,
        store: &[u8],
        own_account_id_hex: &str,
        app: &crate::MarmotApp,
        policy: AutomaticFetchPolicy,
    ) -> AvatarWorkFilter {
        let config = &app.inner.config;
        let acquire_public_avatars = config.acquire_public_avatars;
        let include_public = acquire_public_avatars
            && self.allows_remote_avatars(store, config.attachment_acquisition_mode, policy);
        let followed_accounts =
            if include_public && policy.sender_audience == AutoFetchSenderAudience::AllMembers {
                cached_followed_accounts(app, own_account_id_hex)
            } else {
                std::collections::HashSet::new()
            };
        AvatarWorkFilter {
            acquire_public_avatars,
            include_public,
            own_account_id_hex: Some(own_account_id_hex.to_owned()),
            sender_audience: policy.sender_audience,
            host_policy: policy.host_policy,
            trusted_origins: if policy.host_policy == AutoFetchHostPolicy::TrustedServersOnly {
                deployment_trusted_avatar_origins(config)
            } else {
                Vec::new()
            },
            followed_accounts,
        }
    }

    /// Evaluate the unified automatic attachment fetch policy. Returns `None`
    /// when automatic fetch is allowed, or `Some(PolicyBlockReason)` explaining
    /// why it is blocked.
    #[expect(
        clippy::too_many_arguments,
        reason = "policy evaluation takes each orthogonal dimension explicitly"
    )]
    pub(super) fn evaluate_automatic_attachment(
        &self,
        storage: &SqliteAppStorage,
        store: &[u8],
        own_account_id_hex: &str,
        config: &MarmotAppConfig,
        durable_automatic: bool,
        fetch_policy: AutomaticFetchPolicy,
        media_type: &str,
        sender: &str,
    ) -> Result<Option<PolicyBlockReason>, AppError> {
        let map = self.lock();
        Self::evaluate_automatic_attachment_locked(
            &map,
            storage,
            store,
            own_account_id_hex,
            config,
            durable_automatic,
            fetch_policy,
            media_type,
            sender,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "policy evaluation takes each orthogonal dimension explicitly"
    )]
    fn evaluate_automatic_attachment_locked(
        map: &HashMap<Vec<u8>, Permission>,
        storage: &SqliteAppStorage,
        store: &[u8],
        own_account_id_hex: &str,
        config: &MarmotAppConfig,
        durable_automatic: bool,
        fetch_policy: AutomaticFetchPolicy,
        media_type: &str,
        sender: &str,
    ) -> Result<Option<PolicyBlockReason>, AppError> {
        if config.cursor_persistence == CursorPersistence::Frozen || !durable_automatic {
            return Ok(Some(PolicyBlockReason::Disabled));
        }
        let entry = map.get(store);
        let network = effective_network_class_for(entry, config.attachment_acquisition_mode);
        let category = super::attachment_history::category(media_type);
        if !allows_category_with_policy(
            fetch_policy,
            network,
            entry.and_then(|p| p.legacy_override),
            category,
        ) {
            return Ok(Some(PolicyBlockReason::NetworkOrCategory));
        }
        if fetch_policy.sender_audience == AutoFetchSenderAudience::TrustedOnly {
            let is_own = !sender.is_empty() && sender.eq_ignore_ascii_case(own_account_id_hex);
            if !is_own && !storage.is_trusted_fetch_sender(sender)? {
                return Ok(Some(PolicyBlockReason::UntrustedSender));
            }
        }
        if fetch_policy.host_policy == AutoFetchHostPolicy::TrustedServersOnly
            && !deployment_has_usable_media_endpoint(config)
        {
            return Ok(Some(PolicyBlockReason::UntrustedHost));
        }
        Ok(None)
    }

    /// Current monotonic revocation epoch for `store`. Callers capture this
    /// BEFORE reading durable policy from SQLite and pass it to
    /// [`Self::lease_if_unchanged`] or [`Self::avatar_lease_if_unchanged`] so a
    /// concurrent policy/trust/network update cannot be bypassed by a stale read.
    pub(super) fn revocation_epoch(&self, store: &[u8]) -> u64 {
        self.lock().get(store).map_or(0, |p| p.revocation_epoch)
    }

    /// Run `write` and publish a bumped revocation epoch while holding the
    /// permissions lock. Updating the epoch only after `write` succeeds keeps
    /// live leases valid if the SQLite transaction rolls back, while holding
    /// the lock across both steps ensures no worker pass holding an older epoch
    /// can lease rows resumed by `write`.
    ///
    /// Durable policy/trust writers run their SQLite mutation and row
    /// pause/resume atomically in one transaction under this lock and publish
    /// the bumped epoch only on commit; fail-closed runtime transitions
    /// (`begin_network_class_update`, `begin_attachment_permission_update`)
    /// revoke in-memory approval first even if persistence fails.
    pub(super) fn with_policy_revocation<T, E>(
        &self,
        store: &[u8],
        account_id: &str,
        write: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E> {
        let mut map = self.lock();
        let value = write()?;
        Self::bump_revocation_epoch_locked(&mut map, store, account_id);
        Ok(value)
    }

    /// Like [`Self::with_policy_revocation`], publishing the bumped revocation
    /// epoch only when the committed transaction returned `Ok(true)`.
    pub(super) fn with_conditional_policy_revocation<E>(
        &self,
        store: &[u8],
        account_id: &str,
        write: impl FnOnce() -> Result<bool, E>,
    ) -> Result<bool, E> {
        let mut map = self.lock();
        let changed = write()?;
        if changed {
            Self::bump_revocation_epoch_locked(&mut map, store, account_id);
        }
        Ok(changed)
    }

    fn bump_revocation_epoch_locked(
        map: &mut HashMap<Vec<u8>, Permission>,
        store: &[u8],
        account_id: &str,
    ) {
        let entry = map.entry(store.to_vec()).or_insert_with(|| Permission {
            account_id: account_id.to_owned(),
            generation: None,
            applied: false,
            network_class: None,
            legacy_override: None,
            revocation_epoch: 0,
        });
        entry.revocation_epoch = entry.revocation_epoch.wrapping_add(1).max(1);
    }

    pub(super) fn forget_account(&self, account_id: &str) {
        self.lock().retain(|_, p| p.account_id != account_id);
    }

    #[cfg(test)]
    pub(super) fn lease(
        &self,
        store: &[u8],
        mode: AttachmentAcquisitionMode,
        policy: AutomaticFetchPolicy,
        media_type: &str,
    ) -> Option<PermissionLease> {
        let expected_epoch = self.revocation_epoch(store);
        self.lease_if_unchanged(store, mode, policy, media_type, expected_epoch)
    }

    /// Acquire a revocable automatic-attachment lease only if `store`'s
    /// revocation epoch still matches `expected_epoch` (captured before reading
    /// `policy` from SQLite).
    pub(super) fn lease_if_unchanged(
        &self,
        store: &[u8],
        mode: AttachmentAcquisitionMode,
        policy: AutomaticFetchPolicy,
        media_type: &str,
        expected_epoch: u64,
    ) -> Option<PermissionLease> {
        let map = self.lock();
        let entry = map.get(store);
        let current_epoch = entry.map_or(0, |p| p.revocation_epoch);
        if current_epoch != expected_epoch {
            return None;
        }
        let network = effective_network_class_for(entry, mode);
        let category = super::attachment_history::category(media_type);
        let legacy = entry.and_then(|p| p.legacy_override);
        allows_category_with_policy(policy, network, legacy, category).then(|| PermissionLease {
            permissions: self.clone(),
            store: store.to_vec(),
            mode,
            generation: entry.and_then(|p| p.generation.clone()),
            revocation_epoch: current_epoch,
            policy,
            category,
        })
    }

    /// Acquire a revocable `RemoteImage` avatar fetch lease only if `store`'s
    /// revocation epoch still matches `expected_epoch`.
    pub(super) fn avatar_lease_if_unchanged(
        &self,
        store: &[u8],
        mode: AttachmentAcquisitionMode,
        policy: AutomaticFetchPolicy,
        expected_epoch: u64,
    ) -> Option<AvatarPermissionLease> {
        let map = self.lock();
        let entry = map.get(store);
        let current_epoch = entry.map_or(0, |p| p.revocation_epoch);
        if current_epoch != expected_epoch {
            return None;
        }
        let network = effective_network_class_for(entry, mode);
        policy
            .remote_avatars
            .allows(network)
            .then(|| AvatarPermissionLease {
                permissions: self.clone(),
                store: store.to_vec(),
                mode,
                generation: entry.and_then(|p| p.generation.clone()),
                revocation_epoch: current_epoch,
                policy,
            })
    }
}

/// Revocable approval lease for an in-flight `RemoteImage` avatar transfer.
#[derive(Clone)]
pub(crate) struct AvatarPermissionLease {
    permissions: Permissions,
    store: Vec<u8>,
    mode: AttachmentAcquisitionMode,
    generation: Option<String>,
    revocation_epoch: u64,
    policy: AutomaticFetchPolicy,
}

impl AvatarPermissionLease {
    pub(crate) fn allowed(&self) -> bool {
        let map = self.permissions.lock();
        let entry = map.get(&self.store);
        if entry.map_or(0, |p| p.revocation_epoch) != self.revocation_epoch {
            return false;
        }
        if self.generation.is_some()
            && entry.and_then(|p| p.generation.as_deref()) != self.generation.as_deref()
        {
            return false;
        }
        let network = effective_network_class_for(entry, self.mode);
        self.policy.remote_avatars.allows(network)
    }
}

/// Broadcast attachment and avatar wake/cancellation signals directly from a
/// policy/trust/network mutation's blocking completion path so dropping or
/// cancelling the caller's outer async future can never lose the revocation wake.
fn notify_policy_change(
    shared: &super::RuntimeSharedServices,
    app: &crate::MarmotApp,
    label: String,
) {
    shared.attachment_updates.state_changed();
    shared.attachment_cancellations.send_modify(|_| {});
    app.inner.presentation_signals.wake();
    app.inner.presentation_signals.wake_account(&label);
    let _ = app.inner.presentation_signals.avatars.send(label);
}

fn refresh_avatar_policy(
    shared: &super::RuntimeSharedServices,
    app: &crate::MarmotApp,
    storage: &storage_sqlite::SqliteAccountStorage,
    store: &[u8],
    account: marmot_account::AccountSummary,
    now: u64,
) -> Result<(), AppError> {
    let fetch_policy = storage.app_storage().automatic_fetch_policy()?;
    let avatar_filter = shared.attachment_permissions.avatar_work_filter(
        store,
        &account.account_id_hex,
        app,
        fetch_policy,
    );
    storage
        .app_storage()
        .sync_avatar_policy_holds(now, &avatar_filter)?;
    notify_policy_change(shared, app, account.label);
    Ok(())
}

impl MarmotAppRuntime {
    fn ensure_host_managed_attachments(&self) -> Result<(), AppError> {
        if self.accounts.app.inner.config.attachment_acquisition_mode
            != AttachmentAcquisitionMode::HostManaged
        {
            return Err(AppError::AttachmentModeRequired);
        }
        Ok(())
    }

    /// Read the account's durable [`AutomaticFetchPolicy`].
    pub async fn automatic_fetch_policy(
        &self,
        account_ref: &str,
    ) -> Result<AutomaticFetchPolicy, AppError> {
        self.attachment_read(account_ref, move |storage, _| {
            Ok(storage.app_storage().automatic_fetch_policy()?)
        })
        .await
    }

    /// Persist the account's durable [`AutomaticFetchPolicy`]. Revokes stale
    /// in-flight automatic approvals and wakes attachment and avatar workers
    /// inside the mutation's blocking completion path (cancellation-safe).
    pub async fn set_automatic_fetch_policy(
        &self,
        account_ref: &str,
        policy: AutomaticFetchPolicy,
    ) -> Result<(), AppError> {
        let shared = self.shared.clone();
        let account_reference = account_ref.to_owned();
        self.attachment_read_with(account_ref, move |app, _, storage, _| {
            let account = app.account_home().account(&account_reference)?;
            let store = storage.app_storage().attachment_store_identity()?;
            let now = crate::unix_now_seconds();
            shared.attachment_permissions.with_policy_revocation(
                &store,
                &account.account_id_hex,
                || {
                    storage
                        .app_storage()
                        .set_automatic_fetch_policy(&policy, now)
                },
            )?;
            let avatar_filter = shared.attachment_permissions.avatar_work_filter(
                &store,
                &account.account_id_hex,
                app,
                policy,
            );
            storage
                .app_storage()
                .sync_avatar_policy_holds(now, &avatar_filter)?;
            notify_policy_change(&shared, app, account.label);
            Ok(())
        })
        .await
    }

    /// Revoke current runtime network approval and issue a single-use
    /// generation token. Call on each OS network / Lockdown Mode transition
    /// BEFORE asynchronous evaluation; apply only with the returned generation.
    pub async fn begin_network_class_update(&self, account_ref: &str) -> Result<String, AppError> {
        let shared = self.shared.clone();
        let account_reference = account_ref.to_owned();
        let generation = hex::encode(rand::random::<[u8; 32]>());
        self.attachment_read_with(account_ref, move |app, _, storage, _| {
            let store = storage.app_storage().attachment_store_identity()?;
            let account = app.account_home().account(&account_reference)?;
            if account.signed_out {
                return Err(AppError::AttachmentAccountSignedOut);
            }
            let now = crate::unix_now_seconds();
            {
                let mut map = shared.attachment_permissions.lock();
                let next_epoch = map
                    .get(&store)
                    .map_or(1, |p| p.revocation_epoch.wrapping_add(1).max(1));
                map.insert(
                    store.clone(),
                    Permission {
                        account_id: account.account_id_hex.clone(),
                        generation: Some(generation.clone()),
                        applied: false,
                        network_class: Some(RuntimeNetworkClass::Unknown),
                        legacy_override: None,
                        revocation_epoch: next_epoch,
                    },
                );
                storage.app_storage().pause_automatic_attachments(now)?;
            }
            refresh_avatar_policy(&shared, app, &storage, &store, account, now)?;
            Ok(generation)
        })
        .await
    }

    /// Apply a runtime-only OS network classification for the current, unused
    /// generation. Stale or replayed generations return `false`. Never persisted.
    pub async fn set_runtime_network_class(
        &self,
        account_ref: &str,
        generation: String,
        network_class: RuntimeNetworkClass,
    ) -> Result<bool, AppError> {
        let shared = self.shared.clone();
        let account_reference = account_ref.to_owned();
        self.attachment_read_with(account_ref, move |app, _, storage, _| {
            let store = storage.app_storage().attachment_store_identity()?;
            let account = app.account_home().account(&account_reference)?;
            if account.signed_out {
                return Ok(false);
            }
            {
                let mut map = shared.attachment_permissions.lock();
                let Some(p) = map.get_mut(&store) else {
                    return Ok(false);
                };
                if p.applied || p.generation.as_deref() != Some(generation.as_str()) {
                    return Ok(false);
                }
                p.network_class = Some(network_class);
                p.legacy_override = None;
                p.applied = true;
            }
            let fetch_policy = storage.app_storage().automatic_fetch_policy()?;
            let avatar_filter = shared.attachment_permissions.avatar_work_filter(
                &store,
                &account.account_id_hex,
                app,
                fetch_policy,
            );
            storage
                .app_storage()
                .sync_avatar_policy_holds(crate::unix_now_seconds(), &avatar_filter)?;
            notify_policy_change(&shared, app, account.label);
            Ok(true)
        })
        .await
    }

    /// List all explicitly trusted sender public keys (lowercase 64-char hex)
    /// for automatic fetch policy evaluation, scoped to this account.
    pub async fn trusted_fetch_senders(&self, account_ref: &str) -> Result<Vec<String>, AppError> {
        self.attachment_read(account_ref, move |storage, _| {
            Ok(storage.app_storage().trusted_fetch_senders()?)
        })
        .await
    }

    /// Add (`trusted = true`) or remove (`trusted = false`) a sender public key
    /// in this account's explicit trusted-sender allowlist. Removing trust
    /// immediately revokes in-flight automatic approvals while preserving ready
    /// local files.
    pub async fn set_trusted_fetch_sender(
        &self,
        account_ref: &str,
        public_key_hex: String,
        trusted: bool,
    ) -> Result<bool, AppError> {
        let canonical =
            storage_sqlite::canonical_fetch_sender_pubkey(&public_key_hex).map_err(|_| {
                AppError::InvalidEncryptedMedia("invalid trusted fetch sender pubkey".into())
            })?;
        let shared = self.shared.clone();
        let account_reference = account_ref.to_owned();
        self.attachment_read_with(account_ref, move |app, _, storage, _| {
            let account = app.account_home().account(&account_reference)?;
            let store = storage.app_storage().attachment_store_identity()?;
            let now = crate::unix_now_seconds();
            let changed = if !trusted {
                shared
                    .attachment_permissions
                    .with_conditional_policy_revocation(&store, &account.account_id_hex, || {
                        storage.app_storage().with_transaction(|| {
                            let changed = storage
                                .app_storage()
                                .set_trusted_fetch_sender(&canonical, false, now)?;
                            if changed {
                                storage.app_storage().pause_automatic_attachments(now)?;
                            }
                            Ok::<_, cgka_traits::storage::StorageError>(changed)
                        })
                    })?
            } else {
                storage
                    .app_storage()
                    .set_trusted_fetch_sender(&canonical, true, now)?
            };
            if changed {
                refresh_avatar_policy(&shared, app, &storage, &store, account, now)?;
            }
            Ok(changed)
        })
        .await
    }

    /// Clear all explicitly trusted sender public keys for this account.
    /// Revokes in-flight automatic approvals while preserving ready local files.
    pub async fn clear_trusted_fetch_senders(&self, account_ref: &str) -> Result<bool, AppError> {
        let shared = self.shared.clone();
        let account_reference = account_ref.to_owned();
        self.attachment_read_with(account_ref, move |app, _, storage, _| {
            let account = app.account_home().account(&account_reference)?;
            let store = storage.app_storage().attachment_store_identity()?;
            let now = crate::unix_now_seconds();
            let changed = shared
                .attachment_permissions
                .with_conditional_policy_revocation(&store, &account.account_id_hex, || {
                    storage.app_storage().with_transaction(|| {
                        let changed = storage.app_storage().clear_trusted_fetch_senders()?;
                        if changed {
                            storage.app_storage().pause_automatic_attachments(now)?;
                        }
                        Ok::<_, cgka_traits::storage::StorageError>(changed)
                    })
                })?;
            if changed {
                refresh_avatar_policy(&shared, app, &storage, &store, account, now)?;
            }
            Ok(changed)
        })
        .await
    }

    /// Deprecated compatibility shim: revoke current automatic permission and
    /// issue a single-use generation for `set_attachment_automatic_permission`.
    /// New clients should use [`Self::begin_network_class_update`] and
    /// [`Self::set_runtime_network_class`].
    pub async fn begin_attachment_permission_update(
        &self,
        account_ref: &str,
    ) -> Result<String, AppError> {
        self.ensure_host_managed_attachments()?;
        let permissions = self.shared.attachment_permissions.clone();
        let app = self.accounts.app.clone();
        let account_reference = account_ref.to_owned();
        let generation = hex::encode(rand::random::<[u8; 32]>());
        let result = self
            .attachment_read(account_ref, move |storage, _| {
                let store = storage.app_storage().attachment_store_identity()?;
                let mut map = permissions.lock();
                let account = app.account_home().account(&account_reference)?;
                if account.signed_out {
                    return Err(AppError::AttachmentAccountSignedOut);
                }
                let next_epoch = map
                    .get(&store)
                    .map_or(1, |p| p.revocation_epoch.wrapping_add(1).max(1));
                map.insert(
                    store,
                    Permission {
                        account_id: account.account_id_hex,
                        generation: Some(generation.clone()),
                        applied: false,
                        network_class: Some(RuntimeNetworkClass::Unknown),
                        legacy_override: Some(AttachmentAutomaticPermission::default()),
                        revocation_epoch: next_epoch,
                    },
                );
                storage
                    .app_storage()
                    .pause_automatic_attachments(crate::unix_now_seconds())?;
                Ok(generation)
            })
            .await?;
        self.wake_attachment_work();
        Ok(result)
    }

    /// Deprecated compatibility shim: apply a host-computed category mask for
    /// the current, unused generation. Sender-audience and host-policy rules
    /// from [`AutomaticFetchPolicy`] still apply on top.
    pub async fn set_attachment_automatic_permission(
        &self,
        account_ref: &str,
        generation: String,
        categories: AttachmentAutomaticPermission,
    ) -> Result<bool, AppError> {
        let permissions = self.shared.attachment_permissions.clone();
        self.ensure_host_managed_attachments()?;
        let app = self.accounts.app.clone();
        let account_reference = account_ref.to_owned();
        let applied = self
            .attachment_read(account_ref, move |storage, _| {
                let store = storage.app_storage().attachment_store_identity()?;
                let mut map = permissions.lock();
                if app.account_home().account(&account_reference)?.signed_out {
                    return Ok(false);
                }
                let Some(p) = map.get_mut(&store) else {
                    return Ok(false);
                };
                if p.applied || p.generation.as_deref() != Some(generation.as_str()) {
                    return Ok(false);
                }
                p.legacy_override = Some(categories);
                p.applied = true;
                Ok(true)
            })
            .await?;
        if applied {
            self.wake_attachment_work();
        }
        Ok(applied)
    }

    /// Idempotent automatic demand. Never clears suppression, resets backoff or
    /// retry budgets, or reacquires a source whose bytes have been lost. Queued
    /// work moves ahead of other automatic work, most recent request first.
    pub async fn request_automatic_attachment(
        &self,
        account_ref: &str,
        group: &GroupId,
        mut target: AttachmentLocalTarget,
    ) -> Result<AutomaticAttachmentRequest, AppError> {
        self.ensure_host_managed_attachments()?;
        super::attachment_access::validate_targets(std::slice::from_mut(&mut target))?;
        let group = hex::encode(group.as_slice());
        let permissions = self.shared.attachment_permissions.clone();
        let config = self.accounts.app.inner.config.clone();
        let app = self.accounts.app.clone();
        let account_reference = account_ref.to_owned();
        let result = self
            .attachment_read(account_ref, move |storage, loopback| {
                let now = crate::unix_now_seconds();
                let unavailable = || {
                    (
                        AutomaticAttachmentRequest {
                            status: None,
                            newly_queued: false,
                        },
                        false,
                    )
                };
                let account = app.account_home().account(&account_reference)?;
                let app_storage = storage.app_storage();
                let Some(entry) = app_storage.attachment_control_entry(
                    &group,
                    &target.message_id_hex,
                    &target.source_message_id_hex,
                    target.attachment_index,
                    now,
                )?
                else {
                    return Ok(unavailable());
                };
                let Some(epoch) = entry.source_epoch else {
                    return Ok(unavailable());
                };
                let Ok(tag) = serde_json::from_value::<Vec<String>>(entry.slot.clone()) else {
                    return Ok(unavailable());
                };
                let Ok(reference) = crate::parse_media_attachment(&tag, Some(epoch), loopback)
                else {
                    return Ok(unavailable());
                };
                let digest = crate::media::media_hash_from_reference(&reference)?;
                let identity = app_storage.attachment_store_identity()?;
                let download_policy_fallback = super::attachment_controls::default_policy(&config);
                let durable_download =
                    app_storage.attachment_download_policy(&download_policy_fallback)?;
                let fetch_policy = app_storage.automatic_fetch_policy()?;
                // Serialize admission with revocation; never hold this lock over asynchronous IO.
                let map = permissions.lock();
                let block_reason = Permissions::evaluate_automatic_attachment_locked(
                    &map,
                    &app_storage,
                    &identity,
                    &account.account_id_hex,
                    &config,
                    durable_download.automatic,
                    fetch_policy,
                    &reference.media_type,
                    &entry.sender,
                )?;
                let (status, newly_queued, reprioritized) = app_storage
                    .request_automatic_attachment_with_reason(
                        &group,
                        &entry,
                        digest,
                        now,
                        &download_policy_fallback,
                        block_reason,
                    )?;
                Ok((
                    AutomaticAttachmentRequest {
                        status,
                        newly_queued,
                    },
                    reprioritized,
                ))
            })
            .await?;
        let (result, reprioritized) = result;
        if result.newly_queued {
            self.wake_attachment_work();
        } else if reprioritized {
            // Only the order changed: wake the worker, whose next pass may
            // start this work at once, without reporting a state change.
            self.accounts.app.inner.presentation_signals.wake();
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_permission_poison_revokes_once_and_accepts_fresh_approval() {
        let permissions = Permissions::default();
        let make = |generation: &str| Permission {
            account_id: "test".to_owned(),
            generation: Some(generation.to_owned()),
            applied: true,
            network_class: Some(RuntimeNetworkClass::Unmetered),
            legacy_override: Some(AttachmentAutomaticPermission {
                files: true,
                ..Default::default()
            }),
            revocation_epoch: 1,
        };
        let policy = AutomaticFetchPolicy::default();
        permissions.lock().insert(vec![1], make("old"));
        let old = permissions
            .lease(
                &[1],
                AttachmentAcquisitionMode::HostManaged,
                policy,
                "application/octet-stream",
            )
            .unwrap();
        let _ = std::panic::catch_unwind(|| {
            let _guard = permissions.0.lock().unwrap();
            panic!("injected permission update failure");
        });
        assert!(!old.allowed());
        permissions.lock().insert(vec![1], make("fresh"));
        assert!(!old.allowed());
        assert!(
            permissions
                .lease(
                    &[1],
                    AttachmentAcquisitionMode::HostManaged,
                    policy,
                    "application/octet-stream",
                )
                .unwrap()
                .allowed()
        );
    }

    #[test]
    fn automatic_permission_uses_shared_mime_categories() {
        let files = AttachmentAutomaticPermission {
            files: true,
            ..Default::default()
        };
        for (mime, expected) in [
            ("application/vnd.android.package-archive", true),
            ("application/octet-stream", true),
            ("image/png", false),
            ("VIDEO/mp4", false),
            ("audio/ogg", false),
        ] {
            assert_eq!(
                files.allows(super::super::attachment_history::category(mime)),
                expected
            );
        }
    }

    fn seed_dm_group(
        group_id_hex: &str,
        account_id_hex: &str,
        peer_hex: &str,
        pending_confirmation: bool,
    ) -> storage_sqlite::StoredAccountGroup {
        let mut group = crate::AppGroupRecord::new(
            group_id_hex.to_owned(),
            crate::AppGroupNostrRoutingComponent::new(
                cgka_traits::app_components::NostrRoutingV1 {
                    nostr_group_id: [1; 32],
                    relays: vec!["wss://relay.example".into()],
                },
            )
            .unwrap(),
            String::new(),
            String::new(),
            crate::AppGroupImageInput::default(),
            crate::AppGroupAdminPolicyComponent::new(vec![]),
            crate::AppGroupMessageRetentionComponent::disabled(),
        );
        group.member_count = Some(2);
        group.presentation_member_ids_hex =
            Some(vec![account_id_hex.to_owned(), peer_hex.to_owned()]);
        group.pending_confirmation = pending_confirmation;
        crate::conversions::stored_group_from_app_group(&group)
    }

    fn seed_peer_picture(app: &crate::MarmotApp, peer_hex: &str, picture: &str) {
        let mut record = app.directory().empty_directory_record_for_test(peer_hex);
        record.profile = Some(crate::UserProfileMetadata {
            picture: Some(picture.to_owned()),
            created_at: 42,
            ..Default::default()
        });
        app.directory()
            .save_directory_entry_for_test(&record)
            .unwrap();
    }

    /// Verify remote-avatar policy across White Noise deployment origins,
    /// accepted DMs/groups, Nostr follows, accepted-group peers in new pending
    /// invites, unfollowed strangers in pending invites, explicit taps
    /// (`request_explicit_avatar_assets`), `TrustedOnly`, `Restricted`, and
    /// `user_blocks`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn white_noise_deployment_trusts_profile_image_server_for_automatic_avatars() {
        let dir = tempfile::tempdir().unwrap();
        let alice = marmot_account::AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let config = MarmotAppConfig {
            attachment_acquisition_mode: AttachmentAcquisitionMode::HostManaged,
            ..MarmotAppConfig::white_noise()
        };
        assert_eq!(
            deployment_trusted_avatar_origins(&config),
            vec![
                "https://blossom.divine.video".to_owned(),
                "https://blossom.ditto.pub".to_owned(),
                "https://blossom.primal.net".to_owned(),
            ]
        );

        let app = crate::MarmotApp::with_relay_and_config(
            dir.path(),
            "wss://relay.example",
            config.clone(),
        );
        let runtime = app.runtime();
        let storage = app.account_storage("alice").unwrap();
        let app_storage = storage.app_storage();

        assert!(
            runtime
                .trusted_fetch_senders("alice")
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            runtime.automatic_fetch_policy("alice").await.unwrap(),
            AutomaticFetchPolicy::default()
        );

        let gen_unmetered = runtime.begin_network_class_update("alice").await.unwrap();
        assert!(
            runtime
                .set_runtime_network_class("alice", gen_unmetered, RuntimeNetworkClass::Unmetered)
                .await
                .unwrap()
        );

        let accepted_primal_group = "aa".repeat(16);
        let accepted_third_party_group = "cc".repeat(16);
        let pending_primal_group = "ee".repeat(16);
        let pending_stranger_group = "12".repeat(16);
        let pending_followed_group = "34".repeat(16);
        let pending_known_peer_group = "56".repeat(16);
        let bob = "bb".repeat(32);
        let carol = "dd".repeat(32);
        let dave = "ff".repeat(32);
        let eve = "11".repeat(32);
        let frank = "22".repeat(32);

        seed_peer_picture(&app, &bob, "https://blossom.primal.net/bob.png");
        seed_peer_picture(&app, &carol, "https://third-party.example/carol.png");
        seed_peer_picture(&app, &dave, "https://blossom.primal.net/dave.png");
        seed_peer_picture(&app, &eve, "https://stranger.example/eve.png");
        seed_peer_picture(&app, &frank, "https://nostr.build/frank.png");

        // Alice follows Frank on Nostr.
        app.directory()
            .remember_directory_follow_list_for_test(
                &alice.account_id_hex,
                &nostr_directory::FetchedFollowList {
                    follows: vec![frank.clone()],
                    source_relays: vec!["wss://relay.example".into()],
                    created_at: 50,
                },
            )
            .unwrap();

        app_storage
            .save_account_projection_state(
                &storage_sqlite::StoredAccountState {
                    label: "alice".into(),
                    groups: vec![
                        seed_dm_group(&accepted_primal_group, &alice.account_id_hex, &bob, false),
                        seed_dm_group(
                            &accepted_third_party_group,
                            &alice.account_id_hex,
                            &carol,
                            false,
                        ),
                        seed_dm_group(&pending_primal_group, &alice.account_id_hex, &dave, true),
                        seed_dm_group(&pending_stranger_group, &alice.account_id_hex, &eve, true),
                        seed_dm_group(&pending_followed_group, &alice.account_id_hex, &frank, true),
                        // Pending chat with Carol, who is already in an accepted chat with Alice.
                        seed_dm_group(
                            &pending_known_peer_group,
                            &alice.account_id_hex,
                            &carol,
                            true,
                        ),
                    ],
                    ..Default::default()
                },
                100,
                120,
            )
            .unwrap();
        app_storage
            .refresh_chat_list_rows(&alice.account_id_hex, &|_, _| false)
            .unwrap();

        let now = crate::unix_now_seconds();
        let identity_target = |group: &str, peer: &str| {
            let input = app_storage.chat_presentation_input(group).unwrap().unwrap();
            let (selected, _) =
                super::super::avatar::selected_identity(&app, &input, &alice.account_id_hex, peer)
                    .unwrap();
            let presentation = app_storage
                .avatar_target_presentation(group, Some(peer), &selected, now)
                .unwrap()
                .unwrap();
            presentation.target
        };

        // Run real presentation maintenance so pending invitation chats bind
        // their avatar sources without creating background demand.
        let shared_storage = app.shared_storage().unwrap();
        while crate::chat_presentation::maintenance::prepare_batch(
            &storage,
            &shared_storage,
            &alice.account_id_hex,
        )
        .unwrap()
        {}
        // Confirm pending invitation chats created no automatic background avatar demand.
        assert!(
            app_storage
                .chat_avatar_reference(&pending_primal_group)
                .unwrap()
                .is_some(),
            "pending chat should bind its avatar source"
        );
        let store_id = app_storage.attachment_store_identity().unwrap();
        let default_filter = runtime.shared.attachment_permissions.avatar_work_filter(
            &store_id,
            &alice.account_id_hex,
            &app,
            AutomaticFetchPolicy::default(),
        );
        // Both accepted DMs (Bob on blossom.primal.net AND Carol on third-party.example)
        // must be claimable immediately under default policy; pending chats must not.
        let mut claimed_urls = Vec::new();
        while let Some(job) = app_storage
            .claim_avatar_acquisition_filtered(now, &default_filter)
            .unwrap()
        {
            if let storage_sqlite::SelectedAvatar::RemoteImage { ref url, .. } = job.descriptor {
                assert!(
                    !job.restrict_redirects_to_trusted_origins(),
                    "accepted chat avatars should allow arbitrary hosts/redirects"
                );
                claimed_urls.push(url.clone());
            }
        }
        claimed_urls.sort();
        assert_eq!(
            claimed_urls,
            vec![
                "https://blossom.primal.net/bob.png".to_owned(),
                "https://third-party.example/carol.png".to_owned(),
            ],
            "both accepted DM avatars (deployment-trusted and third-party) must auto-load, while pending invites stay unqueued"
        );

        let bob_target = identity_target(&accepted_primal_group, &bob);
        let carol_target = identity_target(&accepted_third_party_group, &carol);
        let carol_pending_target = identity_target(&pending_known_peer_group, &carol);
        let eve_pending_target = identity_target(&pending_stranger_group, &eve);
        let frank_pending_target = identity_target(&pending_followed_group, &frank);
        let dave_pending_target = identity_target(&pending_primal_group, &dave);

        // 1. Accepted DM identity avatars auto-load from both deployment and arbitrary hosts.
        let accepted_res = runtime
            .request_avatar_assets("alice", vec![bob_target.clone(), carol_target])
            .await
            .unwrap();
        assert_eq!(
            accepted_res[0].acquisition,
            Some(storage_sqlite::AvatarAcquisitionState::Queued)
        );
        assert_eq!(
            accepted_res[1].acquisition,
            Some(storage_sqlite::AvatarAcquisitionState::Queued),
            "accepted chat member on arbitrary host must auto-load under default policy"
        );

        // 2. Pending invite from a Nostr follow (Frank) or an existing accepted-chat
        // peer (Carol) auto-loads from arbitrary hosts; pending invite from a stranger
        // on a deployment-trusted host (Dave) loads with redirect restriction;
        // pending invite from an unfollowed stranger on an arbitrary host (Eve) stays HeldForPolicy.
        let pending_res = runtime
            .request_avatar_assets(
                "alice",
                vec![
                    frank_pending_target,
                    carol_pending_target,
                    dave_pending_target,
                    eve_pending_target.clone(),
                ],
            )
            .await
            .unwrap();
        assert_eq!(
            pending_res[0].acquisition,
            Some(storage_sqlite::AvatarAcquisitionState::Queued),
            "Nostr follow in pending invite must auto-load from arbitrary host"
        );
        assert_eq!(
            pending_res[1].acquisition,
            Some(storage_sqlite::AvatarAcquisitionState::Queued),
            "existing accepted-chat member in pending invite must auto-load from arbitrary host"
        );
        assert_eq!(
            pending_res[2].acquisition,
            Some(storage_sqlite::AvatarAcquisitionState::Queued),
            "pending invite on deployment-trusted origin remains allowed"
        );
        assert_eq!(
            pending_res[3].acquisition,
            Some(storage_sqlite::AvatarAcquisitionState::HeldForPolicy),
            "unfollowed stranger in pending invite on arbitrary host must stay HeldForPolicy"
        );

        // Drain claimed jobs and verify Dave (stranger on trusted origin) restricts redirects
        // while Eve (stranger on untrusted origin) is not claimed.
        let mut dave_restricted = None;
        while let Some(job) = app_storage
            .claim_avatar_acquisition_filtered(now, &default_filter)
            .unwrap()
        {
            if let storage_sqlite::SelectedAvatar::RemoteImage { ref url, .. } = job.descriptor {
                assert_ne!(url, "https://stranger.example/eve.png");
                if url == "https://blossom.primal.net/dave.png" {
                    dave_restricted = Some(job.restrict_redirects_to_trusted_origins());
                }
            }
        }
        assert_eq!(
            dave_restricted,
            Some(true),
            "stranger on deployment-trusted host must keep redirect restriction"
        );

        // 3. Explicit tap on Eve's held avatar clears HeldForPolicy, persists owner
        // approval, and survives subsequent passive request_avatar_assets calls.
        let eve_tapped = runtime
            .request_explicit_avatar_assets("alice", vec![eve_pending_target.clone()])
            .await
            .unwrap();
        assert_eq!(
            eve_tapped[0].acquisition,
            Some(storage_sqlite::AvatarAcquisitionState::Queued)
        );
        assert_eq!(
            app_storage.approved_avatar_owners().unwrap(),
            vec![eve.clone()]
        );
        let eve_after_passive = runtime
            .request_avatar_assets("alice", vec![eve_pending_target.clone()])
            .await
            .unwrap();
        assert_eq!(
            eve_after_passive[0].acquisition,
            Some(storage_sqlite::AvatarAcquisitionState::Queued),
            "passive viewport request must never re-hold an explicitly tapped avatar"
        );
        let claimed_eve = app_storage
            .claim_avatar_acquisition_filtered(now, &default_filter)
            .unwrap()
            .expect("explicitly tapped stranger avatar must be claimable");
        assert!(claimed_eve.is_explicit());
        assert!(!claimed_eve.restrict_redirects_to_trusted_origins());
        assert!(matches!(
            claimed_eve.descriptor,
            storage_sqlite::SelectedAvatar::RemoteImage { ref url, .. }
                if url == "https://stranger.example/eve.png"
        ));

        // Release in-flight leases back to queued so policy restrictions can be re-evaluated.
        app_storage.resume_avatar_acquisition().unwrap();

        // 4. Sender-audience restriction (TrustedOnly) remains intact even on blossom.primal.net
        // and for accepted chats/follows; explicit tap still overrides it for that target.
        let trusted_only = AutomaticFetchPolicy {
            sender_audience: AutoFetchSenderAudience::TrustedOnly,
            ..AutomaticFetchPolicy::default()
        };
        runtime
            .set_automatic_fetch_policy("alice", trusted_only)
            .await
            .unwrap();
        let bob_trusted_only = runtime
            .request_avatar_assets("alice", vec![bob_target.clone()])
            .await
            .unwrap();
        assert_eq!(
            bob_trusted_only[0].acquisition,
            Some(storage_sqlite::AvatarAcquisitionState::HeldForPolicy)
        );
        runtime
            .set_automatic_fetch_policy("alice", AutomaticFetchPolicy::default())
            .await
            .unwrap();

        // 5. Network-class restriction (Restricted / Lockdown Mode) remains intact
        // for automatic requests, while explicit tap still allows the tapped target.
        let gen_restricted = runtime.begin_network_class_update("alice").await.unwrap();
        assert!(
            runtime
                .set_runtime_network_class("alice", gen_restricted, RuntimeNetworkClass::Restricted)
                .await
                .unwrap()
        );
        let bob_restricted = runtime
            .request_avatar_assets("alice", vec![bob_target.clone()])
            .await
            .unwrap();
        assert_eq!(
            bob_restricted[0].acquisition,
            Some(storage_sqlite::AvatarAcquisitionState::HeldForPolicy)
        );
        let bob_tapped_restricted = runtime
            .request_explicit_avatar_assets("alice", vec![bob_target.clone()])
            .await
            .unwrap();
        assert_eq!(
            bob_tapped_restricted[0].acquisition,
            Some(storage_sqlite::AvatarAcquisitionState::Queued),
            "explicit user tap must bypass automatic Lockdown/Restricted hold"
        );
        let gen_unmetered2 = runtime.begin_network_class_update("alice").await.unwrap();
        assert!(
            runtime
                .set_runtime_network_class("alice", gen_unmetered2, RuntimeNetworkClass::Unmetered)
                .await
                .unwrap()
        );

        // 6. Block-list restriction remains intact even after explicit approval:
        // blocking removes approved_avatar_owners and refuses explicit taps too.
        app_storage
            .adopt_block_list(
                &storage_sqlite::StoredBlockList {
                    event_id: "11".repeat(32),
                    event_created_at: now,
                    ..Default::default()
                },
                &[(bob.clone(), true)],
                (now as i64).saturating_mul(1000),
                &alice.account_id_hex,
                &|_, _| false,
            )
            .unwrap();
        assert!(
            !app_storage.approved_avatar_owners().unwrap().contains(&bob),
            "blocking a user must clear their approved_avatar_owners entry"
        );
        let bob_blocked = runtime
            .request_avatar_assets("alice", vec![bob_target.clone()])
            .await
            .unwrap();
        assert_eq!(
            bob_blocked[0].acquisition,
            Some(storage_sqlite::AvatarAcquisitionState::HeldForBlockedAccount)
        );
        let bob_blocked_explicit = runtime
            .request_explicit_avatar_assets("alice", vec![bob_target])
            .await
            .unwrap();
        assert_eq!(
            bob_blocked_explicit[0].acquisition,
            Some(storage_sqlite::AvatarAcquisitionState::HeldForBlockedAccount)
        );
        assert!(
            !app_storage.approved_avatar_owners().unwrap().contains(&bob),
            "explicit tap on a blocked user must not re-approve them"
        );

        runtime.shutdown_and_close().await.unwrap();
    }

    #[test]
    fn profile_image_endpoint_validation_and_attachment_host_policy_separation() {
        // Custom valid profile image endpoint is normalized and trusted for avatars only.
        let custom_config = MarmotAppConfig {
            deployment: crate::MarmotDeployment {
                profile_image_endpoint: Some(" https://AVATARS.CUSTOM.EXAMPLE:443/upload ".into()),
                ..crate::MarmotDeployment::neutral()
            },
            ..MarmotAppConfig::default()
        };
        let custom_origins = deployment_trusted_avatar_origins(&custom_config);
        assert_eq!(
            custom_origins,
            vec!["https://avatars.custom.example".to_owned()]
        );
        assert!(storage_sqlite::url_matches_trusted_origins(
            "https://avatars.custom.example/pic.png",
            &custom_origins,
        ));
        assert!(!storage_sqlite::url_matches_trusted_origins(
            "https://blossom.primal.net/pic.png",
            &custom_origins,
        ));

        // Attachment host policy stays completely separate from profile_image_endpoint.
        assert!(
            !deployment_has_usable_media_endpoint(&custom_config),
            "profile_image_endpoint must not satisfy attachment TrustedServersOnly host policy"
        );
        let dir = tempfile::tempdir().unwrap();
        let alice = marmot_account::AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let app = crate::MarmotApp::with_relay_and_config(
            dir.path(),
            "wss://relay.example",
            MarmotAppConfig {
                attachment_acquisition_mode: AttachmentAcquisitionMode::NativeAutomatic,
                deployment: crate::MarmotDeployment {
                    profile_image_endpoint: Some("https://blossom.primal.net".into()),
                    ..crate::MarmotDeployment::neutral()
                },
                ..MarmotAppConfig::default()
            },
        );
        let storage = app.account_storage("alice").unwrap();
        let app_storage = storage.app_storage();
        let store_id = app_storage.attachment_store_identity().unwrap();
        let permissions = Permissions::default();
        let block = permissions
            .evaluate_automatic_attachment(
                &app_storage,
                &store_id,
                &alice.account_id_hex,
                &app.inner.config,
                true,
                AutomaticFetchPolicy::default(),
                "image/png",
                &"33".repeat(32),
            )
            .unwrap();
        assert_eq!(
            block,
            Some(PolicyBlockReason::UntrustedHost),
            "group attachment auto-fetch must remain blocked when only profile_image_endpoint is set"
        );

        // Absent or invalid profile image endpoints are ignored cleanly.
        assert!(deployment_trusted_avatar_origins(&MarmotAppConfig::default()).is_empty());
        for invalid in [
            "",
            "   ",
            "not a url",
            "http://avatars.custom.example",
            "https://127.0.0.1",
            "https://10.0.0.5",
            "https://user:pass@avatars.custom.example",
            "https://avatars.custom.example#frag",
            "http://127.0.0.1:8080",
        ] {
            let cfg = MarmotAppConfig {
                allow_loopback_blob_endpoints: false,
                deployment: crate::MarmotDeployment {
                    profile_image_endpoint: Some(invalid.into()),
                    ..crate::MarmotDeployment::neutral()
                },
                ..MarmotAppConfig::default()
            };
            assert!(
                deployment_trusted_avatar_origins(&cfg).is_empty(),
                "invalid profile_image_endpoint must be ignored: {invalid:?}"
            );
        }

        // Loopback HTTP profile_image_endpoint respects allow_loopback_blob_endpoints.
        let loopback_cfg = MarmotAppConfig {
            allow_loopback_blob_endpoints: true,
            deployment: crate::MarmotDeployment {
                profile_image_endpoint: Some("http://127.0.0.1:8080".into()),
                ..crate::MarmotDeployment::neutral()
            },
            ..MarmotAppConfig::default()
        };
        assert_eq!(
            deployment_trusted_avatar_origins(&loopback_cfg),
            vec!["http://127.0.0.1:8080".to_owned()]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn explicit_avatar_tap_releases_peer_across_views_and_respects_kill_switch() {
        let dir = tempfile::tempdir().unwrap();
        let alice = marmot_account::AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let config = MarmotAppConfig {
            attachment_acquisition_mode: AttachmentAcquisitionMode::HostManaged,
            ..MarmotAppConfig::white_noise()
        };
        let app = crate::MarmotApp::with_relay_and_config(
            dir.path(),
            "wss://relay.example",
            config.clone(),
        );
        let runtime = app.runtime();
        let storage = app.account_storage("alice").unwrap();
        let app_storage = storage.app_storage();

        let gen_unmetered = runtime.begin_network_class_update("alice").await.unwrap();
        assert!(
            runtime
                .set_runtime_network_class("alice", gen_unmetered, RuntimeNetworkClass::Unmetered)
                .await
                .unwrap()
        );

        let pending_group = "77".repeat(16);
        let stranger = "88".repeat(32);
        seed_peer_picture(&app, &stranger, "https://stranger.example/avatar.png");
        app_storage
            .save_account_projection_state(
                &storage_sqlite::StoredAccountState {
                    label: "alice".into(),
                    groups: vec![seed_dm_group(
                        &pending_group,
                        &alice.account_id_hex,
                        &stranger,
                        true,
                    )],
                    ..Default::default()
                },
                100,
                120,
            )
            .unwrap();
        app_storage
            .refresh_chat_list_rows(&alice.account_id_hex, &|_, _| false)
            .unwrap();
        let shared_storage = app.shared_storage().unwrap();
        while crate::chat_presentation::maintenance::prepare_batch(
            &storage,
            &shared_storage,
            &alice.account_id_hex,
        )
        .unwrap()
        {}

        let now = crate::unix_now_seconds();
        let chat_selected = match app_storage.chat_presentation(&pending_group).unwrap() {
            storage_sqlite::ChatPresentationRead::Ready(value) => value.presentation.avatar,
            _ => panic!("expected ready presentation"),
        };
        let chat_target = app_storage
            .avatar_target_presentation(&pending_group, None, &chat_selected, now)
            .unwrap()
            .unwrap()
            .target;
        let input = app_storage
            .chat_presentation_input(&pending_group)
            .unwrap()
            .unwrap();
        let (id_selected, _) =
            super::super::avatar::selected_identity(&app, &input, &alice.account_id_hex, &stranger)
                .unwrap();
        let identity_target = app_storage
            .avatar_target_presentation(&pending_group, Some(&stranger), &id_selected, now)
            .unwrap()
            .unwrap()
            .target;

        // Passive viewport requests hold both the chat-list avatar and the identity avatar.
        let held = runtime
            .request_avatar_assets("alice", vec![chat_target.clone(), identity_target.clone()])
            .await
            .unwrap();
        assert_eq!(
            held[0].acquisition,
            Some(storage_sqlite::AvatarAcquisitionState::HeldForPolicy)
        );
        assert_eq!(
            held[1].acquisition,
            Some(storage_sqlite::AvatarAcquisitionState::HeldForPolicy)
        );

        // Tapping the chat-list avatar once approves the owner and releases BOTH views.
        let tapped = runtime
            .request_explicit_avatar_assets("alice", vec![chat_target])
            .await
            .unwrap();
        assert_eq!(
            tapped[0].acquisition,
            Some(storage_sqlite::AvatarAcquisitionState::Queued)
        );
        let identity_after = app_storage
            .avatar_target_presentation(&pending_group, Some(&stranger), &id_selected, now)
            .unwrap()
            .unwrap();
        assert_eq!(
            identity_after.acquisition,
            Some(storage_sqlite::AvatarAcquisitionState::Queued),
            "tapping a person's chat avatar must also release their identity avatar"
        );
        // Consume stranger's legitimate queued fetches so only the kill-switch
        // peer remains pending in the next phase of this test.
        let store_id_init = app_storage.attachment_store_identity().unwrap();
        let filter_init = runtime.shared.attachment_permissions.avatar_work_filter(
            &store_id_init,
            &alice.account_id_hex,
            &app,
            AutomaticFetchPolicy::default(),
        );
        while let Some(job) = app_storage
            .claim_avatar_acquisition_filtered(now, &filter_init)
            .unwrap()
        {
            let image = storage_sqlite::AvatarImage::new(
                vec![1; 8],
                storage_sqlite::AvatarImageFormat::Png,
                1,
                1,
            )
            .unwrap();
            app_storage
                .complete_avatar_acquisition(&job, &image, Some(now + 86_400))
                .unwrap();
        }
        // Process-wide `disable_public_avatar_acquisition` (`acquire_public_avatars = false`)
        // still holds even explicit taps, claims nothing, and must NOT arm
        // `explicit_request`, `user_approved`, or `approved_avatar_owners` for a
        // later restart with public avatars re-enabled.
        let killswitch_group = "71".repeat(16);
        let killswitch_stranger = "72".repeat(32);
        seed_peer_picture(
            &app,
            &killswitch_stranger,
            "https://stranger.example/killswitch.png",
        );
        let app_storage_ks = app.account_storage("alice").unwrap().app_storage();
        app_storage_ks
            .save_account_projection_state(
                &storage_sqlite::StoredAccountState {
                    label: "alice".into(),
                    groups: vec![
                        seed_dm_group(&pending_group, &alice.account_id_hex, &stranger, true),
                        seed_dm_group(
                            &killswitch_group,
                            &alice.account_id_hex,
                            &killswitch_stranger,
                            true,
                        ),
                    ],
                    ..Default::default()
                },
                100,
                140,
            )
            .unwrap();
        app_storage_ks
            .refresh_chat_list_rows(&alice.account_id_hex, &|_, _| false)
            .unwrap();
        while crate::chat_presentation::maintenance::prepare_batch(
            &app.account_storage("alice").unwrap(),
            &app.shared_storage().unwrap(),
            &alice.account_id_hex,
        )
        .unwrap()
        {}
        let ks_input = app_storage_ks
            .chat_presentation_input(&killswitch_group)
            .unwrap()
            .unwrap();
        let (ks_selected, _) = super::super::avatar::selected_identity(
            &app,
            &ks_input,
            &alice.account_id_hex,
            &killswitch_stranger,
        )
        .unwrap();
        let ks_target = app_storage_ks
            .avatar_target_presentation(
                &killswitch_group,
                Some(&killswitch_stranger),
                &ks_selected,
                now,
            )
            .unwrap()
            .unwrap()
            .target;
        runtime.shutdown_and_close().await.unwrap();

        let disabled_config = MarmotAppConfig {
            attachment_acquisition_mode: AttachmentAcquisitionMode::HostManaged,
            acquire_public_avatars: false,
            ..MarmotAppConfig::white_noise()
        };
        let disabled_app = crate::MarmotApp::with_relay_and_config(
            dir.path(),
            "wss://relay.example",
            disabled_config,
        );
        let disabled_runtime = disabled_app.runtime();
        let gen2 = disabled_runtime
            .begin_network_class_update("alice")
            .await
            .unwrap();
        assert!(
            disabled_runtime
                .set_runtime_network_class("alice", gen2, RuntimeNetworkClass::Unmetered)
                .await
                .unwrap()
        );
        let still_held = disabled_runtime
            .request_explicit_avatar_assets("alice", vec![identity_target, ks_target])
            .await
            .unwrap();
        assert_eq!(
            still_held[0].acquisition,
            Some(storage_sqlite::AvatarAcquisitionState::HeldForPolicy)
        );
        assert_eq!(
            still_held[1].acquisition,
            Some(storage_sqlite::AvatarAcquisitionState::HeldForPolicy)
        );
        let disabled_storage = disabled_app.account_storage("alice").unwrap();
        let disabled_app_storage = disabled_storage.app_storage();
        let disabled_store_id = disabled_app_storage.attachment_store_identity().unwrap();
        let disabled_filter = disabled_runtime
            .shared
            .attachment_permissions
            .avatar_work_filter(
                &disabled_store_id,
                &alice.account_id_hex,
                &disabled_app,
                AutomaticFetchPolicy::default(),
            );
        assert!(
            disabled_app_storage
                .claim_avatar_acquisition_filtered(now, &disabled_filter)
                .unwrap()
                .is_none()
        );
        assert!(
            !disabled_app_storage
                .approved_avatar_owners()
                .unwrap()
                .contains(&killswitch_stranger),
            "tap refused by acquire_public_avatars=false must not record owner approval"
        );
        disabled_runtime.shutdown_and_close().await.unwrap();

        // Re-enabling acquire_public_avatars later must NOT fetch the previously
        // refused kill-switch tap under Restricted or AllMembers.
        let reenabled_app =
            crate::MarmotApp::with_relay_and_config(dir.path(), "wss://relay.example", config);
        let reenabled_runtime = reenabled_app.runtime();
        let gen3 = reenabled_runtime
            .begin_network_class_update("alice")
            .await
            .unwrap();
        assert!(
            reenabled_runtime
                .set_runtime_network_class("alice", gen3, RuntimeNetworkClass::Restricted)
                .await
                .unwrap()
        );
        let reenabled_storage = reenabled_app.account_storage("alice").unwrap();
        let reenabled_app_storage = reenabled_storage.app_storage();
        let reenabled_store_id = reenabled_app_storage.attachment_store_identity().unwrap();
        let restricted_after = reenabled_runtime
            .shared
            .attachment_permissions
            .avatar_work_filter(
                &reenabled_store_id,
                &alice.account_id_hex,
                &reenabled_app,
                AutomaticFetchPolicy::default(),
            );
        reenabled_app_storage
            .sync_avatar_policy_holds(now, &restricted_after)
            .unwrap();
        assert!(
            reenabled_app_storage
                .claim_avatar_acquisition_filtered(now, &restricted_after)
                .unwrap()
                .is_none(),
            "refused kill-switch tap must not wake up and bypass Restricted on restart"
        );
        let gen4 = reenabled_runtime
            .begin_network_class_update("alice")
            .await
            .unwrap();
        assert!(
            reenabled_runtime
                .set_runtime_network_class("alice", gen4, RuntimeNetworkClass::Unmetered)
                .await
                .unwrap()
        );
        let unmetered_after = reenabled_runtime
            .shared
            .attachment_permissions
            .avatar_work_filter(
                &reenabled_store_id,
                &alice.account_id_hex,
                &reenabled_app,
                AutomaticFetchPolicy::default(),
            );
        reenabled_app_storage
            .sync_avatar_policy_holds(now, &unmetered_after)
            .unwrap();
        assert!(
            reenabled_app_storage
                .claim_avatar_acquisition_filtered(now, &unmetered_after)
                .unwrap()
                .is_none(),
            "refused kill-switch tap must not arm user_approved/approved_avatar_owners for Unmetered restart"
        );
        reenabled_runtime.shutdown_and_close().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn publishing_follow_list_wakes_account_and_releases_held_avatar() {
        let dir = tempfile::tempdir().unwrap();
        let alice = marmot_account::AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let relay = std::sync::Arc::new(crate::tests::ScriptedPushRelayClient::default());
        let config = MarmotAppConfig {
            attachment_acquisition_mode: AttachmentAcquisitionMode::HostManaged,
            ..MarmotAppConfig::white_noise()
        };
        let app =
            crate::MarmotApp::with_relay_and_config(dir.path(), "wss://relay.example", config)
                .with_test_relay_client(relay);
        let runtime = app.runtime();
        let gen_unmetered = runtime.begin_network_class_update("alice").await.unwrap();
        assert!(
            runtime
                .set_runtime_network_class("alice", gen_unmetered, RuntimeNetworkClass::Unmetered)
                .await
                .unwrap()
        );

        let pending_group = "66".repeat(16);
        let stranger = "99".repeat(32);
        seed_peer_picture(&app, &stranger, "https://stranger.example/avatar.png");
        let storage = app.account_storage("alice").unwrap();
        let app_storage = storage.app_storage();
        app_storage
            .save_account_projection_state(
                &storage_sqlite::StoredAccountState {
                    label: "alice".into(),
                    groups: vec![seed_dm_group(
                        &pending_group,
                        &alice.account_id_hex,
                        &stranger,
                        true,
                    )],
                    ..Default::default()
                },
                100,
                120,
            )
            .unwrap();
        app_storage
            .refresh_chat_list_rows(&alice.account_id_hex, &|_, _| false)
            .unwrap();
        let shared_storage = app.shared_storage().unwrap();
        while crate::chat_presentation::maintenance::prepare_batch(
            &storage,
            &shared_storage,
            &alice.account_id_hex,
        )
        .unwrap()
        {}

        let now = crate::unix_now_seconds();
        let input = app_storage
            .chat_presentation_input(&pending_group)
            .unwrap()
            .unwrap();
        let (selected, _) =
            super::super::avatar::selected_identity(&app, &input, &alice.account_id_hex, &stranger)
                .unwrap();
        let target = app_storage
            .avatar_target_presentation(&pending_group, Some(&stranger), &selected, now)
            .unwrap()
            .unwrap()
            .target;

        // Before following: passive request holds the stranger's avatar.
        let held = runtime
            .request_avatar_assets("alice", vec![target.clone()])
            .await
            .unwrap();
        assert_eq!(
            held[0].acquisition,
            Some(storage_sqlite::AvatarAcquisitionState::HeldForPolicy)
        );

        // Subscribe to the account work wake before publishing the follow list.
        let wake_rx = app
            .inner
            .presentation_signals
            .subscribe_account_work("alice");
        assert!(!wake_rx.has_changed().unwrap());

        let bootstrap = crate::AccountRelayListBootstrap::new(
            vec![crate::TransportEndpoint("wss://relay.example".into())],
            vec![],
        );
        app.publish_account_follow_list("alice", &[stranger.as_str()], bootstrap)
            .await
            .unwrap();

        assert!(
            wake_rx.has_changed().unwrap(),
            "publishing a follow list must wake the account avatar worker"
        );
        let store_id = app_storage.attachment_store_identity().unwrap();
        let filter_after = runtime.shared.attachment_permissions.avatar_work_filter(
            &store_id,
            &alice.account_id_hex,
            &app,
            AutomaticFetchPolicy::default(),
        );
        assert!(
            app_storage
                .sync_avatar_policy_holds(now, &filter_after)
                .unwrap()
        );
        let claimed = app_storage
            .claim_avatar_acquisition_filtered(now, &filter_after)
            .unwrap()
            .expect("newly followed peer's held avatar must release after follow-list publish");
        assert!(matches!(
            claimed.descriptor,
            storage_sqlite::SelectedAvatar::RemoteImage { ref url, .. }
                if url == "https://stranger.example/avatar.png"
        ));
        runtime.shutdown_and_close().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn passive_request_keeps_fetching_and_cached_tap_clears_held_presentation() {
        let dir = tempfile::tempdir().unwrap();
        let alice = marmot_account::AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let config = MarmotAppConfig {
            attachment_acquisition_mode: AttachmentAcquisitionMode::HostManaged,
            ..MarmotAppConfig::white_noise()
        };
        let app =
            crate::MarmotApp::with_relay_and_config(dir.path(), "wss://relay.example", config);
        let runtime = app.runtime();
        let gen_restricted = runtime.begin_network_class_update("alice").await.unwrap();
        assert!(
            runtime
                .set_runtime_network_class("alice", gen_restricted, RuntimeNetworkClass::Restricted)
                .await
                .unwrap()
        );

        let pending_group = "77".repeat(16);
        let stranger = "88".repeat(32);
        seed_peer_picture(&app, &stranger, "https://stranger.example/tapped.png");
        let storage = app.account_storage("alice").unwrap();
        let app_storage = storage.app_storage();
        app_storage
            .save_account_projection_state(
                &storage_sqlite::StoredAccountState {
                    label: "alice".into(),
                    groups: vec![seed_dm_group(
                        &pending_group,
                        &alice.account_id_hex,
                        &stranger,
                        true,
                    )],
                    ..Default::default()
                },
                100,
                120,
            )
            .unwrap();
        app_storage
            .refresh_chat_list_rows(&alice.account_id_hex, &|_, _| false)
            .unwrap();
        let shared_storage = app.shared_storage().unwrap();
        while crate::chat_presentation::maintenance::prepare_batch(
            &storage,
            &shared_storage,
            &alice.account_id_hex,
        )
        .unwrap()
        {}

        let now = crate::unix_now_seconds();
        let input = app_storage
            .chat_presentation_input(&pending_group)
            .unwrap()
            .unwrap();
        let (selected, _) =
            super::super::avatar::selected_identity(&app, &input, &alice.account_id_hex, &stranger)
                .unwrap();
        let target = app_storage
            .avatar_target_presentation(&pending_group, Some(&stranger), &selected, now)
            .unwrap()
            .unwrap()
            .target;

        // 1) Under Restricted: tap, claim (consuming explicit_request = 0, moving
        //    state = 2 Fetching), then call passive request_avatar_assets.
        let tapped = runtime
            .request_explicit_avatar_assets("alice", vec![target.clone()])
            .await
            .unwrap();
        assert_eq!(
            tapped[0].acquisition,
            Some(storage_sqlite::AvatarAcquisitionState::Queued)
        );
        let store_id = app_storage.attachment_store_identity().unwrap();
        let filter_restricted = runtime.shared.attachment_permissions.avatar_work_filter(
            &store_id,
            &alice.account_id_hex,
            &app,
            AutomaticFetchPolicy::default(),
        );
        let claimed = app_storage
            .claim_avatar_acquisition_filtered(now, &filter_restricted)
            .unwrap()
            .expect("explicit tap must be claimable under Restricted");
        assert!(claimed.is_explicit());

        let mut avatar_signals = app.inner.presentation_signals.avatars.subscribe();
        let passive = runtime
            .request_avatar_assets("alice", vec![target.clone()])
            .await
            .unwrap();
        assert_eq!(
            passive[0].acquisition,
            Some(storage_sqlite::AvatarAcquisitionState::Fetching),
            "passive viewport request must not overwrite in-flight explicit Fetching with HeldForPolicy"
        );
        assert!(
            avatar_signals.try_recv().is_err(),
            "unchanged in-flight Fetching must not emit a spurious avatar change signal"
        );

        // 2) Finish caching bytes on an unapproved stranger, mark the idle cached
        //    row HeldForPolicy under Unmetered AllMembers, then tap it: the return
        //    value must reflect the post-sync un-held presentation immediately.
        let cached_group = "78".repeat(16);
        let stranger2 = "89".repeat(32);
        seed_peer_picture(&app, &stranger2, "https://stranger.example/cached.png");
        app_storage
            .save_account_projection_state(
                &storage_sqlite::StoredAccountState {
                    label: "alice".into(),
                    groups: vec![
                        seed_dm_group(&pending_group, &alice.account_id_hex, &stranger, true),
                        seed_dm_group(&cached_group, &alice.account_id_hex, &stranger2, true),
                    ],
                    ..Default::default()
                },
                100,
                130,
            )
            .unwrap();
        app_storage
            .refresh_chat_list_rows(&alice.account_id_hex, &|_, _| false)
            .unwrap();
        while crate::chat_presentation::maintenance::prepare_batch(
            &storage,
            &shared_storage,
            &alice.account_id_hex,
        )
        .unwrap()
        {}
        let input2 = app_storage
            .chat_presentation_input(&cached_group)
            .unwrap()
            .unwrap();
        let (selected2, _) = super::super::avatar::selected_identity(
            &app,
            &input2,
            &alice.account_id_hex,
            &stranger2,
        )
        .unwrap();
        let target2 = app_storage
            .avatar_target_presentation(&cached_group, Some(&stranger2), &selected2, now)
            .unwrap()
            .unwrap()
            .target;
        let gen_unmetered = runtime.begin_network_class_update("alice").await.unwrap();
        assert!(
            runtime
                .set_runtime_network_class("alice", gen_unmetered, RuntimeNetworkClass::Unmetered)
                .await
                .unwrap()
        );
        // Seed a cached image for stranger2 without approving them, then hold it.
        let req2 = runtime
            .request_avatar_assets("alice", vec![target2.clone()])
            .await
            .unwrap();
        let ref2 = req2[0].reference.clone().unwrap();
        // Temporarily allow claim via a permissive filter, store bytes, then re-hold.
        let permissive = storage_sqlite::AvatarWorkFilter {
            include_public: true,
            acquire_public_avatars: true,
            sender_audience: storage_sqlite::AutoFetchSenderAudience::AllMembers,
            host_policy: storage_sqlite::AutoFetchHostPolicy::AllowSenderLocators,
            ..Default::default()
        };
        app_storage
            .sync_avatar_policy_holds(now, &permissive)
            .unwrap();
        let job2 = app_storage
            .claim_avatar_acquisition_filtered(now, &permissive)
            .unwrap()
            .unwrap();
        let image = storage_sqlite::AvatarImage::new(
            vec![1; 8],
            storage_sqlite::AvatarImageFormat::Png,
            1,
            1,
        )
        .unwrap();
        app_storage
            .complete_avatar_acquisition(&job2, &image, Some(now + 86_400))
            .unwrap();
        app_storage
            .set_avatar_policy_held(&ref2, true, now)
            .unwrap();

        let tapped_cached = runtime
            .request_explicit_avatar_assets("alice", vec![target2])
            .await
            .unwrap();
        assert_ne!(
            tapped_cached[0].acquisition,
            Some(storage_sqlite::AvatarAcquisitionState::HeldForPolicy),
            "tapping a cached held avatar must return the refreshed un-held presentation"
        );
        runtime.shutdown_and_close().await.unwrap();
    }
}
