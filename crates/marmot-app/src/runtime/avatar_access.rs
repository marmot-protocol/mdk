//! Local native avatar access; all blocking SQL work stays off runtime/UI threads.
use super::{MarmotAppRuntime, blocking_app_task, wait_for_runtime_shutdown};
use crate::AppError;
use storage_sqlite::{
    AvatarAssetPresentation, AvatarAssetRead, AvatarAssetRef, AvatarAssetTarget,
    ChatPresentationRead,
};

pub const MAX_AVATAR_BATCH_ITEMS: usize = 16;
pub const MAX_AVATAR_BATCH_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalAvatarRead {
    pub reference: AvatarAssetRef,
    pub result: AvatarAssetRead,
    /// Ready/stale bytes did not fit the remaining caller-selected batch budget.
    pub deferred: bool,
}
fn validate_count(count: usize) -> Result<(), AppError> {
    if count > MAX_AVATAR_BATCH_ITEMS {
        return Err(AppError::InvalidEncryptedMedia(format!(
            "avatar batch exceeds {MAX_AVATAR_BATCH_ITEMS} items"
        )));
    }
    Ok(())
}
fn resolve_selected_target(
    app: &crate::MarmotApp,
    storage: &storage_sqlite::SqliteAppStorage,
    account_id_hex: &str,
    target: &AvatarAssetTarget,
) -> Result<
    Option<(
        String,
        storage_sqlite::SelectedAvatar,
        Option<storage_sqlite::ChatPresentationVersion>,
    )>,
    AppError,
> {
    let Some(group) = storage.resolve_avatar_target(target)? else {
        return Ok(None);
    };
    let (selected, version) = if let Some(member) = target.member() {
        let Some(input) = storage.chat_presentation_input(&group)? else {
            return Ok(None);
        };
        let (selected, version) =
            super::avatar::selected_identity(app, &input, account_id_hex, member)?;
        (selected, Some(version))
    } else {
        let ChatPresentationRead::Ready(value) = storage.chat_presentation(&group)? else {
            return Ok(None);
        };
        (value.presentation.avatar, None)
    };
    Ok(Some((group, selected, version)))
}

impl MarmotAppRuntime {
    async fn avatar_task<T: Send + 'static>(
        &self,
        account_ref: &str,
        operation: impl FnOnce(crate::MarmotApp, marmot_account::AccountSummary) -> Result<T, AppError>
        + Send
        + 'static,
    ) -> Result<T, AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.accounts.resolve(account_ref)?;
        let app = self.accounts.app.clone();
        let mut stopping = self.shared.lifecycle().subscribe_shutdown();
        let work = blocking_app_task(move || {
            if app.account_home().account(&account.label)?.account_id_hex != account.account_id_hex
            {
                return Err(marmot_account::AccountHomeError::AccountIdMismatch.into());
            }
            operation(app, account)
        });
        tokio::select! {
            biased;
            _ = wait_for_runtime_shutdown(&mut stopping) => Err(AppError::RuntimeStopping),
            result = work => result,
        }
    }

    /// Request only targets visible in the host viewport. Locators come directly
    /// from screen metadata; hosts do not choose sources or resolve profiles.
    pub async fn request_avatar_assets(
        &self,
        account_ref: &str,
        targets: Vec<AvatarAssetTarget>,
    ) -> Result<Vec<AvatarAssetPresentation>, AppError> {
        validate_count(targets.len())?;
        let permissions = self.shared.attachment_permissions.clone();
        self.avatar_task(account_ref, move |app, account| {
            let storage = app.account_storage(&account.label)?.app_storage();
            let store_identity = storage.attachment_store_identity()?;
            let fetch_policy = storage.automatic_fetch_policy()?;
            let avatar_filter = permissions.avatar_work_filter(
                &store_identity,
                &account.account_id_hex,
                &app,
                fetch_policy,
            );
            let mut changed = false;
            let mut requested = false;
            let result = targets
                .into_iter()
                .map(|target| {
                    let Some((group, selected, version)) =
                        resolve_selected_target(&app, &storage, &account.account_id_hex, &target)?
                    else {
                        return Ok(AvatarAssetPresentation::invalidated(target));
                    };
                    let now = crate::unix_now_seconds();
                    let before = storage.avatar_target_presentation(
                        &group,
                        target.member(),
                        &selected,
                        now,
                    )?;
                    let mut after =
                        storage.request_avatar_target(&target, &selected, version.as_ref(), now)?;
                    if let storage_sqlite::SelectedAvatar::RemoteImage { ref url, .. } = selected
                        && !matches!(
                            after.acquisition,
                            Some(
                                storage_sqlite::AvatarAcquisitionState::HeldForBlockedAccount
                                    | storage_sqlite::AvatarAcquisitionState::Fetching
                            )
                        )
                    {
                        let allowed = storage.avatar_remote_image_allowed_for_target(
                            &group,
                            target.member(),
                            after.reference.as_ref(),
                            url,
                            &avatar_filter,
                        )?;
                        if !allowed {
                            if let Some(reference) = after.reference.as_ref() {
                                storage.set_avatar_policy_held(reference, true, now)?;
                            }
                            after.acquisition =
                                Some(storage_sqlite::AvatarAcquisitionState::HeldForPolicy);
                        } else if after.acquisition
                            == Some(storage_sqlite::AvatarAcquisitionState::HeldForPolicy)
                            && let Some(reference) = after.reference.as_ref()
                            && storage.set_avatar_policy_held(reference, false, now)?
                        {
                            after = storage
                                .avatar_target_presentation(
                                    &group,
                                    target.member(),
                                    &selected,
                                    now,
                                )?
                                .unwrap_or(after);
                        }
                    }
                    if after.status.availability != storage_sqlite::AvatarAvailability::Invalidated
                    {
                        requested = true;
                        changed |= before.as_ref() != Some(&after);
                    }
                    Ok(after)
                })
                .collect::<Result<Vec<_>, AppError>>();
            // Even a later-item failure must publish already committed demand.
            if requested {
                app.inner.presentation_signals.wake_account(&account.label);
            }
            if changed {
                let _ = app.inner.presentation_signals.avatars.send(account.label);
            }
            result
        })
        .await
    }

    /// Explicit user tap to load one or more avatar targets: bypasses automatic
    /// fetch policy holds (such as `HeldForPolicy` on a pending invitation from
    /// a stranger, `TrustedOnly`, or a restricted/metered network rule), queues
    /// immediate durable acquisition into MDK's avatar cache, and remembers the
    /// avatar owner's approval so future views and profile updates for that
    /// person load without tapping again. Never overrides `HeldForBlockedAccount`
    /// or process-wide `disable_public_avatar_acquisition`.
    pub async fn request_explicit_avatar_assets(
        &self,
        account_ref: &str,
        targets: Vec<AvatarAssetTarget>,
    ) -> Result<Vec<AvatarAssetPresentation>, AppError> {
        validate_count(targets.len())?;
        let permissions = self.shared.attachment_permissions.clone();
        self.avatar_task(account_ref, move |app, account| {
            let storage = app.account_storage(&account.label)?.app_storage();
            let store_identity = storage.attachment_store_identity()?;
            let fetch_policy = storage.automatic_fetch_policy()?;
            let avatar_filter = permissions.avatar_work_filter(
                &store_identity,
                &account.account_id_hex,
                &app,
                fetch_policy,
            );
            let now = crate::unix_now_seconds();
            let mut changed = false;
            let mut requested = false;
            let mut resolved = Vec::with_capacity(targets.len());
            let mut batch_err: Option<AppError> = None;
            for target in targets {
                let item = (|| -> Result<_, AppError> {
                    let Some((group, selected, version)) =
                        resolve_selected_target(&app, &storage, &account.account_id_hex, &target)?
                    else {
                        return Ok((AvatarAssetPresentation::invalidated(target), None));
                    };
                    let before = storage.avatar_target_presentation(
                        &group,
                        target.member(),
                        &selected,
                        now,
                    )?;
                    let kill_switched_remote =
                        matches!(selected, storage_sqlite::SelectedAvatar::RemoteImage { .. })
                            && !app.inner.config.acquire_public_avatars;
                    let mut after = if kill_switched_remote {
                        // Never arm `explicit_request`, `user_approved`, or
                        // `approved_avatar_owners` while the process-wide public
                        // avatar kill switch is active.
                        storage.request_avatar_target(&target, &selected, version.as_ref(), now)?
                    } else {
                        storage.request_explicit_avatar_target(
                            &target,
                            &selected,
                            version.as_ref(),
                            now,
                        )?
                    };
                    if kill_switched_remote
                        && after.acquisition
                            != Some(storage_sqlite::AvatarAcquisitionState::HeldForBlockedAccount)
                    {
                        if let Some(reference) = after.reference.as_ref() {
                            storage.set_avatar_policy_held(reference, true, now)?;
                        }
                        after.acquisition =
                            Some(storage_sqlite::AvatarAcquisitionState::HeldForPolicy);
                    }
                    if after.status.availability != storage_sqlite::AvatarAvailability::Invalidated
                    {
                        requested = true;
                        changed |= before.as_ref() != Some(&after);
                        Ok((after, Some((group, target, selected))))
                    } else {
                        Ok((after, None))
                    }
                })();
                match item {
                    Ok(entry) => resolved.push(entry),
                    Err(err) => {
                        batch_err = Some(err);
                        break;
                    }
                }
            }
            // Even a later-item failure must publish already committed demand.
            if requested {
                let synced = storage.sync_avatar_policy_holds(now, &avatar_filter)?;
                changed |= synced;
                if synced && batch_err.is_none() {
                    for (presentation, meta) in &mut resolved {
                        if presentation.acquisition
                            == Some(storage_sqlite::AvatarAcquisitionState::HeldForPolicy)
                            && let Some((group, target, selected)) = meta.as_ref()
                            && let Some(refreshed) = storage.avatar_target_presentation(
                                group,
                                target.member(),
                                selected,
                                now,
                            )?
                        {
                            *presentation = refreshed;
                        }
                    }
                }
                app.inner.presentation_signals.wake_account(&account.label);
            }
            if changed {
                let _ = app.inner.presentation_signals.avatars.send(account.label);
            }
            if let Some(err) = batch_err {
                return Err(err);
            }
            Ok(resolved
                .into_iter()
                .map(|(presentation, _)| presentation)
                .collect())
        })
        .await
    }

    /// Read at most 16 references and 16 MiB of encoded bytes, in input order.
    /// Missing/invalidated entries and budget-deferred images are explicit. No
    /// worker, relay, hydration, HTTP request or screen subscription is required.
    pub async fn read_avatar_assets(
        &self,
        account_ref: &str,
        references: Vec<AvatarAssetRef>,
        max_bytes: u64,
    ) -> Result<Vec<LocalAvatarRead>, AppError> {
        validate_count(references.len())?;
        if max_bytes == 0 || max_bytes > MAX_AVATAR_BATCH_BYTES {
            return Err(AppError::InvalidEncryptedMedia(
                "invalid avatar byte budget".into(),
            ));
        }
        self.avatar_task(account_ref, move |app, account| {
            let storage = app.account_storage(&account.label)?;
            let mut remaining = max_bytes;
            let mut reads = Vec::with_capacity(references.len());
            let mut repaired = false;
            let mut media = None;
            let outcome = (|| {
                for reference in references {
                    let now = crate::unix_now_seconds();
                    let mut result = storage
                        .app_storage()
                        .read_avatar_bounded(&reference, now, remaining)?;
                    // A file-backed image is read from its cache file here, on
                    // the blocking pool.
                    if result.file.is_some() {
                        if media.is_none() {
                            media = Some(app.account_media_store(&account.label, &storage)?);
                        }
                        if let Some(media) = &media {
                            crate::media::avatar_files::read_file_backed(
                                &storage.app_storage(),
                                media,
                                &reference,
                                &mut result,
                                now,
                                remaining,
                            )?;
                        }
                    }
                    let deferred = result.image.is_none() && result.status.byte_count > remaining;
                    repaired |= result.repaired;
                    if let Some(image) = &result.image {
                        remaining -= image.bytes().len() as u64;
                    }
                    reads.push(LocalAvatarRead {
                        reference,
                        result,
                        deferred,
                    });
                }
                Ok(reads)
            })();
            if repaired {
                app.inner.presentation_signals.wake_account(&account.label);
                let _ = app.inner.presentation_signals.avatars.send(account.label);
            }
            outcome
        })
        .await
    }

    /// Explicit local removal clears bytes and background demand. A later visible
    /// request may acquire them again; maintenance alone does not refill the cache.
    pub async fn clear_avatar_cache(&self, account_ref: &str) -> Result<(), AppError> {
        self.avatar_task(account_ref, |app, account| {
            app.account_storage(&account.label)?
                .app_storage()
                .clear_avatar_cache()?;
            let _ = app.inner.presentation_signals.avatars.send(account.label);
            Ok(())
        })
        .await
    }
}
