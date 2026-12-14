use crate::{Marmot, MarmotKitError, conversions::*};
use marmot_app::{AppError, AttachmentAssetRef};
use std::sync::Arc;
#[derive(uniffi::Object)]
pub struct AttachmentTransferSubscription {
    inner: Arc<marmot_app::RuntimeAttachmentTransferSubscription>,
}
#[marmot_uniffi_macros::on_tokio_runtime]
#[uniffi::export]
impl AttachmentTransferSubscription {
    /// Initial snapshot, then replacements: a transfer state change at once,
    /// progress-only changes at most four per second. None means closed. Errors
    /// terminate this observation; close/drop never cancels acquisition.
    #[marmot_uniffi_macros::receive]
    pub async fn next(&self) -> Result<Option<AttachmentTransferSnapshotFfi>, MarmotKitError> {
        match self.inner.next().await {
            Ok(v) => Ok(v.map(Into::into)),
            Err(e) => {
                self.inner.close();
                Err(e.into())
            }
        }
    }
    pub fn cancel(&self) {
        self.inner.close();
    }
}
#[marmot_uniffi_macros::on_tokio_runtime]
#[uniffi::export]
impl Marmot {
    /// Read the account's durable automatic fetch policy.
    pub async fn automatic_fetch_policy(
        &self,
        account_ref: String,
    ) -> Result<AutomaticFetchPolicyFfi, MarmotKitError> {
        Ok(self
            .runtime
            .automatic_fetch_policy(&account_ref)
            .await?
            .into())
    }
    /// Persist the account's durable automatic fetch policy. Revokes stale
    /// in-flight automatic approvals and wakes attachment and avatar workers.
    pub async fn set_automatic_fetch_policy(
        &self,
        account_ref: String,
        policy: AutomaticFetchPolicyFfi,
    ) -> Result<(), MarmotKitError> {
        Ok(self
            .runtime
            .set_automatic_fetch_policy(&account_ref, policy.into())
            .await?)
    }
    /// Revoke current runtime network approval and issue a single-use
    /// generation token before evaluating OS network / Lockdown Mode state.
    pub async fn begin_network_class_update(
        &self,
        account_ref: String,
    ) -> Result<String, MarmotKitError> {
        Ok(self
            .runtime
            .begin_network_class_update(&account_ref)
            .await?)
    }
    /// Apply a runtime-only OS network classification for the current, unused
    /// generation. Stale or replayed generations return false. Never persisted.
    pub async fn set_runtime_network_class(
        &self,
        account_ref: String,
        generation: String,
        network_class: RuntimeNetworkClassFfi,
    ) -> Result<bool, MarmotKitError> {
        Ok(self
            .runtime
            .set_runtime_network_class(&account_ref, generation, network_class.into())
            .await?)
    }
    /// List explicitly trusted sender public keys (lowercase 64-char hex) for
    /// this account's automatic fetch policy.
    pub async fn trusted_fetch_senders(
        &self,
        account_ref: String,
    ) -> Result<Vec<String>, MarmotKitError> {
        Ok(self.runtime.trusted_fetch_senders(&account_ref).await?)
    }
    /// Add (`trusted = true`) or remove (`trusted = false`) a sender public key
    /// in this account's explicit trusted-sender allowlist.
    pub async fn set_trusted_fetch_sender(
        &self,
        account_ref: String,
        public_key_hex: String,
        trusted: bool,
    ) -> Result<bool, MarmotKitError> {
        Ok(self
            .runtime
            .set_trusted_fetch_sender(&account_ref, public_key_hex, trusted)
            .await?)
    }
    /// Clear all explicitly trusted sender public keys for this account.
    pub async fn clear_trusted_fetch_senders(
        &self,
        account_ref: String,
    ) -> Result<bool, MarmotKitError> {
        Ok(self
            .runtime
            .clear_trusted_fetch_senders(&account_ref)
            .await?)
    }
    /// Deprecated compatibility shim: revoke automatic permission before
    /// evaluating new host network policy. Prefer `begin_network_class_update`.
    pub async fn begin_attachment_permission_update(
        &self,
        account_ref: String,
    ) -> Result<String, MarmotKitError> {
        Ok(self
            .runtime
            .begin_attachment_permission_update(&account_ref)
            .await?)
    }
    /// Apply a single-use generation; false means stale, foreign, or already used.
    pub async fn set_attachment_automatic_permission(
        &self,
        account_ref: String,
        generation: String,
        permission: AttachmentAutomaticPermissionFfi,
    ) -> Result<bool, MarmotKitError> {
        Ok(self
            .runtime
            .set_attachment_automatic_permission(&account_ref, generation, permission.into())
            .await?)
    }
    /// Idempotent automatic demand for the current authoritative source slot.
    /// Queued work moves ahead of other automatic work, most recent call first.
    pub async fn request_automatic_attachment(
        &self,
        account_ref: String,
        group_id_hex: String,
        target: AttachmentLocalTargetFfi,
    ) -> Result<AutomaticAttachmentRequestFfi, MarmotKitError> {
        let group = group_id_from_hex(&group_id_hex)?;
        Ok(self
            .runtime
            .request_automatic_attachment(&account_ref, &group, target.into())
            .await?
            .into())
    }

    pub async fn attachment_download_policy(
        &self,
        account_ref: String,
    ) -> Result<AttachmentDownloadPolicyFfi, MarmotKitError> {
        Ok(self
            .runtime
            .attachment_download_policy(&account_ref)
            .await?
            .into())
    }
    pub async fn set_attachment_download_policy(
        &self,
        account_ref: String,
        policy: AttachmentDownloadPolicyFfi,
    ) -> Result<(), MarmotKitError> {
        Ok(self
            .runtime
            .set_attachment_download_policy(&account_ref, policy.into())
            .await?)
    }
    /// Cancel durably, retry explicitly, or remove local bytes. Returns false for
    /// obsolete references or ineligible operations; cancellation preserves ready bytes.
    pub async fn control_attachment(
        &self,
        account_ref: String,
        reference: String,
        control: AttachmentControlFfi,
    ) -> Result<bool, MarmotKitError> {
        let reference = AttachmentAssetRef::from_opaque(&reference).map_err(AppError::from)?;
        Ok(self
            .runtime
            .control_attachment(&account_ref, reference, control.into())
            .await?)
    }
    /// Idempotent explicit demand for the current source. Preserves active
    /// attempts, retry budgets and backoff; does not recover cancelled/removed
    /// or terminal work. Use control Retry or Download again for that intent.
    pub async fn request_explicit_attachment(
        &self,
        account_ref: String,
        group_id_hex: String,
        target: AttachmentLocalTargetFfi,
    ) -> Result<Option<String>, MarmotKitError> {
        let group = group_id_from_hex(&group_id_hex)?;
        Ok(self
            .runtime
            .request_explicit_attachment(&account_ref, &group, target.into())
            .await?
            .map(|reference| reference.to_opaque()))
    }

    pub async fn download_attachment_again(
        &self,
        account_ref: String,
        group_id_hex: String,
        target: AttachmentLocalTargetFfi,
    ) -> Result<Option<String>, MarmotKitError> {
        let group = group_id_from_hex(&group_id_hex)?;
        Ok(self
            .runtime
            .download_attachment_again(&account_ref, &group, target.into())
            .await?
            .map(|r| r.to_opaque()))
    }
    pub async fn attachment_transfer_snapshot(
        &self,
        account_ref: String,
        group_id_hex: String,
        targets: Vec<AttachmentLocalTargetFfi>,
    ) -> Result<AttachmentTransferSnapshotFfi, MarmotKitError> {
        let group = group_id_from_hex(&group_id_hex)?;
        if targets.len() > marmot_app::MAX_ATTACHMENT_ASSET_LOOKUPS {
            return Err(
                AppError::InvalidEncryptedMedia("too many attachment targets".into()).into(),
            );
        }
        Ok(self
            .runtime
            .attachment_transfer_snapshot(
                &account_ref,
                &group,
                targets.into_iter().map(Into::into).collect(),
            )
            .await?
            .into())
    }
    pub async fn subscribe_attachment_transfers(
        &self,
        account_ref: String,
        group_id_hex: String,
        targets: Vec<AttachmentLocalTargetFfi>,
    ) -> Result<Arc<AttachmentTransferSubscription>, MarmotKitError> {
        let group = group_id_from_hex(&group_id_hex)?;
        if targets.len() > marmot_app::MAX_ATTACHMENT_ASSET_LOOKUPS {
            return Err(
                AppError::InvalidEncryptedMedia("too many attachment targets".into()).into(),
            );
        }
        Ok(Arc::new(AttachmentTransferSubscription {
            inner: self
                .runtime
                .subscribe_attachment_transfers(
                    &account_ref,
                    &group,
                    targets.into_iter().map(Into::into).collect(),
                )
                .await?,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use marmot_account::AccountHome;
    use marmot_app::MarmotApp;
    #[tokio::test]
    async fn attachment_native_policy_roundtrip_idle_receive_close_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        let kit = Marmot {
            runtime: app.runtime(),
            app,
        };
        let mut policy = kit
            .attachment_download_policy("alice".into())
            .await
            .unwrap();
        assert!(policy.automatic);
        policy.automatic = false;
        kit.set_attachment_download_policy("alice".into(), policy.clone())
            .await
            .unwrap();
        assert!(
            !kit.attachment_download_policy("alice".into())
                .await
                .unwrap()
                .automatic
        );
        policy.transfer_limit = 0;
        assert!(
            kit.set_attachment_download_policy("alice".into(), policy)
                .await
                .is_err()
        );
        let target = AttachmentLocalTargetFfi {
            message_id_hex: "aa".repeat(32),
            source_message_id_hex: "bb".repeat(32),
            attachment_index: 0,
        };
        let stream = kit
            .subscribe_attachment_transfers(
                "alice".into(),
                "ab".repeat(16),
                vec![target.clone(); 2],
            )
            .await
            .unwrap();
        let first = stream.next().await.unwrap().unwrap();
        assert_eq!(first.items.len(), 2);
        assert!(matches!(
            first.items[0].state,
            AttachmentTransferStateFfi::Unavailable
        ));
        // Stage an idle caller wait and cancel it by dropping the future,
        // as a host timeout would. This is not a quiet-interval or rate test;
        // the App owner checks read spacing and unchanged-frame suppression.
        {
            let mut waiting = Box::pin(stream.next());
            assert!(futures::poll!(&mut waiting).is_pending());
        }
        stream.cancel();
        assert!(stream.next().await.unwrap().is_none());
        assert!(
            kit.attachment_transfer_snapshot("alice".into(), "ab".repeat(16), vec![target; 65])
                .await
                .is_err()
        );
        let stream = kit
            .subscribe_attachment_transfers("alice".into(), "ab".repeat(16), vec![])
            .await
            .unwrap();
        stream.next().await.unwrap();
        kit.shutdown_and_close().await.unwrap();
        assert!(stream.next().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn automatic_fetch_policy_network_class_and_trusted_senders_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        let kit = Marmot {
            runtime: app.runtime(),
            app,
        };

        let defaults = kit.automatic_fetch_policy("alice".into()).await.unwrap();
        assert_eq!(defaults.images, AutoFetchNetworkRuleFfi::Always);
        assert_eq!(defaults.videos, AutoFetchNetworkRuleFfi::UnmeteredOnly);
        assert_eq!(defaults.audio, AutoFetchNetworkRuleFfi::Always);
        assert_eq!(defaults.files, AutoFetchNetworkRuleFfi::Never);
        assert_eq!(defaults.remote_avatars, AutoFetchNetworkRuleFfi::Always);
        assert_eq!(
            defaults.sender_audience,
            AutoFetchSenderAudienceFfi::AllMembers
        );
        assert_eq!(
            defaults.host_policy,
            AutoFetchHostPolicyFfi::TrustedServersOnly
        );

        let updated = AutomaticFetchPolicyFfi {
            images: AutoFetchNetworkRuleFfi::UnmeteredOnly,
            videos: AutoFetchNetworkRuleFfi::Never,
            audio: AutoFetchNetworkRuleFfi::UnmeteredOnly,
            files: AutoFetchNetworkRuleFfi::Never,
            remote_avatars: AutoFetchNetworkRuleFfi::Never,
            sender_audience: AutoFetchSenderAudienceFfi::TrustedOnly,
            host_policy: AutoFetchHostPolicyFfi::TrustedServersOnly,
        };
        kit.set_automatic_fetch_policy("alice".into(), updated)
            .await
            .unwrap();
        assert_eq!(
            kit.automatic_fetch_policy("alice".into()).await.unwrap(),
            updated
        );

        let stale = kit
            .begin_network_class_update("alice".into())
            .await
            .unwrap();
        let current = kit
            .begin_network_class_update("alice".into())
            .await
            .unwrap();
        assert!(
            !kit.set_runtime_network_class(
                "alice".into(),
                stale,
                RuntimeNetworkClassFfi::Unmetered,
            )
            .await
            .unwrap()
        );
        assert!(
            kit.set_runtime_network_class(
                "alice".into(),
                current.clone(),
                RuntimeNetworkClassFfi::Restricted,
            )
            .await
            .unwrap()
        );
        assert!(
            !kit.set_runtime_network_class(
                "alice".into(),
                current,
                RuntimeNetworkClassFfi::Unmetered,
            )
            .await
            .unwrap()
        );

        let bob = "bb".repeat(32);
        assert!(
            kit.trusted_fetch_senders("alice".into())
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            kit.set_trusted_fetch_sender("alice".into(), bob.clone(), true)
                .await
                .unwrap()
        );
        assert_eq!(
            kit.trusted_fetch_senders("alice".into()).await.unwrap(),
            vec![bob.clone()]
        );
        assert!(
            kit.set_trusted_fetch_sender("alice".into(), bob, false)
                .await
                .unwrap()
        );
        assert!(
            kit.trusted_fetch_senders("alice".into())
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            !kit.clear_trusted_fetch_senders("alice".into())
                .await
                .unwrap()
        );
        kit.shutdown_and_close().await.unwrap();
    }
}
