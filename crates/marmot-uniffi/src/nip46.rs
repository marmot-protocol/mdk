use std::sync::Arc;

use marmot_app::{Nip46Error, Nip46Permissions, Nip46Session, Nip46State, Nip46Status};
use zeroize::Zeroizing;

use crate::{
    Marmot, MarmotKitError,
    conversions::{AccountSummaryFfi, OnboardingOptionsFfi, OnboardingSnapshotFfi},
    endpoints,
};

/// Privacy-safe remote signer failures, independent of host callback errors.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum Nip46ErrorFfi {
    #[error("invalid NIP-46 configuration or protocol response")]
    Invalid,
    #[error("invalid proxy configuration")]
    ProxyConfig,
    #[error("remote signer unavailable")]
    Unavailable,
    #[error("remote signer request publication failed")]
    RelayPublish,
    #[error("remote signer rejected the request")]
    Rejected,
    #[error("remote signer identity or signed event mismatch")]
    Mismatch,
    #[error("remote signer request timed out")]
    Timeout,
    #[error("remote signer request cancelled")]
    Cancelled,
    #[error("remote signer session logged out")]
    LoggedOut,
    #[error("remote signer does not support the method")]
    Unsupported,
    #[error("remote signer permissions require approval")]
    PermissionApprovalRequired,
    #[error("remote signer credential storage failed")]
    Storage,
    #[error("local NIP-46 request queue full")]
    Busy,
    #[error("remote signer disconnected")]
    Disconnected,
    #[error("remote signer request not found")]
    RequestNotFound,
    #[error("account already has a different NIP-46 pairing")]
    AccountBound,
    #[error("NIP-46 client key already in use")]
    ClientKeyInUse,
}

impl From<Nip46Error> for Nip46ErrorFfi {
    fn from(error: Nip46Error) -> Self {
        match error {
            Nip46Error::Invalid => Self::Invalid,
            Nip46Error::ProxyConfig => Self::ProxyConfig,
            Nip46Error::Unavailable => Self::Unavailable,
            Nip46Error::RelayPublish => Self::RelayPublish,
            Nip46Error::Rejected => Self::Rejected,
            Nip46Error::Mismatch => Self::Mismatch,
            Nip46Error::Timeout => Self::Timeout,
            Nip46Error::Cancelled => Self::Cancelled,
            Nip46Error::LoggedOut => Self::LoggedOut,
            Nip46Error::Unsupported => Self::Unsupported,
            Nip46Error::PermissionApprovalRequired => Self::PermissionApprovalRequired,
            Nip46Error::Storage => Self::Storage,
            Nip46Error::Busy => Self::Busy,
            Nip46Error::AccountBound => Self::AccountBound,
            Nip46Error::ClientKeyInUse => Self::ClientKeyInUse,
            Nip46Error::Disconnected => Self::Disconnected,
            Nip46Error::RequestNotFound => Self::RequestNotFound,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum Nip46StateFfi {
    Unavailable,
    PermissionApproval,
    Connecting,
    Ready,
    Approval,
    Disconnected,
    Cancelled,
    LoggedOut,
    Reconnecting,
    Listening,
}

impl From<Nip46State> for Nip46StateFfi {
    fn from(state: Nip46State) -> Self {
        match state {
            Nip46State::Unavailable => Self::Unavailable,
            Nip46State::PermissionApproval => Self::PermissionApproval,
            Nip46State::Connecting => Self::Connecting,
            Nip46State::Ready => Self::Ready,
            Nip46State::Approval => Self::Approval,
            Nip46State::Disconnected => Self::Disconnected,
            Nip46State::Cancelled => Self::Cancelled,
            Nip46State::LoggedOut => Self::LoggedOut,
            Nip46State::Reconnecting => Self::Reconnecting,
            Nip46State::Listening => Self::Listening,
        }
    }
}

/// Permission snapshot shown to the user before granting signer access.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct Nip46PermissionsFfi {
    pub version: u32,
    pub grants: Vec<String>,
}

impl From<Nip46Permissions> for Nip46PermissionsFfi {
    fn from(permissions: Nip46Permissions) -> Self {
        Self {
            version: permissions.version,
            grants: permissions.grants,
        }
    }
}

/// Snapshot without keys, pairing URIs, or signer request payloads.
#[derive(Clone, Debug, uniffi::Record)]
pub struct Nip46StatusFfi {
    pub state: Nip46StateFfi,
    pub last_error: Option<Nip46ErrorFfi>,
    pub auth_url: Option<String>,
    pub request_id: Option<String>,
    pub generation: u64,
}

impl From<Nip46Status> for Nip46StatusFfi {
    fn from(status: Nip46Status) -> Self {
        Self {
            state: status.state.into(),
            last_error: status.last_error.map(Into::into),
            auth_url: status.auth_url,
            request_id: status.request_id,
            generation: status.generation,
        }
    }
}

/// MDK-owned remote signer. No foreign signer callbacks are retained.
#[derive(uniffi::Object)]
pub struct Nip46SessionFfi {
    inner: Nip46Session,
}

impl Nip46SessionFfi {
    fn new(inner: Nip46Session) -> Arc<Self> {
        Arc::new(Self { inner })
    }

    fn check_owner(&self, owner: &Marmot) -> Result<(), MarmotKitError> {
        if self.inner.belongs_to(&owner.app) {
            Ok(())
        } else {
            Err(MarmotKitError::ExternalSignerMismatch)
        }
    }
}

#[marmot_uniffi_macros::on_tokio_runtime]
#[uniffi::export]
impl Nip46SessionFfi {
    /// Return the currently required grants without approving them.
    pub fn permissions(&self) -> Nip46PermissionsFfi {
        Nip46Session::permissions().into()
    }

    /// Record the exact version and grants presented for user review.
    pub fn review_permissions(&self) -> Nip46PermissionsFfi {
        self.inner.review_permissions().into()
    }

    /// Approve only the exact snapshot returned by review_permissions.
    #[marmot_uniffi_macros::survives_cancellation]
    pub async fn approve_permissions(
        &self,
        version: u32,
        grants: Vec<String>,
    ) -> Result<(), Nip46ErrorFfi> {
        let session = self.inner.clone();
        tokio::task::spawn_blocking(move || session.approve_permissions(version, grants))
            .await
            .map_err(|_| Nip46ErrorFfi::Unavailable)?
            .map_err(Into::into)
    }

    /// Pair or reconnect and verify the pinned account identity before nip46_login.
    /// This bounded, caller-cancellable call makes no account changes while unbound.
    pub async fn connect(&self) -> Result<String, Nip46ErrorFfi> {
        self.inner.connect_async().await.map_err(Into::into)
    }

    /// Start listening before displaying a client-initiated pairing URI.
    pub async fn pairing_offer(&self) -> Result<String, Nip46ErrorFfi> {
        self.inner.pairing_offer().await.map_err(Into::into)
    }

    /// Return the credential-bearing pairing URI after permission approval.
    pub fn uri(&self) -> Result<String, Nip46ErrorFfi> {
        self.inner.uri().map_err(Into::into)
    }

    /// Export secret credentials for an optional encrypted-vault backup.
    pub fn export(&self) -> Result<String, Nip46ErrorFfi> {
        self.inner.export().map_err(Into::into)
    }

    /// Read typed local status without network access.
    pub fn status(&self) -> Nip46StatusFfi {
        self.inner.status().into()
    }

    /// Read the compatibility JSON status without network access.
    pub fn state_json(&self) -> Result<String, Nip46ErrorFfi> {
        self.inner.state_json().map_err(Into::into)
    }

    /// Check the remote signer through the shared transport.
    pub async fn ping(&self) -> Result<(), Nip46ErrorFfi> {
        self.inner.ping_async().await.map_err(Into::into)
    }

    /// Interrupt transport work while permitting a later explicit reconnect.
    pub fn disconnect(&self) {
        self.inner.disconnect();
    }

    /// Cancel one matching request without cancelling another session or request.
    pub fn cancel_request(&self, request_id: String) -> Result<(), Nip46ErrorFfi> {
        self.inner.cancel_request(&request_id).map_err(Into::into)
    }

    /// Acknowledge one matching authentication challenge; the RPC still awaits its response.
    pub fn complete_auth(&self, request_id: String) -> Result<(), Nip46ErrorFfi> {
        self.inner.complete_auth(&request_id).map_err(Into::into)
    }

    /// Permanently cancel this session and interrupt pending work.
    pub fn cancel(&self) {
        self.inner.cancel();
    }

    /// Attempt bounded remote logout and erase local communication credentials.
    /// A vault deletion error stops signing but retains cleanup ownership;
    /// retry logout or account-level removal after the vault recovers.
    #[marmot_uniffi_macros::survives_cancellation]
    pub async fn logout(&self) -> Result<(), Nip46ErrorFfi> {
        let session = self.inner.clone();
        tokio::task::spawn_blocking(move || session.logout())
            .await
            .map_err(|_| Nip46ErrorFfi::Unavailable)?
            .map_err(Into::into)
    }
}

#[marmot_uniffi_macros::on_tokio_runtime]
#[uniffi::export]
impl Marmot {
    /// Create an offline session; review and approve permissions before pairing.
    pub fn nip46_new(&self, config_json: String) -> Result<Arc<Nip46SessionFfi>, MarmotKitError> {
        let config_json = Zeroizing::new(config_json);
        let session = self.runtime.nip46_new(&config_json)?;
        Ok(Nip46SessionFfi::new(session))
    }

    /// Log in with an already-verified Ready session and persist its credentials.
    /// Await successful connect first. Other states are rejected without connecting,
    /// discovering relays, or creating an account. Admitted adoption is runtime-owned;
    /// dropping this wait does not cancel it.
    ///
    /// `selected_relays_only` (default `false`) works as in
    /// [`login_external_signer`](Marmot::login_external_signer).
    #[uniffi::method(default(selected_relays_only = false))]
    pub async fn nip46_login(
        &self,
        session: Arc<Nip46SessionFfi>,
        default_relays: Vec<String>,
        bootstrap_relays: Vec<String>,
        inbox_relays: Vec<String>,
        selected_relays_only: bool,
    ) -> Result<AccountSummaryFfi, MarmotKitError> {
        session.check_owner(self)?;
        let account = self
            .runtime
            .nip46_login(
                session.inner.clone(),
                endpoints(&default_relays),
                endpoints(&bootstrap_relays),
                endpoints(&inbox_relays),
                selected_relays_only,
            )
            .await?;
        Ok(AccountSummaryFfi::from_setup(account))
    }

    /// Adopt a verified Ready remote signer into MDK's durable interactive
    /// onboarding flow without publishing relay lists or KeyPackages yet.
    /// Await successful `connect` first; other states are rejected without
    /// connecting or creating an account. Admitted adoption is runtime-owned;
    /// dropping this wait does not cancel it.
    pub async fn begin_nip46_onboarding(
        &self,
        session: Arc<Nip46SessionFfi>,
        options: OnboardingOptionsFfi,
    ) -> Result<OnboardingSnapshotFfi, MarmotKitError> {
        session.check_owner(self)?;
        Ok(self
            .runtime
            .begin_nip46_onboarding(session.inner.clone(), options.into())
            .await?
            .into())
    }

    /// Attach an imported session to its existing account and persist verified credentials.
    pub async fn nip46_register(
        &self,
        account_ref: String,
        session: Arc<Nip46SessionFfi>,
    ) -> Result<(), MarmotKitError> {
        session.check_owner(self)?;
        self.runtime
            .nip46_register(&account_ref, session.inner.clone())
            .await?;
        Ok(())
    }

    /// Replace the current session from nip46_resume with a Ready pairing for
    /// the same user. Cancelling the wait does not cancel admitted adoption.
    pub async fn nip46_replace(
        &self,
        current: Arc<Nip46SessionFfi>,
        replacement: Arc<Nip46SessionFfi>,
    ) -> Result<(), MarmotKitError> {
        current.check_owner(self)?;
        replacement.check_owner(self)?;
        self.runtime
            .nip46_replace(current.inner.clone(), replacement.inner.clone())
            .await?;
        Ok(())
    }

    /// Restore an account's MDK-owned session without a host descriptor or signer callback.
    pub async fn nip46_resume(
        &self,
        account_ref: String,
    ) -> Result<Arc<Nip46SessionFfi>, MarmotKitError> {
        let session = self.runtime.nip46_resume(&account_ref).await?;
        Ok(Nip46SessionFfi::new(session))
    }

    /// Remove the account-scoped signer credentials and detach the shared session.
    /// It keeps running when the call is cancelled, so the account worker always
    /// stops using the removed signer.
    #[marmot_uniffi_macros::survives_cancellation]
    pub async fn nip46_remove(&self, account_ref: String) -> Result<(), MarmotKitError> {
        self.runtime.nip46_remove(&account_ref).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use marmot_app::MarmotApp;

    fn onboarding_options() -> OnboardingOptionsFfi {
        OnboardingOptionsFfi {
            default_relays: vec!["wss://relay.example".into()],
            discovery_relays: vec!["wss://relay.example".into()],
            inbox_relays: Vec::new(),
            create_missing_inbox_list: false,
            pass_device_notice_when_none_found: false,
            selected_relays_only: false,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn begin_nip46_onboarding_enforces_owner_and_ready_state() {
        let root_a = tempfile::tempdir().unwrap();
        let root_b = tempfile::tempdir().unwrap();
        let app_a = MarmotApp::with_relay(root_a.path(), "wss://relay.example");
        let app_b = MarmotApp::with_relay(root_b.path(), "wss://relay.example");
        let kit_a = Marmot {
            runtime: app_a.runtime(),
            app: app_a,
        };
        let kit_b = Marmot {
            runtime: app_b.runtime(),
            app: app_b,
        };

        let session = kit_a
            .nip46_new(r#"{"relays":["wss://relay.example"]}"#.into())
            .unwrap();
        let review = session.review_permissions();
        session
            .approve_permissions(review.version, review.grants)
            .await
            .unwrap();

        // Session owned by kit_a is rejected by kit_b with ExternalSignerMismatch.
        assert!(matches!(
            kit_b
                .begin_nip46_onboarding(session.clone(), onboarding_options())
                .await,
            Err(MarmotKitError::ExternalSignerMismatch)
        ));

        // Unready session on its own owner is rejected with Nip46::Unavailable.
        assert!(matches!(
            kit_a
                .begin_nip46_onboarding(session.clone(), onboarding_options())
                .await,
            Err(MarmotKitError::Nip46 {
                reason: Nip46ErrorFfi::Unavailable
            })
        ));

        session.cancel();
        kit_a.runtime.shutdown_and_close().await.unwrap();
        kit_b.runtime.shutdown_and_close().await.unwrap();
    }
}
