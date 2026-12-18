//! Account lifecycle, identity, relay-list, key-package, and profile commands.

#[cfg(test)]
use cgka_traits::TransportEndpoint;
use marmot_app::{AccountSetupRequest, UserProfileMetadata};
use zeroize::Zeroizing;

use crate::conversions::{
    AccountSetupReadinessFfi, AccountSummaryFfi, IdentityCreationResultFfi, UserProfileMetadataFfi,
    normalize_member_ref_ffi,
};
use crate::errors::MarmotKitError;
use crate::external_signer::{ExternalAccountSignerAdapter, ExternalAccountSignerFfi};
use crate::{Marmot, conversions, endpoints};

#[marmot_uniffi_macros::on_tokio_runtime]
#[uniffi::export]
impl Marmot {
    // -----------------------------------------------------------------------
    // Accounts
    // -----------------------------------------------------------------------

    /// All accounts known to the runtime, in stable order. `running` is
    /// `false` for accounts that haven't been brought up by the current
    /// process yet.
    pub fn list_accounts(&self) -> Result<Vec<AccountSummaryFfi>, MarmotKitError> {
        let managed = self.runtime.accounts().managed_accounts()?;
        Ok(managed
            .into_iter()
            .map(|m| AccountSummaryFfi {
                label: m.label,
                account_id_hex: m.account_id_hex,
                local_signing: m.local_signing,
                external_signing: m.external_signing,
                signed_out: m.signed_out,
                running: m.running,
                unlinked: m.unlinked,
            })
            .collect())
    }

    /// Per-account unread aggregate for the account-switcher and application
    /// badge (mdk#461, mdk#1460). Each entry is read from that account's
    /// materialized chat-list projection, so this does not require switching
    /// into, or loading a full session/timeline for, any account — non-active
    /// (not-`running`) local-signing accounts are reported too. This legacy
    /// getter omits accounts whose projection read fails.
    /// `attention_only_conversations` counts each active pending invitation once
    /// and accepted manual-only reminders, without overlapping message totals.
    /// Archived chats and departed or departing groups contribute nothing.
    pub fn account_unread_summary(
        &self,
    ) -> Result<Vec<conversions::AccountUnreadFfi>, MarmotKitError> {
        Ok(self
            .runtime
            .account_unread_summary()?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// Remove a local-signing account from this device. It keeps running when
    /// the call is cancelled, so the account is either removed or left intact.
    #[marmot_uniffi_macros::survives_cancellation]
    pub async fn remove_account(&self, account_ref: String) -> Result<(), MarmotKitError> {
        self.runtime.accounts().remove_account(&account_ref).await?;
        Ok(())
    }

    /// Destructive sign-out: leave every active MLS group (best-effort), delete
    /// this device's relay-published KeyPackage slot, then wipe all local state for
    /// this account (MLS state DB, cached media/secrets, SQL account row, and
    /// the secret-store nsec). After this returns the account ref is no longer
    /// valid for any further FFI call. The returned `WipeOutcomeFfi` reports
    /// each stage independently so the app can show progress and a
    /// partial-failure sheet (mdk#478). In a device group, it first asks the
    /// account's other devices to take it out, which can take about 30
    /// seconds, and leaves them the chats they can take it out of
    /// (mdk#2628). In a chat its account administers with another account
    /// and no other of its devices is in, it steps the account down first,
    /// then waits up to about 30 seconds for its removal (mdk#2818). It
    /// keeps running when the call is cancelled. A sibling
    /// that sees its `leaving` entry takes it out later, on its own time,
    /// whatever the host does.
    #[marmot_uniffi_macros::survives_cancellation]
    pub async fn sign_out_and_wipe(
        &self,
        account_ref: String,
    ) -> Result<conversions::WipeOutcomeFfi, MarmotKitError> {
        Ok(self.runtime.sign_out_and_wipe(&account_ref).await?.into())
    }

    /// Non-destructive sign-out: deactivate the account on this device and,
    /// when `delete_key_packages` is `true` (the default behavior in the UI),
    /// publish one kind:5 deletion for this device's KeyPackage slot so
    /// nobody can add this device to a new group while it is signed out. The
    /// account's other devices keep their KeyPackages.
    ///
    /// Unlike [`sign_out_and_wipe`](Self::sign_out_and_wipe) /
    /// [`remove_account`](Self::remove_account), this keeps ALL local state on
    /// device — the SQLCipher session database (MLS state + projections), cached
    /// media/secrets, the SQL account record, and the secret-store nsec — so the
    /// same identity can be signed back in from the account picker with its
    /// groups, message history, and drafts intact. The account ref stays valid
    /// after this returns. The returned `SignOutOutcomeFfi` surfaces per-relay
    /// KeyPackage cleanup failures. These are the final best-effort results for
    /// this call; the runtime does not persist a remote-deletion retry queue
    /// (mdk#477). It keeps running when the call is cancelled, so a withdrawn
    /// KeyPackage slot is always followed by local deactivation.
    #[marmot_uniffi_macros::survives_cancellation]
    pub async fn sign_out(
        &self,
        account_ref: String,
        delete_key_packages: bool,
    ) -> Result<conversions::SignOutOutcomeFfi, MarmotKitError> {
        let options = marmot_app::SignOutOptions {
            delete_key_packages,
        };
        Ok(self.runtime.sign_out(&account_ref, options).await?.into())
    }

    /// Compatibility entry point for creating a brand-new Nostr identity.
    /// This retains the historical terminal-success contract: relay lists and
    /// the initial KeyPackage are published when it returns. New callers may
    /// use `create_identity_with_profile` for the earlier local-ready boundary
    /// and an explicit readiness state. Public indexers receive best-effort
    /// copies of both relay lists and kind-0 metadata; KeyPackages remain on
    /// the advertised write relays.
    ///
    /// `inbox_relays` (default empty) sets the kind-10050 inbox list
    /// separately; empty declares `default_relays` in both lists.
    #[uniffi::method(default(inbox_relays = []))]
    pub async fn create_identity(
        &self,
        default_relays: Vec<String>,
        bootstrap_relays: Vec<String>,
        inbox_relays: Vec<String>,
    ) -> Result<AccountSummaryFfi, MarmotKitError> {
        let request = AccountSetupRequest {
            identity: None,
            import_nsec: None,
            default_relays: endpoints(&default_relays),
            bootstrap_relays: endpoints(&bootstrap_relays),
            inbox_relays: endpoints(&inbox_relays),
            discovery_relays: self.app.discovery_indexer_relays(),
            publish_missing_relay_lists: true,
            publish_initial_key_package: true,
        };
        let result = self.runtime.create_identity(request).await?;
        Ok(AccountSummaryFfi {
            label: result.account.label,
            account_id_hex: result.account.account_id_hex,
            local_signing: result.account.local_signing,
            external_signing: result.account.external_signing,
            signed_out: result.account.signed_out,
            running: true,
            unlinked: result.account.unlinked,
        })
    }

    /// Create a generated identity and return at durable local readiness with
    /// the exact locally persisted default profile. `readiness` remains the
    /// authority for whether relay publication has completed; `LocalReady`
    /// must not be presented as invite-receivable. Account setup copies both
    /// relay lists and the default kind-0 profile to public indexers.
    ///
    /// `inbox_relays` (default empty) sets the kind-10050 inbox list
    /// separately; empty declares `default_relays` in both lists.
    #[uniffi::method(default(inbox_relays = []))]
    pub async fn create_identity_with_profile(
        &self,
        default_relays: Vec<String>,
        bootstrap_relays: Vec<String>,
        inbox_relays: Vec<String>,
    ) -> Result<IdentityCreationResultFfi, MarmotKitError> {
        self.create_local_ready_identity(default_relays, bootstrap_relays, inbox_relays, None)
            .await
    }

    /// Create a generated identity whose first public kind-0 is `profile`,
    /// returning at durable local readiness like `create_identity_with_profile`.
    /// Use this when onboarding collects a name: publishing it afterwards with
    /// `publish_user_profile` would first expose the key-derived default to
    /// contacts. The returned profile is the stamped one that setup publishes.
    ///
    /// `inbox_relays` (default empty) sets the kind-10050 inbox list
    /// separately; empty declares `default_relays` in both lists.
    #[uniffi::method(default(inbox_relays = []))]
    pub async fn create_identity_with_initial_profile(
        &self,
        profile: UserProfileMetadataFfi,
        default_relays: Vec<String>,
        bootstrap_relays: Vec<String>,
        inbox_relays: Vec<String>,
    ) -> Result<IdentityCreationResultFfi, MarmotKitError> {
        self.create_local_ready_identity(
            default_relays,
            bootstrap_relays,
            inbox_relays,
            Some(UserProfileMetadata::from(profile)),
        )
        .await
    }

    /// Read setup readiness without performing network I/O.
    pub fn account_setup_readiness(
        &self,
        account_ref: String,
    ) -> Result<AccountSetupReadinessFfi, MarmotKitError> {
        Ok(self.runtime.account_setup_readiness(&account_ref)?.into())
    }

    /// Log in with an existing identity. `identity` can be an `nsec` (private
    /// key) for a local-signing account, or an `npub` to track a public
    /// identity without local signing.
    ///
    /// `inbox_relays` (default empty) sets the kind-10050 inbox list
    /// separately; empty declares `default_relays` in both lists.
    ///
    /// It keeps running when the call is cancelled, so an interrupted setup
    /// still completes or rolls back.
    #[uniffi::method(default(inbox_relays = []))]
    #[marmot_uniffi_macros::survives_cancellation]
    pub async fn login(
        &self,
        identity: String,
        default_relays: Vec<String>,
        bootstrap_relays: Vec<String>,
        inbox_relays: Vec<String>,
    ) -> Result<AccountSummaryFfi, MarmotKitError> {
        let (public_identity, import_nsec) = if marmot_app::is_nostr_secret(&identity) {
            (None, Some(Zeroizing::new(identity)))
        } else {
            (Some(identity), None)
        };
        let request = AccountSetupRequest {
            identity: public_identity,
            import_nsec,
            default_relays: endpoints(&default_relays),
            bootstrap_relays: endpoints(&bootstrap_relays),
            inbox_relays: endpoints(&inbox_relays),
            discovery_relays: self.app.discovery_indexer_relays(),
            publish_missing_relay_lists: true,
            publish_initial_key_package: true,
        };
        let result = self.runtime.create_or_import_account(request).await?;
        Ok(AccountSummaryFfi {
            label: result.account.label,
            account_id_hex: result.account.account_id_hex,
            local_signing: result.account.local_signing,
            external_signing: result.account.external_signing,
            signed_out: result.account.signed_out,
            running: true,
            unlinked: result.account.unlinked,
        })
    }

    /// Log in with an identity supplied as a NIP-49 `ncryptsec` backup plus
    /// passphrase: the encrypted counterpart of `login` with an nsec.
    ///
    /// An ambiguous partial setup reports `AccountSetupRecoveryRequired`, which
    /// the caller handles with `login_recovering_incomplete_setup_encrypted`.
    /// `inbox_relays` (default empty) sets the kind-10050 inbox list separately;
    /// empty declares `default_relays` in both lists.
    ///
    /// It keeps running when the call is cancelled, so an interrupted setup
    /// still completes or rolls back.
    #[uniffi::method(default(inbox_relays = []))]
    #[marmot_uniffi_macros::survives_cancellation]
    pub async fn login_encrypted(
        &self,
        ncryptsec: String,
        passphrase: String,
        default_relays: Vec<String>,
        bootstrap_relays: Vec<String>,
        inbox_relays: Vec<String>,
    ) -> Result<AccountSummaryFfi, MarmotKitError> {
        let request = AccountSetupRequest {
            identity: None,
            import_nsec: None,
            default_relays: endpoints(&default_relays),
            bootstrap_relays: endpoints(&bootstrap_relays),
            inbox_relays: endpoints(&inbox_relays),
            discovery_relays: self.app.discovery_indexer_relays(),
            publish_missing_relay_lists: true,
            publish_initial_key_package: true,
        };
        let result = self
            .runtime
            .login_encrypted(
                Zeroizing::new(ncryptsec),
                Zeroizing::new(passphrase),
                request,
            )
            .await?;
        Ok(AccountSummaryFfi {
            label: result.account.label,
            account_id_hex: result.account.account_id_hex,
            local_signing: result.account.local_signing,
            external_signing: result.account.external_signing,
            signed_out: result.account.signed_out,
            running: true,
            unlinked: result.account.unlinked,
        })
    }

    /// Remove only the legacy ambiguous partial-account shape so a subsequent
    /// `login` with the same nsec can recreate it. The acknowledgement is
    /// required because old local state cannot prove that no KeyPackage was
    /// exposed before its stable slot was lost.
    pub async fn reset_incomplete_account_setup(
        &self,
        nsec: String,
        acknowledge_possible_key_package_orphan: bool,
    ) -> Result<(), MarmotKitError> {
        let nsec = Zeroizing::new(nsec);
        self.runtime
            .reset_incomplete_account_setup(nsec.as_str(), acknowledge_possible_key_package_orphan)
            .await?;
        Ok(())
    }

    /// Consent-gated one-call recovery for installations stranded before MDK
    /// had durable account-setup journals. This validates the same nsec,
    /// removes only the recognized ambiguous partial shape, preserves an
    /// existing account-id Keychain credential, and immediately retries login.
    ///
    /// `inbox_relays` (default empty) sets the kind-10050 inbox list
    /// separately; empty declares `default_relays` in both lists.
    ///
    /// It keeps running when the call is cancelled, so an interrupted setup
    /// still completes or rolls back.
    #[uniffi::method(default(inbox_relays = []))]
    #[marmot_uniffi_macros::survives_cancellation]
    pub async fn login_recovering_incomplete_setup(
        &self,
        nsec: String,
        default_relays: Vec<String>,
        bootstrap_relays: Vec<String>,
        acknowledge_possible_key_package_orphan: bool,
        inbox_relays: Vec<String>,
    ) -> Result<AccountSummaryFfi, MarmotKitError> {
        if !marmot_app::is_nostr_secret(&nsec) {
            return Err(MarmotKitError::InvalidIdentity {
                details: "incomplete setup recovery requires an nsec".into(),
            });
        }
        let request = AccountSetupRequest {
            identity: None,
            import_nsec: Some(Zeroizing::new(nsec)),
            default_relays: endpoints(&default_relays),
            bootstrap_relays: endpoints(&bootstrap_relays),
            inbox_relays: endpoints(&inbox_relays),
            discovery_relays: self.app.discovery_indexer_relays(),
            publish_missing_relay_lists: true,
            publish_initial_key_package: true,
        };
        let result = self
            .runtime
            .recover_incomplete_account_setup(request, acknowledge_possible_key_package_orphan)
            .await?;
        Ok(AccountSummaryFfi {
            label: result.account.label,
            account_id_hex: result.account.account_id_hex,
            local_signing: result.account.local_signing,
            external_signing: result.account.external_signing,
            signed_out: result.account.signed_out,
            running: true,
            unlinked: result.account.unlinked,
        })
    }

    /// [`Self::login_recovering_incomplete_setup`] for an identity supplied as
    /// a NIP-49 `ncryptsec` backup plus passphrase. Decryption runs off the
    /// async executor; a weak backup leaves the account at key security 0x00.
    #[uniffi::method(default(inbox_relays = []))]
    #[marmot_uniffi_macros::survives_cancellation]
    pub async fn login_recovering_incomplete_setup_encrypted(
        &self,
        ncryptsec: String,
        passphrase: String,
        default_relays: Vec<String>,
        bootstrap_relays: Vec<String>,
        acknowledge_possible_key_package_orphan: bool,
        inbox_relays: Vec<String>,
    ) -> Result<AccountSummaryFfi, MarmotKitError> {
        let request = AccountSetupRequest {
            identity: None,
            import_nsec: None,
            default_relays: endpoints(&default_relays),
            bootstrap_relays: endpoints(&bootstrap_relays),
            inbox_relays: endpoints(&inbox_relays),
            discovery_relays: self.app.discovery_indexer_relays(),
            publish_missing_relay_lists: true,
            publish_initial_key_package: true,
        };
        let result = self
            .runtime
            .recover_incomplete_account_setup_encrypted(
                Zeroizing::new(ncryptsec),
                Zeroizing::new(passphrase),
                request,
                acknowledge_possible_key_package_orphan,
            )
            .await?;
        Ok(AccountSummaryFfi {
            label: result.account.label,
            account_id_hex: result.account.account_id_hex,
            local_signing: result.account.local_signing,
            external_signing: result.account.external_signing,
            signed_out: result.account.signed_out,
            running: true,
            unlinked: result.account.unlinked,
        })
    }

    /// Log in with an external account signer such as Amber/NIP-55.
    ///
    /// MDK stores only the account public key and device-local database
    /// encryption material. All Nostr signing/decryption and MLS
    /// account-identity proof signing are routed through `signer`; apps must
    /// call this again after process restart before the external account can
    /// publish, decrypt welcomes, or start its worker.
    ///
    /// `inbox_relays` (default empty) sets the kind-10050 inbox list
    /// separately; empty declares `default_relays` in both lists.
    ///
    /// It keeps running when the call is cancelled, so an interrupted setup
    /// still completes or rolls back. It can then still ask the signer to sign;
    /// declining rolls the setup back.
    #[uniffi::method(default(inbox_relays = []))]
    #[marmot_uniffi_macros::survives_cancellation]
    pub async fn login_external_signer(
        &self,
        public_key: String,
        signer: std::sync::Arc<dyn ExternalAccountSignerFfi>,
        default_relays: Vec<String>,
        bootstrap_relays: Vec<String>,
        inbox_relays: Vec<String>,
    ) -> Result<AccountSummaryFfi, MarmotKitError> {
        let request = AccountSetupRequest {
            identity: None,
            import_nsec: None,
            default_relays: endpoints(&default_relays),
            bootstrap_relays: endpoints(&bootstrap_relays),
            inbox_relays: endpoints(&inbox_relays),
            discovery_relays: self.app.discovery_indexer_relays(),
            publish_missing_relay_lists: true,
            publish_initial_key_package: true,
        };
        let signer = ExternalAccountSignerAdapter::new(signer);
        let result = self
            .runtime
            .login_external_signer(public_key, signer, request)
            .await?;
        Ok(AccountSummaryFfi {
            label: result.account.label,
            account_id_hex: result.account.account_id_hex,
            local_signing: result.account.local_signing,
            external_signing: result.account.external_signing,
            signed_out: result.account.signed_out,
            running: true,
            unlinked: result.account.unlinked,
        })
    }

    /// Re-register an external signer for an already-known external account.
    ///
    /// This is the restore path after app/process restart. It does not create a
    /// new account; it only installs the signer callback so runtime work can
    /// resume for the account.
    pub async fn register_external_signer(
        &self,
        account_ref: String,
        signer: std::sync::Arc<dyn ExternalAccountSignerFfi>,
    ) -> Result<(), MarmotKitError> {
        self.runtime
            .register_external_signer(&account_ref, ExternalAccountSignerAdapter::new(signer))
            .await?;
        Ok(())
    }

    /// Re-activate a non-destructively signed-out local account. This clears
    /// the durable signed-out marker and starts the account worker again; relay
    /// list/key-package repair can still be driven by the existing publish
    /// commands after sign-in. It keeps running when the call is cancelled, so
    /// a setup the sign-out paused always carries on.
    #[marmot_uniffi_macros::survives_cancellation]
    pub async fn sign_in_account(
        &self,
        account_ref: String,
    ) -> Result<AccountSummaryFfi, MarmotKitError> {
        let account = self.runtime.sign_in_account(&account_ref).await?;
        Ok(AccountSummaryFfi {
            label: account.label,
            account_id_hex: account.account_id_hex,
            local_signing: account.local_signing,
            external_signing: account.external_signing,
            signed_out: account.signed_out,
            running: account.running,
            unlinked: account.unlinked,
        })
    }

    /// Publish (or re-publish) the NIP-65 and inbox relay lists for
    /// `account_ref`. Each call writes fresh replaceable events to the account
    /// relays and schedules public indexer copies when eligible, so call when
    /// the relay lists need publication rather than on every launch. Indexers
    /// are not advertised as account relays.
    ///
    /// `inbox_relays` (default empty) sets the kind-10050 inbox list
    /// separately; empty declares `default_relays` in both lists.
    #[uniffi::method(default(inbox_relays = []))]
    pub async fn publish_relay_lists(
        &self,
        account_ref: String,
        default_relays: Vec<String>,
        bootstrap_relays: Vec<String>,
        inbox_relays: Vec<String>,
    ) -> Result<(), MarmotKitError> {
        let bootstrap = marmot_app::AccountRelayListBootstrap::new(
            endpoints(&default_relays),
            endpoints(&bootstrap_relays),
        )
        .with_inbox_relays(endpoints(&inbox_relays))
        .with_indexer_relays(self.app.discovery_indexer_relays());
        self.app
            .publish_account_relay_lists(&account_ref, bootstrap)
            .await?;
        Ok(())
    }

    pub fn account_nip65_relays(&self, account_ref: String) -> Result<Vec<String>, MarmotKitError> {
        Ok(self.runtime.account_nip65_relays(&account_ref)?)
    }

    pub fn account_inbox_relays(&self, account_ref: String) -> Result<Vec<String>, MarmotKitError> {
        Ok(self.runtime.account_inbox_relays(&account_ref)?)
    }

    /// List the local and relay-discovered Marmot KeyPackage publications for
    /// `account_ref`. Relay-backed rows are the current winner per addressable
    /// slot in the validated fetch window.
    pub async fn account_key_packages(
        &self,
        account_ref: String,
        bootstrap_relays: Vec<String>,
    ) -> Result<Vec<conversions::AccountKeyPackageFfi>, MarmotKitError> {
        Ok(self
            .runtime
            .account_key_packages(&account_ref, endpoints(&bootstrap_relays))
            .await?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// Local-storage KeyPackage inventory with typed durable provenance.
    /// Does not wait for network startup or issue a directory query.
    /// Synchronous SQLCipher I/O on the calling thread; keep it off a UI or
    /// main thread.
    pub fn local_account_key_packages(
        &self,
        account_ref: String,
    ) -> Result<Vec<conversions::AccountKeyPackageInventoryEntryFfi>, MarmotKitError> {
        Ok(self
            .runtime
            .local_account_key_packages(&account_ref)?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// Fetch validated relay observations, then merge a fresh local snapshot.
    /// Empty `bootstrap_relays` remains network-enabled. On failure, keep the
    /// previously rendered local result.
    pub async fn refresh_account_key_packages(
        &self,
        account_ref: String,
        bootstrap_relays: Vec<String>,
    ) -> Result<Vec<conversions::AccountKeyPackageInventoryEntryFfi>, MarmotKitError> {
        Ok(self
            .runtime
            .refresh_account_key_packages(&account_ref, endpoints(&bootstrap_relays))
            .await?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// Observed relay history for `account_ref`: current and superseded
    /// kind-30443 events from one validated fetch window. Clients can pass a
    /// superseded event id and its source relays to the existing deletion API.
    pub async fn account_key_package_relay_events(
        &self,
        account_ref: String,
        bootstrap_relays: Vec<String>,
    ) -> Result<Vec<conversions::AccountKeyPackageRelayEventFfi>, MarmotKitError> {
        Ok(self
            .runtime
            .account_key_package_relay_events(&account_ref, endpoints(&bootstrap_relays))
            .await?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// Publish a new fresh KeyPackage for `account_ref`.
    pub async fn publish_new_key_package(
        &self,
        account_ref: String,
    ) -> Result<u64, MarmotKitError> {
        Ok(self.runtime.publish_new_key_package(&account_ref).await? as u64)
    }

    /// Rotate the account's KeyPackage: mint and publish a fresh one,
    /// superseding the current slot. This is the sanctioned repair for an
    /// epoch-stalled group. `publish_new_key_package` is the same
    /// operation under its legacy name.
    pub async fn rotate_key_package(&self, account_ref: String) -> Result<u64, MarmotKitError> {
        Ok(self.runtime.rotate_key_package(&account_ref).await? as u64)
    }

    /// Re-publish the latest cached KeyPackage when possible, otherwise
    /// publish a fresh one.
    pub async fn republish_key_package(&self, account_ref: String) -> Result<u64, MarmotKitError> {
        Ok(self.runtime.publish_key_package(&account_ref).await? as u64)
    }

    /// Publish a NIP-09 deletion for a KeyPackage event.
    pub async fn delete_account_key_package(
        &self,
        account_ref: String,
        event_id_hex: String,
        relays: Vec<String>,
    ) -> Result<u64, MarmotKitError> {
        Ok(self
            .runtime
            .delete_key_package(&account_ref, &event_id_hex, endpoints(&relays))
            .await? as u64)
    }

    /// Publish the new NIP-65 list to the account relays and public indexers.
    pub async fn set_account_nip65_relays(
        &self,
        account_ref: String,
        relays: Vec<String>,
        bootstrap_relays: Vec<String>,
    ) -> Result<conversions::AccountRelayListsFfi, MarmotKitError> {
        let status = self
            .runtime
            .set_account_nip65_relays_with_indexers(
                &account_ref,
                endpoints(&relays),
                endpoints(&bootstrap_relays),
                self.app.discovery_indexer_relays(),
            )
            .await?;
        Ok(status.into())
    }

    /// Publish the new inbox list to the account relays and public indexers.
    pub async fn set_account_inbox_relays(
        &self,
        account_ref: String,
        relays: Vec<String>,
        bootstrap_relays: Vec<String>,
    ) -> Result<conversions::AccountRelayListsFfi, MarmotKitError> {
        let status = self
            .runtime
            .set_account_inbox_relays_with_indexers(
                &account_ref,
                endpoints(&relays),
                endpoints(&bootstrap_relays),
                self.app.discovery_indexer_relays(),
            )
            .await?;
        Ok(status.into())
    }

    // -----------------------------------------------------------------------
    // Follows
    // -----------------------------------------------------------------------

    /// Return the complete locally cached kind-3 follow list for `account_ref`
    /// as canonical lowercase public-key hex strings.
    ///
    /// This is a synchronous, network-free read intended for profile screens
    /// and bulk membership checks. Follow/unfollow and directory refreshes
    /// update the cache before returning.
    pub fn account_follows(&self, account_ref: String) -> Result<Vec<String>, MarmotKitError> {
        Ok(self.runtime.account_follows(&account_ref)?)
    }

    /// Return whether `account_ref` currently follows `user_ref`, using the
    /// same local cache as [`Self::account_follows`]. `user_ref` accepts npub,
    /// hex, `nostr:npub…`, and Marmot profile links.
    pub fn is_following(
        &self,
        account_ref: String,
        user_ref: String,
    ) -> Result<bool, MarmotKitError> {
        let user = normalize_member_ref_ffi(&user_ref)?;
        Ok(self
            .runtime
            .is_following(&account_ref, &user.account_id_hex)?)
    }

    /// Follow `user_ref` while preserving every other entry in the account's
    /// current kind-3 contact list. Returns the complete updated list.
    ///
    /// This fetches the current replaceable event from the account's known
    /// outbox/default relays and appends one `p` tag; petnames, relay hints,
    /// other tags and the content are republished unchanged. If no current
    /// event can be established, it returns `FollowListUnavailable` rather
    /// than risking a destructive replacement. If the list has 2,048 follows
    /// or more, the most MDK reads from one list, it returns
    /// `FollowListTooLarge` and publishes nothing.
    pub async fn follow_user(
        &self,
        account_ref: String,
        user_ref: String,
    ) -> Result<Vec<String>, MarmotKitError> {
        let user = normalize_member_ref_ffi(&user_ref)?;
        Ok(self
            .runtime
            .follow_user(&account_ref, &user.account_id_hex)
            .await?)
    }

    /// Unfollow `user_ref` while preserving every other entry in the account's
    /// current kind-3 contact list. Returns the complete updated list.
    ///
    /// Removes only `user_ref`'s `p` tags and otherwise behaves as
    /// `follow_user`, including `FollowListUnavailable` and
    /// `FollowListTooLarge`.
    pub async fn unfollow_user(
        &self,
        account_ref: String,
        user_ref: String,
    ) -> Result<Vec<String>, MarmotKitError> {
        let user = normalize_member_ref_ffi(&user_ref)?;
        Ok(self
            .runtime
            .unfollow_user(&account_ref, &user.account_id_hex)
            .await?)
    }

    /// Export the active account's raw private key in canonical `nsec1...`
    /// bech32 form for an in-app key-backup display (mdk#543).
    ///
    /// SENSITIVE: revealing the raw key is logged to the per-account audit log
    /// and permanently marks the account's NIP-49 KEY_SECURITY_BYTE as 0x00
    /// ("handled insecurely"). The returned string is computed on demand and is
    /// never cached by the engine. The Rust runtime keeps the nsec in
    /// `Zeroizing<String>` until this UniFFI return boundary. UniFFI can lower
    /// only a plain `String`, so the final clone here is the intentional point
    /// where Rust's zeroizing guarantee stops; the caller should display the
    /// host-owned string transiently and drop it. Refuses unknown / public-only
    /// / cross-account refs via the existing keystore validation.
    pub fn reveal_nsec(&self, account_ref: String) -> Result<String, MarmotKitError> {
        let nsec = self
            .runtime
            .reveal_nsec(&account_ref, "marmot_uniffi::Marmot::reveal_nsec")?;
        Ok(nsec.to_string())
    }

    /// Export the active account's private key as a password-encrypted NIP-49
    /// `ncryptsec1...` bech32 backup string (mdk#544).
    ///
    /// SENSITIVE: the passphrase is accepted as an owned FFI string and zeroed
    /// on return by the Rust boundary. This cannot wipe the caller's original
    /// host-language string, which remains a separate host-side responsibility
    /// and should be kept transient. The encrypted export is logged to the
    /// per-account audit log, but unlike `reveal_nsec` it does not downgrade the
    /// account's NIP-49 KEY_SECURITY_BYTE because raw plaintext key material is
    /// not returned to the host app.
    pub fn export_encrypted_secret_key(
        &self,
        account_ref: String,
        passphrase: String,
    ) -> Result<String, MarmotKitError> {
        let passphrase = zeroize::Zeroizing::new(passphrase);
        Ok(self.runtime.export_encrypted_secret_key(
            &account_ref,
            passphrase.as_str(),
            "marmot_uniffi::Marmot::export_encrypted_secret_key",
        )?)
    }

    /// Publish Nostr kind:0 metadata with explicit caller-supplied relay
    /// overrides. Most app clients should use
    /// [`publish_user_profile_using_account_relays`](Self::publish_user_profile_using_account_relays)
    /// so relay selection remains owned by MDK. This override remains for
    /// diagnostics, tests, and specialized clients.
    ///
    /// The returned metadata is what marmot-app actually published (including
    /// preserved unknown fields and any merge defaults). Public indexers also
    /// receive a best-effort copy of the same event.
    pub async fn publish_user_profile(
        &self,
        account_ref: String,
        profile: UserProfileMetadataFfi,
        default_relays: Vec<String>,
        bootstrap_relays: Vec<String>,
    ) -> Result<UserProfileMetadataFfi, MarmotKitError> {
        let bootstrap = marmot_app::AccountRelayListBootstrap::new(
            endpoints(&default_relays),
            endpoints(&bootstrap_relays),
        )
        .with_indexer_relays(self.app.discovery_indexer_relays());
        let pushed = self
            .runtime
            .publish_user_profile(&account_ref, UserProfileMetadata::from(profile), bootstrap)
            .await?;
        Ok(pushed.into())
    }

    /// Publish Nostr kind:0 metadata using one coherent snapshot of the
    /// selected account's MDK-owned relay configuration. Public indexers also
    /// receive a best-effort copy of the same event.
    ///
    /// Published NIP-65 write relays are preferred. When that list is empty,
    /// remembered bootstrap relays are used; when bootstrap relays are absent,
    /// the account's default/publish list is the fallback. Invalid, unsafe, and
    /// retired endpoints are removed by the relay safety policy before any
    /// network work starts. No preceding [`account_relay_lists`](Self::account_relay_lists)
    /// call is needed.
    pub async fn publish_user_profile_using_account_relays(
        &self,
        account_ref: String,
        profile: UserProfileMetadataFfi,
    ) -> Result<UserProfileMetadataFfi, MarmotKitError> {
        let pushed = self
            .runtime
            .publish_user_profile_using_account_relays_and_indexers(
                &account_ref,
                UserProfileMetadata::from(profile),
                self.app.discovery_indexer_relays(),
            )
            .await?;
        Ok(pushed.into())
    }

    /// Upload a public raster profile image to Blossom with the account's
    /// signer. The returned HTTPS URL can be published as kind:0 `picture`.
    pub async fn upload_profile_image(
        &self,
        account_ref: String,
        data: Vec<u8>,
        media_type: String,
        blossom_server: Option<String>,
    ) -> Result<String, MarmotKitError> {
        Ok(self
            .runtime
            .upload_profile_image(&account_ref, data, &media_type, blossom_server.as_deref())
            .await?)
    }

    /// Fetch one untrusted kind:0 profile `picture` URL with MDK dial-safe
    /// HTTPS policy, address pinning, and bounded streaming.
    /// `profile_account_id_hex` owns the profile the URL came from. While
    /// `account_ref` blocks that account MDK dials nothing and fails with
    /// `HeldForBlockedAccount` (mdk#4230).
    pub async fn download_profile_image(
        &self,
        account_ref: String,
        profile_account_id_hex: String,
        url: String,
        max_bytes: u64,
    ) -> Result<Vec<u8>, MarmotKitError> {
        Ok(self
            .runtime
            .download_profile_image(&account_ref, &profile_account_id_hex, url, max_bytes)
            .await?)
    }
}

impl Marmot {
    async fn create_local_ready_identity(
        &self,
        default_relays: Vec<String>,
        bootstrap_relays: Vec<String>,
        inbox_relays: Vec<String>,
        initial_profile: Option<UserProfileMetadata>,
    ) -> Result<IdentityCreationResultFfi, MarmotKitError> {
        let request = AccountSetupRequest {
            identity: None,
            import_nsec: None,
            default_relays: endpoints(&default_relays),
            bootstrap_relays: endpoints(&bootstrap_relays),
            inbox_relays: endpoints(&inbox_relays),
            discovery_relays: self.app.discovery_indexer_relays(),
            publish_missing_relay_lists: true,
            publish_initial_key_package: true,
        };
        let result = match initial_profile {
            Some(profile) => {
                self.runtime
                    .create_identity_local_ready_with_initial_profile(request, profile)
                    .await?
            }
            None => self.runtime.create_identity_local_ready(request).await?,
        };
        let profile = result.profile.ok_or_else(|| MarmotKitError::Runtime {
            details: "generated profile is unavailable".into(),
        })?;
        Ok(IdentityCreationResultFfi {
            account: AccountSummaryFfi {
                label: result.account.label,
                account_id_hex: result.account.account_id_hex,
                local_signing: result.account.local_signing,
                external_signing: result.account.external_signing,
                signed_out: result.account.signed_out,
                running: true,
                unlinked: result.account.unlinked,
            },
            profile: profile.into(),
            readiness: result.readiness.into(),
        })
    }
}

#[cfg(test)]
mod tests {

    use marmot_account::AccountHome;
    use marmot_app::{AccountRelayListBootstrap, MarmotApp, npub_for_account_id};
    use nostr_sdk::local_relay::MockRelay;

    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    async fn generated_identity_result_returns_the_exact_local_profile_and_readiness() {
        let relay = MockRelay::run().await.expect("start mock relay");
        let relay_url = relay.url().await.to_string();
        let root = tempfile::tempdir().expect("tempdir");
        let app = MarmotApp::with_relay(root.path(), relay_url.clone());
        let runtime = app.runtime();
        let kit = Marmot { app, runtime };

        let created = kit
            .create_identity_with_profile(vec![relay_url.clone()], vec![relay_url], Vec::new())
            .await
            .expect("create generated identity at local readiness");

        assert_eq!(created.readiness, AccountSetupReadinessFfi::LocalReady);
        let cached = kit
            .app
            .directory()
            .directory_entry_for_account_id(&created.account.account_id_hex)
            .expect("read cached profile")
            .and_then(|entry| entry.profile)
            .expect("generated profile is locally durable");
        assert_eq!(created.profile.name, cached.name);
        assert_eq!(created.profile.display_name, cached.display_name);
        assert_eq!(created.profile.about, cached.about);
        assert_eq!(created.profile.picture, cached.picture);
        assert_eq!(created.profile.banner, cached.banner);
        assert_eq!(created.profile.nip05, cached.nip05);
        assert_eq!(created.profile.lud16, cached.lud16);
        kit.runtime.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn generated_identity_with_initial_profile_caches_the_selected_profile() {
        let relay = MockRelay::run().await.expect("start mock relay");
        let relay_url = relay.url().await.to_string();
        let root = tempfile::tempdir().expect("tempdir");
        let app = MarmotApp::with_relay(root.path(), relay_url.clone());
        let runtime = app.runtime();
        let kit = Marmot { app, runtime };

        let created = kit
            .create_identity_with_initial_profile(
                UserProfileMetadataFfi {
                    name: Some("Chosen Heron".into()),
                    display_name: Some("Chosen Heron".into()),
                    about: Some("first profile".into()),
                    picture: None,
                    banner: None,
                    nip05: None,
                    lud16: None,
                },
                vec![relay_url.clone()],
                vec![relay_url],
                Vec::new(),
            )
            .await
            .expect("create identity with a selected profile");

        assert_eq!(created.readiness, AccountSetupReadinessFfi::LocalReady);
        assert_eq!(created.profile.name.as_deref(), Some("Chosen Heron"));
        assert_eq!(
            created.profile.display_name.as_deref(),
            Some("Chosen Heron")
        );
        assert_eq!(created.profile.about.as_deref(), Some("first profile"));
        let cached = kit
            .app
            .directory()
            .directory_entry_for_account_id(&created.account.account_id_hex)
            .expect("read cached profile")
            .and_then(|entry| entry.profile)
            .expect("selected profile is locally durable");
        assert_eq!(cached.name.as_deref(), Some("Chosen Heron"));
        assert_ne!(cached.created_at, 0);
        kit.runtime.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn local_and_refresh_key_package_inventory_bindings() {
        let relay = MockRelay::run().await.expect("start mock relay");
        let relay_url = relay.url().await.to_string();
        let root = tempfile::tempdir().expect("tempdir");
        let app = MarmotApp::with_relays(root.path(), vec![relay_url.clone()]);
        let runtime = app.runtime();
        let kit = Marmot { app, runtime };
        let endpoint = TransportEndpoint(relay_url.clone());
        let account = kit
            .runtime
            .create_identity(marmot_app::AccountSetupRequest {
                default_relays: vec![endpoint.clone()],
                bootstrap_relays: vec![endpoint],
                publish_missing_relay_lists: true,
                publish_initial_key_package: true,
                ..marmot_app::AccountSetupRequest::default()
            })
            .await
            .expect("create identity");

        // One current KeyPackage per suite the device operates, each in its
        // own slot: `0x0001` and `0x0020` on the shipped default (#3973).
        let local = kit
            .local_account_key_packages(account.account.account_id_hex.clone())
            .expect("local inventory");
        assert_eq!(local.len(), 2);
        assert_ne!(
            local[0].record.key_package_id,
            local[1].record.key_package_id
        );
        for entry in &local {
            assert_eq!(
                entry.local_state,
                conversions::AccountKeyPackageLocalStateFfi::Current
            );
            assert!(entry.record.local);
            assert!(!entry.record.relay);
        }

        let refreshed = kit
            .refresh_account_key_packages(account.account.account_id_hex.clone(), vec![relay_url])
            .await
            .expect("explicit refresh");
        for entry in &local {
            let current = refreshed
                .iter()
                .find(|refreshed| {
                    refreshed.local_state == conversions::AccountKeyPackageLocalStateFfi::Current
                        && refreshed.record.key_package_id == entry.record.key_package_id
                })
                .expect("current row in each slot");
            assert!(current.record.local);
            assert_eq!(
                current.record.key_package_ref_hex,
                entry.record.key_package_ref_hex
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn follow_bindings_preserve_the_list_and_refresh_fast_reads() {
        let relay = MockRelay::run().await.expect("start mock relay");
        let relay_url = relay.url().await.to_string();
        let root = tempfile::tempdir().expect("tempdir");
        let home = AccountHome::open(root.path());
        let alice = home.create_account("alice").expect("create alice");
        let bob = home.create_account("bob").expect("create bob");
        let carol = home.create_account("carol").expect("create carol");
        let app = MarmotApp::with_relay(root.path(), relay_url.clone());
        let endpoint = TransportEndpoint(relay_url);
        let bootstrap =
            AccountRelayListBootstrap::new(vec![endpoint.clone()], vec![endpoint.clone()]);
        app.publish_account_follow_list(&alice.label, &[bob.account_id_hex.as_str()], bootstrap)
            .await
            .expect("seed follow list");

        let runtime = app.runtime();
        let kit = Marmot { app, runtime };
        let bob_npub = npub_for_account_id(&bob.account_id_hex).expect("bob npub");
        let carol_npub = npub_for_account_id(&carol.account_id_hex).expect("carol npub");

        let followed = kit
            .follow_user(alice.label.clone(), carol_npub)
            .await
            .expect("follow carol");
        let mut expected_follows = vec![bob.account_id_hex.clone(), carol.account_id_hex.clone()];
        expected_follows.sort();
        assert_eq!(followed, expected_follows);
        assert_eq!(
            kit.account_follows(alice.label.clone())
                .expect("cached follows"),
            followed
        );
        assert!(
            kit.is_following(alice.label.clone(), bob_npub.clone())
                .expect("bob membership")
        );
        assert!(
            kit.is_following(alice.label.clone(), carol.account_id_hex.clone())
                .expect("carol membership")
        );

        let remaining = kit
            .unfollow_user(alice.label.clone(), bob_npub)
            .await
            .expect("unfollow bob");
        assert_eq!(remaining, vec![carol.account_id_hex.clone()]);
        assert_eq!(
            kit.account_follows(alice.label.clone())
                .expect("updated cached follows"),
            remaining
        );
        assert!(
            !kit.is_following(alice.label, bob.account_id_hex)
                .expect("removed membership")
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn follow_binding_refuses_to_replace_an_unknown_list() {
        let relay = MockRelay::run().await.expect("start mock relay");
        let relay_url = relay.url().await.to_string();
        let root = tempfile::tempdir().expect("tempdir");
        let home = AccountHome::open(root.path());
        let alice = home.create_account("alice").expect("create alice");
        let bob = home.create_account("bob").expect("create bob");
        let app = MarmotApp::with_relay(root.path(), relay_url);
        let runtime = app.runtime();
        let kit = Marmot { app, runtime };

        let error = kit
            .follow_user(alice.label, bob.account_id_hex)
            .await
            .expect_err("missing current kind-3 must not be treated as empty");
        assert!(matches!(error, MarmotKitError::FollowListUnavailable));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn account_owned_profile_publish_binding_needs_no_relay_arguments() {
        let relay = MockRelay::run().await.expect("start mock relay");
        let relay_url = relay.url().await.to_string();
        let root = tempfile::tempdir().expect("tempdir");
        let app = MarmotApp::with_relays(root.path(), vec![relay_url.clone()]);
        let runtime = app.runtime();
        let kit = Marmot { app, runtime };
        let endpoint = TransportEndpoint(relay_url);
        let account = kit
            .runtime
            .create_identity(marmot_app::AccountSetupRequest {
                default_relays: vec![endpoint.clone()],
                bootstrap_relays: vec![endpoint],
                publish_missing_relay_lists: true,
                publish_initial_key_package: true,
                ..marmot_app::AccountSetupRequest::default()
            })
            .await
            .expect("create identity");

        let published = kit
            .publish_user_profile_using_account_relays(
                account.account.account_id_hex,
                UserProfileMetadataFfi {
                    display_name: Some("Account Owned".to_owned()),
                    ..UserProfileMetadataFfi::default()
                },
            )
            .await
            .expect("publish without a host relay-list read");

        assert_eq!(published.display_name.as_deref(), Some("Account Owned"));
    }
}
