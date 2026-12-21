//! The per-account choice to keep setup and public records off the
//! deployment's public indexers, and the destinations setup may contact.
//!
//! The saved choice is the only state that later work reads. Setup requests
//! can narrow it but never widen it, so a retry, resume or later login that
//! leaves the option at its default cannot undo a restriction.
use cgka_traits::TransportEndpoint;
use transport_nostr::RelayEndpointPolicy;

use crate::relay_repair::canonical_relay_key;
use crate::{AccountSetupRequest, AppError, MarmotApp};

/// A relay account setup may contact, with every reason it may do so.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountSetupDestination {
    pub endpoint: String,
    /// The account's published relay lists will name this relay.
    pub declared: bool,
    /// The host chose this relay for lookup or for the first publication.
    pub selected: bool,
    /// The deployment lists this relay as a public indexer, or did when an
    /// unfinished setup saved its relays. Without
    /// `declared` or `selected`, setup contacts it only for that reason.
    pub public_indexer: bool,
}

/// The relays an unfinished setup saved, by why it contacts them.
#[derive(Debug, Default)]
pub(crate) struct SavedSetupRelays {
    pub(crate) declared: Vec<String>,
    pub(crate) selected: Vec<String>,
    pub(crate) indexers: Vec<String>,
}

impl MarmotApp {
    /// Whether this account's setup and public records stay off the
    /// deployment's public indexers.
    pub fn account_selected_relays_only(&self, account_ref: &str) -> Result<bool, AppError> {
        Ok(self.account_home().selected_relays_only(account_ref)?)
    }

    /// Change where the account's later lookups and publications may go. A
    /// copy already being sent to an indexer when this returns may still finish.
    pub fn set_account_selected_relays_only(
        &self,
        account_ref: &str,
        selected_relays_only: bool,
    ) -> Result<(), AppError> {
        Ok(self
            .account_home()
            .set_selected_relays_only(account_ref, selected_relays_only)?)
    }

    /// Save a setup request's restriction before setup contacts any relay, and
    /// return the choice in force.
    pub(crate) fn restrict_account_to_selected_relays(
        &self,
        account_ref: &str,
        requested: bool,
    ) -> Result<bool, AppError> {
        if self.account_selected_relays_only(account_ref)? {
            return Ok(true);
        }
        if requested {
            self.set_account_selected_relays_only(account_ref, true)?;
        }
        Ok(requested)
    }

    /// Save a one-shot request's restriction and drop from the request
    /// everything a restricted account does not allow. Call it before setup
    /// contacts any relay.
    pub(crate) fn apply_selected_relays_only(
        &self,
        account_ref: &str,
        request: &mut AccountSetupRequest,
    ) -> Result<(), AppError> {
        request.selected_relays_only =
            self.restrict_account_to_selected_relays(account_ref, request.selected_relays_only)?;
        if request.selected_relays_only {
            // A lookup without relays would fall back to the app's own.
            if request.default_relays.is_empty() && request.bootstrap_relays.is_empty() {
                return Err(AppError::MissingDefaultRelays);
            }
            request.discovery_relays.clear();
            request.publish_missing_relay_lists = false;
        }
        Ok(())
    }

    /// Whether the account may use public indexers. An unreadable choice
    /// counts as restricted.
    pub(crate) fn account_allows_public_indexers(&self, account_ref: &str) -> bool {
        match self.account_selected_relays_only(account_ref) {
            Ok(selected_relays_only) => !selected_relays_only,
            Err(error) => {
                tracing::warn!(
                    target: "marmot_app::selected_relays",
                    method = "account_allows_public_indexers",
                    error_kind = error.privacy_safe_kind(),
                    "could not read the account's relay choice; leaving out public indexers"
                );
                false
            }
        }
    }

    /// Every relay setup may contact for these choices, without contacting
    /// any. Relays the dial policy refuses are left out. For an account that
    /// already exists, `account_ref` adds what an earlier setup call saved,
    /// because a resumed setup uses those relays and that restriction. Setup
    /// can add only relays named by the account's own published relay lists,
    /// which nobody knows before the first lookup.
    pub fn account_setup_destinations(
        &self,
        account_ref: Option<&str>,
        mut declared_relays: Vec<TransportEndpoint>,
        mut selected_relays: Vec<TransportEndpoint>,
        mut selected_relays_only: bool,
    ) -> Result<Vec<AccountSetupDestination>, AppError> {
        let mut indexer_relays = self.discovery_indexer_relays();
        if let Some(account_ref) = account_ref {
            let saved = self.saved_setup_relays(account_ref)?;
            declared_relays.extend(saved.declared.into_iter().map(TransportEndpoint));
            selected_relays.extend(saved.selected.into_iter().map(TransportEndpoint));
            // The deployment may have changed since setup saved its indexers.
            indexer_relays.extend(saved.indexers.into_iter().map(TransportEndpoint));
            selected_relays_only |= self.account_selected_relays_only(account_ref)?;
        }
        let indexers = self.dialable_endpoints(indexer_relays);
        let mut destinations: Vec<AccountSetupDestination> = Vec::new();
        let mut add = |endpoint: String, declared: bool, selected: bool| {
            if let Some(known) = destinations.iter_mut().find(|d| d.endpoint == endpoint) {
                known.declared |= declared;
                known.selected |= selected;
            } else {
                destinations.push(AccountSetupDestination {
                    public_indexer: indexers.contains(&endpoint),
                    endpoint,
                    declared,
                    selected,
                });
            }
        };
        for endpoint in self.dialable_endpoints(declared_relays) {
            add(endpoint, true, false);
        }
        for endpoint in self.dialable_endpoints(selected_relays) {
            add(endpoint, false, true);
        }
        if !selected_relays_only {
            for endpoint in indexers.clone() {
                add(endpoint, false, false);
            }
        }
        Ok(destinations)
    }

    /// Endpoints the dial policy allows, spelled the way relay URLs compare.
    fn dialable_endpoints(&self, endpoints: Vec<TransportEndpoint>) -> Vec<String> {
        self.inner
            .relay_plane
            .classify_relay_endpoints(endpoints.into_iter().map(|e| e.0).collect())
            .into_iter()
            .filter(|c| c.policy == RelayEndpointPolicy::Allowed)
            .map(|c| canonical_relay_key(&c.endpoint))
            .collect()
    }
}
