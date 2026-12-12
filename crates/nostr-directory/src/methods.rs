//! The directory's fetches and public API on [`Directory`]: relay-list and
//! profile/key-package/follow-list fetches and the `directory_*`/
//! `*_user_directory` methods. `MarmotApp`'s public versions are delegates in
//! `directory_delegates.rs`. Entry reads and writes, ingest and
//! record hydration are the store, in `directory/store.rs`. The stateless
//! record types and helpers these build on live in
//! [`crate::records`]. The cache lifecycle is in
//! [`crate::directory_resources`], and publishing the account's own profile and
//! follow list is in [`crate::profile_publication`].

use crate::error::{DirectoryError, blocking_directory_task};
use std::collections::{BTreeMap, HashMap, HashSet};

use cgka_traits::TransportEndpoint;
use nostr_sdk::prelude::PublicKey;
use transport_nostr_adapter::{
    KIND_MARMOT_INBOX_RELAY_LIST, KIND_MARMOT_KEY_PACKAGE, KIND_NIP65_RELAY_LIST,
};

use super::Directory;
use super::observer::{DirectoryObservation, DirectoryObserver, ObservedFamily, ObservedUnit};
use super::resources::DirectoryResources;
use crate::ids::parse_account_id_hex;
use crate::published_records::{
    AccountKeyPackageSlots, KEY_PACKAGE_READ_PAGE,
    account_key_package_slots_from_records_with_secondary, fresh_or_cached_key_package,
    fresh_relay_list_status_from_records, key_package_queries, merge_relay_list_status,
    relay_list_queries,
};
use crate::records::{
    CachedIdentityProjection, CurrentFollowList, FetchedFollowList, MAX_CACHED_IDENTITY_PAGE_SIZE,
    UserDirectoryRecord, UserDirectoryRefresh, UserDirectorySearch, UserDirectorySearchResult,
    UserProfileMetadata, cached_identity_projection, display_name_for_profile,
    latest_current_follow_list_from_records, latest_follow_list_from_records,
    latest_fresh_profiles_from_records, upsert_newer_directory_entry,
    user_directory_record_from_public, user_record_match,
};
use crate::{
    AccountRelayListStatus, FetchedKeyPackage, KIND_NOSTR_CONTACT_LIST, KIND_NOSTR_METADATA,
    MissingRelayListKind, push_unique_strings,
};
use crate::{
    DirectoryCache, hydrate_directory_record, plan_directory_sync, sort_user_search_results,
};
use transport_nostr::DirectorySyncPlan;
use transport_nostr::{DirectoryEventQuery, DirectoryRelayEventRecord as RelayEventRecord};

pub(crate) const USER_DIRECTORY_SEARCH_MAX_VISITED: usize = 8192;
pub const USER_DIRECTORY_SEARCH_MAX_FRONTIER: usize = 4096;

impl<R: DirectoryResources + DirectoryObserver> Directory<R> {
    /// Resolve batched profile names with first-cache precedence, then local labels.
    /// Shared profiles replace cached profiles only when strictly newer.
    pub fn display_names_for_account_ids(
        &self,
        account_id_hexes: &[String],
    ) -> Result<HashMap<String, String>, DirectoryError> {
        let mut account_ids = account_id_hexes
            .iter()
            .map(|account_id| parse_account_id_hex(account_id))
            .collect::<Result<Vec<_>, _>>()?;
        account_ids.sort();
        account_ids.dedup();
        if account_ids.is_empty() {
            return Ok(HashMap::new());
        }

        let caches = self.resources.current_caches()?;
        let shared_storage = self.resources.shared_storage()?;
        let local_accounts = self.local_accounts_by_id()?;
        let mut profiles = HashMap::<String, Option<UserProfileMetadata>>::new();
        let mut missing = account_ids.clone();
        for cache in caches {
            profiles.extend(cache.profiles_for_ids(&missing)?);
            // The first cache row wins even when it contains no profile.
            missing.retain(|id| !profiles.contains_key(id));
            if missing.is_empty() {
                break;
            }
        }
        for record in shared_storage.directory_profiles_for_ids(&account_ids)? {
            let Some(json) = record.profile_json else {
                continue;
            };
            let candidate: UserProfileMetadata = serde_json::from_str(&json)?;
            let profile = profiles.entry(record.account_id_hex).or_default();
            // Match select_newer_directory_entry: account-cache ties win.
            if profile
                .as_ref()
                .is_none_or(|current| candidate.created_at > current.created_at)
            {
                *profile = Some(candidate);
            }
        }
        let mut names = HashMap::new();

        for account_id in account_ids {
            if let Some(name) =
                display_name_for_profile(profiles.get(&account_id).and_then(Option::as_ref))
            {
                names.insert(account_id, name);
                continue;
            }
            if let Some(name) = local_accounts.get(&account_id) {
                names.insert(account_id, name.label.clone());
            }
        }

        Ok(names)
    }

    pub async fn fetch_account_relay_list_status_for_account_id(
        &self,
        account_id_hex: &str,
        bootstrap_relays: Vec<TransportEndpoint>,
    ) -> Result<AccountRelayListStatus, DirectoryError> {
        self.fetch_relay_list_status(account_id_hex, bootstrap_relays)
            .await
    }

    pub(crate) async fn fetch_relay_list_status(
        &self,
        account_id_hex: &str,
        bootstrap_relays: Vec<TransportEndpoint>,
    ) -> Result<AccountRelayListStatus, DirectoryError> {
        self.fetch_relay_list_status_with_cap(account_id_hex, bootstrap_relays, None)
            .await
    }

    pub(crate) async fn fetch_relay_list_status_with_cap(
        &self,
        account_id_hex: &str,
        bootstrap_relays: Vec<TransportEndpoint>,
        cap: Option<usize>,
    ) -> Result<AccountRelayListStatus, DirectoryError> {
        let public_key =
            PublicKey::parse(account_id_hex).map_err(|_| DirectoryError::InvalidPublicKey)?;
        let account_id_hex = public_key.to_hex();
        let mut bootstrap_relays = self.directory_source_relays(&bootstrap_relays);
        if let Some(cap) = cap {
            bootstrap_relays.truncate(cap);
        }
        let freshness = self.directory_freshness();
        let records = self
            .relay_plane
            .fetch_directory_events(
                bootstrap_relays.clone(),
                relay_list_queries(account_id_hex.clone()),
            )
            .await
            .map_err(|e| DirectoryError::RelayDirectory(format!("fetch relay lists: {e}")))?;
        let selection = fresh_relay_list_status_from_records(&account_id_hex, records, freshness);
        let cached = {
            let directory = self.clone();
            let account_id = account_id_hex.clone();
            blocking_directory_task(move || directory.cached_relay_list_status(&account_id)).await?
        };
        // The one-hop diagnostic and target-aware resolver share the same
        // per-kind anti-clobber rule; observing an older record is not freshness.
        let mut status = merge_relay_list_status(cached, selection.value);
        if status.bootstrap_relays.is_empty() {
            status.bootstrap_relays = bootstrap_relays
                .iter()
                .map(|endpoint| endpoint.0.clone())
                .collect();
        }
        {
            let directory = self.clone();
            let account_id = account_id_hex.clone();
            let remembered = status.clone();
            blocking_directory_task(move || {
                directory.remember_directory_relay_lists(&account_id, &remembered)
            })
            .await?;
        }
        Ok(status)
    }

    /// Resolve an account's relay metadata through its advertised NIP-65
    /// write relays before treating a kind-10050 inbox list as absent.
    ///
    /// The explicit fetch API above intentionally remains a one-hop diagnostic
    /// primitive. Production account setup uses this target-aware wrapper so a
    /// discovery relay (`D`) can point at an outbox (`W`) that owns the current
    /// inbox declaration. If the second hop fails, already-observed positive
    /// inbox metadata remains usable; an empty first hop is not promoted into
    /// authoritative absence.
    pub async fn resolve_account_relay_list_status_for_account_id(
        &self,
        account_id_hex: &str,
        discovery_relays: Vec<TransportEndpoint>,
    ) -> Result<AccountRelayListStatus, DirectoryError> {
        let public_key =
            PublicKey::parse(account_id_hex).map_err(|_| DirectoryError::InvalidPublicKey)?;
        let account_id_hex = public_key.to_hex();
        let discovery_relays = self.directory_source_relays(&discovery_relays);
        let freshness = self.directory_freshness();
        let cached = {
            let directory = self.clone();
            let account_id = account_id_hex.clone();
            blocking_directory_task(move || directory.cached_relay_list_status(&account_id)).await?
        };
        let first = self
            .relay_plane
            .fetch_directory_events_with_completion(
                discovery_relays.clone(),
                relay_list_queries(account_id_hex.clone()),
            )
            .await
            .map_err(|e| DirectoryError::RelayDirectory(format!("fetch relay lists: {e}")))?;
        let mut records = first.records;
        let first_observed =
            fresh_relay_list_status_from_records(&account_id_hex, records.clone(), freshness).value;
        let observed_outboxes = first_observed.nip65.created_at > 0;
        let first_hop = merge_relay_list_status(cached.clone(), first_observed);
        let outbox_relays = self.relay_plane.retain_safe_discovered_endpoints(
            first_hop
                .nip65
                .relays
                .iter()
                .cloned()
                .map(TransportEndpoint)
                .collect(),
            "account inbox outbox discovery",
        );
        let mut complete = first.complete;
        if !outbox_relays.is_empty() {
            match self
                .relay_plane
                .fetch_directory_events_with_completion(
                    outbox_relays,
                    relay_list_queries(account_id_hex.clone()),
                )
                .await
            {
                Ok(second) => {
                    // Once freshly observed NIP-65 metadata identifies the
                    // account's outboxes, their completed read establishes inbox
                    // absence; an unavailable discovery indexer cannot veto it.
                    // Cached-only outboxes may be stale and prove nothing.
                    complete = second.complete && (complete || observed_outboxes);
                    records.extend(second.records);
                }
                Err(_) => complete = false,
            }
        }

        let observed = fresh_relay_list_status_from_records(&account_id_hex, records, freshness);
        // A rejected future-dated declaration is not evidence of absence.
        complete &= !observed.rejected_future;
        let mut status = merge_relay_list_status(cached, observed.value);
        // Persist signed observations (including explicit-empty lists) and
        // valid cached metadata even when discovery was incomplete. Do not
        // durably turn the caller's discovery fallback into claimed account
        // metadata merely because a lookup failed.
        if status.nip65.created_at > 0 || status.inbox.created_at > 0 {
            let directory = self.clone();
            let account_id = account_id_hex.clone();
            let remembered = status.clone();
            blocking_directory_task(move || {
                directory.remember_directory_relay_lists(&account_id, &remembered)
            })
            .await?;
        }
        if status.bootstrap_relays.is_empty() {
            status.bootstrap_relays = discovery_relays
                .iter()
                .map(|endpoint| endpoint.0.clone())
                .collect();
        }

        let explicit_empty = (status.nip65.created_at > 0 && status.nip65.relays.is_empty())
            || (status.inbox.created_at > 0 && status.inbox.relays.is_empty());
        let uncertain_absence =
            !complete && (status.nip65.relays.is_empty() || status.inbox.relays.is_empty());
        if uncertain_absence {
            return Err(DirectoryError::DirectoryLookupIncomplete(account_id_hex));
        }
        if explicit_empty {
            return Err(DirectoryError::MissingRelayLists(status.missing.clone()));
        }
        Ok(status)
    }

    pub async fn fetch_current_account_relay_list_status_for_account_id(
        &self,
        account_id_hex: &str,
        bootstrap_relays: Vec<TransportEndpoint>,
        required_list_kind: Option<&str>,
    ) -> Result<Option<AccountRelayListStatus>, DirectoryError> {
        let observation = self.resources.begin(
            ObservedFamily::Directory,
            "relay_list",
            ObservedUnit::Attempt,
        );
        let result = self
            .fetch_current_account_relay_list_status_for_account_id_unobserved(
                account_id_hex,
                bootstrap_relays,
                required_list_kind,
            )
            .await;
        if let Some(observation) = observation {
            observation.directory_sample(
                match &result {
                    Ok((Some(_), _)) => "success",
                    Ok((None, _)) => "empty",
                    Err(_) => "failure",
                },
                // Failed fetches have no result provenance; classify the network attempt.
                result.as_ref().map_or("network", |(_, source)| *source),
                1,
            );
            observation.discard();
        }
        result.map(|(status, _)| status)
    }

    async fn fetch_current_account_relay_list_status_for_account_id_unobserved(
        &self,
        account_id_hex: &str,
        bootstrap_relays: Vec<TransportEndpoint>,
        required_list_kind: Option<&str>,
    ) -> Result<(Option<AccountRelayListStatus>, &'static str), DirectoryError> {
        let public_key =
            PublicKey::parse(account_id_hex).map_err(|_| DirectoryError::InvalidPublicKey)?;
        let account_id_hex = public_key.to_hex();
        let required_list_kind = match required_list_kind {
            Some("nip65") => Some(KIND_NIP65_RELAY_LIST),
            Some("inbox") => Some(KIND_MARMOT_INBOX_RELAY_LIST),
            Some(other) => {
                return Err(DirectoryError::RelayDirectory(format!(
                    "unsupported relay list type: {other}"
                )));
            }
            None => None,
        };
        let bootstrap_relays = self.directory_source_relays(&bootstrap_relays);
        let freshness = self.directory_freshness();
        let records = self
            .relay_plane
            .fetch_directory_events(
                bootstrap_relays.clone(),
                relay_list_queries(account_id_hex.clone()),
            )
            .await
            .map_err(|e| DirectoryError::RelayDirectory(format!("fetch relay lists: {e}")))?;
        let observed_nip65 = records.iter().any(|record| {
            record.event.pubkey == account_id_hex
                && record.event.kind == KIND_NIP65_RELAY_LIST
                && freshness.accepts(record)
        });
        let observed_inbox = records.iter().any(|record| {
            record.event.pubkey == account_id_hex
                && record.event.kind == KIND_MARMOT_INBOX_RELAY_LIST
                && freshness.accepts(record)
        });
        let has_required_list = match required_list_kind {
            Some(KIND_NIP65_RELAY_LIST) => observed_nip65,
            Some(KIND_MARMOT_INBOX_RELAY_LIST) => observed_inbox,
            Some(_) => false,
            None => observed_nip65 || observed_inbox,
        };
        if !has_required_list {
            return Ok((None, "network"));
        }
        let selection = fresh_relay_list_status_from_records(&account_id_hex, records, freshness);
        let mut status = selection.value;
        let cached = {
            let directory = self.clone();
            let account_id = account_id_hex.clone();
            blocking_directory_task(move || directory.cached_relay_list_status(&account_id)).await?
        };
        let source = if (!observed_nip65 && cached.nip65.created_at > 0)
            || (!observed_inbox && cached.inbox.created_at > 0)
            || cached
                .bootstrap_relays
                .iter()
                .any(|relay| !status.bootstrap_relays.contains(relay))
        {
            "mixed"
        } else {
            "network"
        };
        if !observed_nip65 {
            status.nip65 = cached.nip65;
        }
        if !observed_inbox {
            status.inbox = cached.inbox;
        }
        push_unique_strings(&mut status.bootstrap_relays, cached.bootstrap_relays);
        if status.bootstrap_relays.is_empty() {
            status.bootstrap_relays = bootstrap_relays
                .iter()
                .map(|endpoint| endpoint.0.clone())
                .collect();
        }
        status.refresh();
        {
            let directory = self.clone();
            let account_id = account_id_hex.clone();
            let remembered = status.clone();
            blocking_directory_task(move || {
                directory.remember_directory_relay_lists(&account_id, &remembered)
            })
            .await?;
        }
        Ok((Some(status), source))
    }

    /// Fetch the account's own current published kind:0 profile metadata from
    /// the selected relays.
    ///
    /// kind:0 is a replaceable event, so a fresh publish overwrites the prior
    /// one entirely. Callers that perform partial updates (CLI `profile
    /// update`) must read the current value here and overlay only the fields
    /// they intend to change, otherwise unset fields are silently wiped. The
    /// shape mirrors [`Self::fetch_current_account_relay_list_status_for_account_id`]:
    /// returns `Ok(None)` when the selected relays hold no fresh profile event
    /// for the account so the caller can refuse to clobber an unconfirmed
    /// remote state instead of publishing a partial replacement. The fetched
    /// profile is cached in the local directory on success.
    pub async fn fetch_current_user_profile_for_account_id(
        &self,
        account_id_hex: &str,
        bootstrap_relays: Vec<TransportEndpoint>,
    ) -> Result<Option<UserProfileMetadata>, DirectoryError> {
        let observation =
            self.resources
                .begin(ObservedFamily::Directory, "profile", ObservedUnit::Attempt);
        let result = self
            .fetch_current_user_profile_for_account_id_unobserved(account_id_hex, bootstrap_relays)
            .await;
        if let Some(observation) = observation {
            observation.directory_sample(
                match &result {
                    Ok(Some(_)) => "success",
                    Ok(None) => "empty",
                    Err(_) => "failure",
                },
                "network",
                1,
            );
            observation.discard();
        }
        result
    }

    async fn fetch_current_user_profile_for_account_id_unobserved(
        &self,
        account_id_hex: &str,
        bootstrap_relays: Vec<TransportEndpoint>,
    ) -> Result<Option<UserProfileMetadata>, DirectoryError> {
        let public_key =
            PublicKey::parse(account_id_hex).map_err(|_| DirectoryError::InvalidPublicKey)?;
        let account_id_hex = public_key.to_hex();
        let source_relays = self.directory_source_relays(&bootstrap_relays);
        let records = self
            .fetch_events_for_account_ids(
                std::slice::from_ref(&account_id_hex),
                KIND_NOSTR_METADATA,
                &source_relays,
            )
            .await?;
        let profiles =
            latest_fresh_profiles_from_records(records, self.directory_freshness()).value;
        let Some(profile) = profiles.get(&account_id_hex).cloned() else {
            return Ok(None);
        };
        {
            let directory = self.clone();
            let account_id = account_id_hex.clone();
            let remembered = profile.clone();
            blocking_directory_task(move || {
                directory.remember_directory_profile_if_newer(&account_id, &remembered)
            })
            .await?;
        }
        Ok(Some(profile))
    }

    pub async fn fetch_latest_key_package_for_account_id(
        &self,
        account_id_hex: &str,
        bootstrap_relays: Vec<TransportEndpoint>,
    ) -> Result<FetchedKeyPackage, DirectoryError> {
        let observation = self.resources.begin(
            ObservedFamily::Directory,
            "key_package",
            ObservedUnit::Attempt,
        );
        let result = self
            .fetch_latest_key_package_for_account_id_unobserved(account_id_hex, bootstrap_relays)
            .await;
        if let Some(observation) = observation {
            observation.directory_sample(
                match &result {
                    Ok(_) => "success",
                    Err(DirectoryError::MissingKeyPackage { .. }) => "empty",
                    Err(DirectoryError::InvalidKeyPackageEvent(_)) => "invalid",
                    Err(_) => "failure",
                },
                // Failed fetches have no result provenance; classify the network attempt.
                result.as_ref().map_or("network", |(_, source)| *source),
                1,
            );
            observation.discard();
        }
        result.map(|(fetched, _)| fetched)
    }
    async fn fetch_latest_key_package_for_account_id_unobserved(
        &self,
        account_id_hex: &str,
        bootstrap_relays: Vec<TransportEndpoint>,
    ) -> Result<(FetchedKeyPackage, &'static str), DirectoryError> {
        // The incomplete outcome names the canonical account, even for an npub.
        let account_id_hex = parse_account_id_hex(account_id_hex)?;
        tokio::time::timeout(
            std::time::Duration::from_secs(50),
            self.fetch_latest_key_package_for_account_id_bounded(&account_id_hex, bootstrap_relays),
        )
        .await
        .map_err(|_| DirectoryError::DirectoryLookupIncomplete(account_id_hex))?
    }

    async fn fetch_latest_key_package_for_account_id_bounded(
        &self,
        account_id_hex: &str,
        bootstrap_relays: Vec<TransportEndpoint>,
    ) -> Result<(FetchedKeyPackage, &'static str), DirectoryError> {
        // Normalize the identifier to canonical hex up front. The relay *queries*
        // below re-parse internally, but the KeyPackage record filter compares
        // `event.pubkey` (always hex) against this string verbatim — so an npub
        // arg would resolve the relay list yet silently drop every KeyPackage
        // record (hex != npub), surfacing a bogus `MissingKeyPackage` for an
        // account that has one. Canonicalizing here makes the arg accept npub or
        // hex consistently across query and filter.
        let canonical = PublicKey::parse(account_id_hex)
            .map_err(|_| DirectoryError::InvalidPublicKey)?
            .to_hex();
        let account_id_hex = canonical.as_str();
        let discovery_relays = self.directory_source_relays(&bootstrap_relays);
        let has_explicit_bootstrap_relays = !bootstrap_relays.is_empty();
        let mut relay_lists = if has_explicit_bootstrap_relays {
            self.fetch_relay_list_status(account_id_hex, bootstrap_relays)
                .await?
        } else {
            let directory = self.clone();
            let account_id = account_id_hex.to_owned();
            blocking_directory_task(move || directory.cached_relay_list_status(&account_id)).await?
        };
        if !has_explicit_bootstrap_relays && relay_lists.nip65.relays.is_empty() {
            let source_relays = self.directory_source_relays(&[]);
            if !source_relays.is_empty() {
                relay_lists = self
                    .fetch_relay_list_status(account_id_hex, source_relays)
                    .await?;
            }
        }
        {
            let directory = self.clone();
            let account_id = account_id_hex.to_owned();
            let remembered = relay_lists.clone();
            blocking_directory_task(move || {
                directory.remember_directory_relay_lists(&account_id, &remembered)
            })
            .await?;
        }
        let mut source_relays = self.relay_plane.retain_safe_discovered_endpoints(
            relay_lists
                .nip65
                .relays
                .iter()
                .cloned()
                .map(TransportEndpoint)
                .collect(),
            "key package directory fetch",
        );
        if source_relays.is_empty() {
            source_relays = self.directory_source_relays(&[]);
        }
        if source_relays.is_empty() {
            return Err(DirectoryError::MissingRelayLists(vec![
                MissingRelayListKind::Nip65,
            ]));
        }
        let outcome = self
            .relay_plane
            .fetch_directory_events_with_completion(
                source_relays.clone(),
                key_package_queries(vec![account_id_hex.to_owned()]),
            )
            .await
            .map_err(|error| {
                DirectoryError::RelayDirectory(format!("fetch key packages: {error}"))
            })?;
        self.journal_key_package_records(account_id_hex, &outcome.records)
            .await?;
        let cached_entry = {
            let directory = self.clone();
            let account_id = account_id_hex.to_owned();
            blocking_directory_task(move || directory.directory_entry(&account_id)).await?
        };
        let cached_entry = cached_entry.map(|mut entry| {
            if let Some(metadata) = entry.key_package.as_mut() {
                metadata.key_package_event_id =
                    metadata.key_package_event_id.trim().to_ascii_lowercase();
                // A diagnostic cache without a usable public event id cannot
                // be checked for exact-event revocation and is ineligible.
                if nostr_sdk::prelude::EventId::from_hex(&metadata.key_package_event_id).is_err() {
                    entry.key_package = None;
                }
            }
            entry
        });
        let cached_target = cached_entry
            .as_ref()
            .and_then(|entry| entry.key_package.as_ref())
            .map(crate::published_records::KeyPackageRecoveryTarget::from_cached);
        let mut records = self
            .recover_key_package_records(super::key_package_recovery::KeyPackageRecoveryRequest {
                account: account_id_hex,
                searched: &source_relays,
                observed: outcome.records,
                hints: Vec::new(),
                primary_complete: outcome.complete,
                discovery: &discovery_relays,
                requirements: None,
                allowed_ciphersuites: None,
                fence: None,
                cached_target,
                wanted: 1,
            })
            .await?;
        self.journal_key_package_records(account_id_hex, &records.records)
            .await?;
        let cached_entry = cached_entry.filter(|entry| {
            records.cache_evidence.as_ref().is_none_or(|evidence| {
                entry
                    .key_package
                    .as_ref()
                    .is_none_or(|cached| evidence.allows_cached(cached))
            })
        });
        let selection = records.select_raw(account_id_hex, None)?;
        let from_cache = selection.value.is_empty();
        let mut fetched = fresh_or_cached_key_package(account_id_hex, selection, cached_entry)?;
        // Without a fresh selection, only a successful cache fallback reaches this point.
        let source = if from_cache { "cache" } else { "network" };
        fetched.relay_lists = relay_lists;
        {
            let directory = self.clone();
            let remembered = fetched.clone();
            blocking_directory_task(move || directory.remember_directory_key_package(&remembered))
                .await?;
        }
        Ok((fetched, source))
    }

    pub async fn refresh_directory_entry_for_account_id(
        &self,
        account_id_hex: &str,
        bootstrap_relays: Vec<TransportEndpoint>,
    ) -> Result<UserDirectoryRecord, DirectoryError> {
        let status = if bootstrap_relays.is_empty() {
            let directory = self.clone();
            let account_id = account_id_hex.to_owned();
            blocking_directory_task(move || directory.cached_relay_list_status(&account_id)).await?
        } else {
            self.fetch_relay_list_status(account_id_hex, bootstrap_relays)
                .await?
        };
        {
            let directory = self.clone();
            let account_id = account_id_hex.to_owned();
            let remembered = status.clone();
            blocking_directory_task(move || {
                directory.remember_directory_relay_lists(&account_id, &remembered)
            })
            .await?;
        }
        let directory = self.clone();
        let account_id = account_id_hex.to_owned();
        blocking_directory_task(move || {
            directory
                .directory_entry(&account_id)?
                .ok_or_else(|| DirectoryError::MissingDirectoryEntry(account_id))
        })
        .await
    }

    pub fn directory_entry_for_account_id(
        &self,
        account_id_hex: &str,
    ) -> Result<Option<UserDirectoryRecord>, DirectoryError> {
        self.directory_entry(account_id_hex)
    }

    /// Bounded local cached-identity page for many account IDs.
    ///
    /// Acquires directory caches and shared storage once, then projects each
    /// requested id in input order. Invalid IDs become rows rather than failing
    /// the page. This is a cache read, not a network refresh.
    pub fn cached_identity_projections_for_account_ids(
        &self,
        account_id_hexes: &[String],
    ) -> Result<Vec<CachedIdentityProjection>, DirectoryError> {
        if account_id_hexes.len() > MAX_CACHED_IDENTITY_PAGE_SIZE {
            return Err(DirectoryError::InvalidCachedIdentityPage(format!(
                "requested {} accounts; maximum page size is {MAX_CACHED_IDENTITY_PAGE_SIZE}",
                account_id_hexes.len()
            )));
        }
        if account_id_hexes.is_empty() {
            return Ok(Vec::new());
        }

        let caches = self.resources.current_caches()?;
        let shared_storage = self.resources.shared_storage()?;
        let local_accounts = self.local_accounts_by_id()?;
        let mut projections = Vec::with_capacity(account_id_hexes.len());

        for requested_id in account_id_hexes {
            let Ok(account_id_hex) = parse_account_id_hex(requested_id) else {
                projections.push(cached_identity_projection(
                    requested_id.clone(),
                    None,
                    None,
                    None,
                ));
                continue;
            };
            let profile = self
                .directory_entry_for_account_id_with_handles(
                    &account_id_hex,
                    &caches,
                    &shared_storage,
                    &local_accounts,
                )?
                .and_then(|entry| entry.profile);
            let local_label = local_accounts
                .get(&account_id_hex)
                .map(|account| account.label.clone());
            projections.push(cached_identity_projection(
                requested_id.clone(),
                Some(account_id_hex),
                profile,
                local_label,
            ));
        }

        Ok(projections)
    }

    pub async fn refresh_user_directory_for_account_id(
        &self,
        account_id_hex: &str,
        bootstrap_relays: Vec<TransportEndpoint>,
    ) -> Result<UserDirectoryRefresh, DirectoryError> {
        let account_id_hex = parse_account_id_hex(account_id_hex)?;
        {
            let directory = self.clone();
            let account_id = account_id_hex.clone();
            blocking_directory_task(move || directory.remember_directory_user(&account_id)).await?;
        }
        let follow_list = self
            .fetch_follow_list_for_account_id(&account_id_hex, &bootstrap_relays)
            .await?;
        {
            let directory = self.clone();
            let account_id = account_id_hex.clone();
            let remembered = follow_list.clone();
            blocking_directory_task(move || {
                directory.remember_directory_follow_list(&account_id, &remembered)
            })
            .await?;
        }

        let profile_count = self
            .refresh_directory_profiles(&follow_list.follows, &bootstrap_relays)
            .await?;

        Ok(UserDirectoryRefresh {
            account_id_hex,
            follow_count: follow_list.follows.len(),
            profile_count,
        })
    }

    pub fn search_user_directory(
        &self,
        search: UserDirectorySearch,
    ) -> Result<Vec<UserDirectorySearchResult>, DirectoryError> {
        search.validate()?;
        let records =
            self.directory_search_records(&search.searcher_account_id_hex, search.radius_end)?;
        let query = storage_sqlite::normalize_search_text(&search.query);
        if query.is_empty() {
            return Ok(Vec::new());
        }

        let follows =
            self.cached_search_follows(&parse_account_id_hex(&search.searcher_account_id_hex)?)?;
        let mut results = Vec::new();
        for (record, radius) in records {
            if radius < search.radius_start || radius > search.radius_end {
                continue;
            }
            let Some(search_match) = user_record_match(&record, &query) else {
                continue;
            };
            results.push(UserDirectorySearchResult {
                is_followed_by_searcher: follows.contains(&record.account_id_hex),
                account_id_hex: record.account_id_hex.clone(),
                npub: record.npub.clone(),
                radius,
                matched_field: search_match.field,
                match_quality: search_match.quality,
                provider_rank: None,
                profile: record.profile.clone(),
            });
        }
        sort_user_search_results(&mut results);
        if let Some(limit) = search.limit {
            results.truncate(limit);
        }
        Ok(results)
    }

    pub fn account_relay_list_status_for_account_id(
        &self,
        account_id_hex: &str,
    ) -> Result<AccountRelayListStatus, DirectoryError> {
        self.cached_relay_list_status(account_id_hex)
    }

    pub async fn fetch_key_package_events_for_account_id(
        &self,
        account_id_hex: &str,
        source_relays: &[TransportEndpoint],
    ) -> Result<Vec<RelayEventRecord>, DirectoryError> {
        self.fetch_key_package_events_for_account_id_with_limit(account_id_hex, source_relays, 12)
            .await
    }

    pub async fn fetch_key_package_events_for_account_id_with_limit(
        &self,
        account_id_hex: &str,
        source_relays: &[TransportEndpoint],
        limit: usize,
    ) -> Result<Vec<RelayEventRecord>, DirectoryError> {
        let public_key =
            PublicKey::parse(account_id_hex).map_err(|_| DirectoryError::InvalidPublicKey)?;
        let account = public_key.to_hex();
        let source_relays = self.directory_source_relays(source_relays);
        let records = self
            .relay_plane
            .fetch_directory_events(
                source_relays,
                vec![DirectoryEventQuery::new(
                    KIND_MARMOT_KEY_PACKAGE,
                    vec![account.clone()],
                    limit,
                )],
            )
            .await
            .map_err(|e| DirectoryError::RelayDirectory(format!("fetch key packages: {e}")))?;
        self.journal_key_package_records(&account, &records).await?;
        Ok(records)
    }

    /// Read every KeyPackage slot of `account_id_hex` from `source_relays`
    /// (the directory relays when empty) in one inviter's read: one page of
    /// KeyPackages and one of their deletion requests, each relay to its end
    /// of stored events. With `own_slot`, the same read also asks each relay
    /// for that slot alone (mdk#2628 item 3.4). See [`AccountKeyPackageSlots`].
    pub async fn read_account_key_package_slots(
        &self,
        account_id_hex: &str,
        source_relays: &[TransportEndpoint],
        own_slot: Option<&str>,
    ) -> Result<AccountKeyPackageSlots, DirectoryError> {
        self.read_account_key_package_slots_with_secondary(
            account_id_hex,
            source_relays,
            own_slot,
            &[],
        )
        .await
    }

    /// [`Self::read_account_key_package_slots`] also querying each slot in
    /// `own_secondary_slots` individually so other account slots cannot page
    /// them out.
    pub async fn read_account_key_package_slots_with_secondary(
        &self,
        account_id_hex: &str,
        source_relays: &[TransportEndpoint],
        own_slot: Option<&str>,
        own_secondary_slots: &[String],
    ) -> Result<AccountKeyPackageSlots, DirectoryError> {
        self.read_account_key_package_slots_inner(
            account_id_hex,
            source_relays,
            own_slot,
            own_secondary_slots,
        )
        .await
        .map(|(slots, _)| slots)
    }

    /// [`Self::read_account_key_package_slots`] also returning the raw
    /// fetched kind-30443 and kind-5 records so callers such as device pairing
    /// can classify unsupported-ciphersuite requests immediately.
    pub async fn read_account_key_package_slots_with_records(
        &self,
        account_id_hex: &str,
        source_relays: &[TransportEndpoint],
    ) -> Result<(AccountKeyPackageSlots, Vec<RelayEventRecord>), DirectoryError> {
        self.read_account_key_package_slots_inner(account_id_hex, source_relays, None, &[])
            .await
    }

    async fn read_account_key_package_slots_inner(
        &self,
        account_id_hex: &str,
        source_relays: &[TransportEndpoint],
        own_slot: Option<&str>,
        own_secondary_slots: &[String],
    ) -> Result<(AccountKeyPackageSlots, Vec<RelayEventRecord>), DirectoryError> {
        let account = PublicKey::parse(account_id_hex)
            .map_err(|_| DirectoryError::InvalidPublicKey)?
            .to_hex();
        let mut queries = key_package_queries(vec![account.clone()]);
        let mut asked = std::collections::BTreeSet::new();
        for slot in own_slot
            .into_iter()
            .chain(own_secondary_slots.iter().map(String::as_str))
        {
            if !slot.is_empty() && asked.insert(slot.to_owned()) {
                // A page as large as the account's, so the slot's own page
                // never cuts the account's read short sooner.
                queries.push(DirectoryEventQuery::key_package_slot(
                    &account,
                    slot.to_owned(),
                    KEY_PACKAGE_READ_PAGE,
                ));
            }
        }
        let outcome = self
            .relay_plane
            .fetch_directory_events_with_completion(
                self.directory_source_relays(source_relays),
                queries,
            )
            .await
            .map_err(|e| DirectoryError::RelayDirectory(format!("fetch key packages: {e}")))?;
        self.journal_key_package_records(&account, &outcome.records)
            .await?;
        let slots = account_key_package_slots_from_records_with_secondary(
            &account,
            &outcome.records,
            outcome.complete,
            &outcome.complete_endpoints,
            self.directory_freshness(),
            own_slot,
            own_secondary_slots,
        );
        Ok((slots, outcome.records))
    }

    /// KeyPackage slot ids persisted for `account_id_hex` in the shared
    /// directory journal, for derived secondary-slot discovery across restarts.
    pub fn observed_account_slot_ids(
        &self,
        account_id_hex: &str,
    ) -> Result<std::collections::BTreeSet<String>, DirectoryError> {
        let Ok(account) = PublicKey::parse(account_id_hex).map(|pk| pk.to_hex()) else {
            return Ok(std::collections::BTreeSet::new());
        };
        let shared = self.resources.shared_storage()?;
        let snapshot = shared.key_package_evidence_snapshot(&account)?;
        Ok(snapshot
            .replacements
            .into_iter()
            .map(|record| record.key_package_id)
            .filter(|slot| !slot.is_empty())
            .collect())
    }

    pub(crate) async fn fetch_follow_list_for_account_id(
        &self,
        account_id_hex: &str,
        source_relays: &[TransportEndpoint],
    ) -> Result<FetchedFollowList, DirectoryError> {
        let records = self
            .fetch_events_for_account_ids(
                &[account_id_hex.to_owned()],
                KIND_NOSTR_CONTACT_LIST,
                source_relays,
            )
            .await?;
        let selection =
            latest_follow_list_from_records(account_id_hex, records, self.directory_freshness());
        if let Some(follow_list) = selection.value {
            return Ok(follow_list);
        }
        // No event on this relay set means "unknown", not "the account
        // follows nobody". Preserve any cached edges whether the candidates
        // were absent or rejected as future-dated.
        let cached_entry = {
            let directory = self.clone();
            let account_id = account_id_hex.to_owned();
            blocking_directory_task(move || directory.directory_entry(&account_id)).await?
        };
        Ok(cached_or_unknown_follow_list(cached_entry, source_relays))
    }

    pub async fn fetch_current_follow_list_for_account_id(
        &self,
        account_id_hex: &str,
        source_relays: Vec<TransportEndpoint>,
    ) -> Result<Option<Vec<String>>, DirectoryError> {
        Ok(self
            .fetch_current_follow_list_event_for_account_id(account_id_hex, source_relays)
            .await?
            .map(|current| current.follow_list.follows))
    }

    /// Fetch the account's current kind-3 event whole, for an edit that must
    /// republish every tag it does not change.
    pub async fn fetch_current_follow_list_event_for_account_id(
        &self,
        account_id_hex: &str,
        source_relays: Vec<TransportEndpoint>,
    ) -> Result<Option<CurrentFollowList>, DirectoryError> {
        let observation =
            self.resources
                .begin(ObservedFamily::Directory, "follows", ObservedUnit::Attempt);
        let result = self
            .fetch_current_follow_list_event_for_account_id_unobserved(
                account_id_hex,
                source_relays,
            )
            .await;
        if let Some(observation) = observation {
            observation.directory_sample(
                match &result {
                    Ok(Some(_)) => "success",
                    Ok(None) => "empty",
                    Err(_) => "failure",
                },
                "network",
                1,
            );
            observation.discard();
        }
        result
    }

    async fn fetch_current_follow_list_event_for_account_id_unobserved(
        &self,
        account_id_hex: &str,
        source_relays: Vec<TransportEndpoint>,
    ) -> Result<Option<CurrentFollowList>, DirectoryError> {
        let account_id_hex = parse_account_id_hex(account_id_hex)?;
        let records = self
            .fetch_events_for_account_ids(
                std::slice::from_ref(&account_id_hex),
                KIND_NOSTR_CONTACT_LIST,
                &source_relays,
            )
            .await?;
        let Some(current) = latest_current_follow_list_from_records(
            &account_id_hex,
            records,
            self.directory_freshness(),
        )
        .value
        else {
            return Ok(None);
        };
        {
            let directory = self.clone();
            let account_id = account_id_hex.clone();
            let remembered = current.follow_list.clone();
            blocking_directory_task(move || {
                directory.remember_directory_follow_list(&account_id, &remembered)
            })
            .await?;
        }
        Ok(Some(current))
    }

    async fn refresh_directory_profiles(
        &self,
        account_ids: &[String],
        source_relays: &[TransportEndpoint],
    ) -> Result<usize, DirectoryError> {
        if account_ids.is_empty() {
            return Ok(0);
        }
        let records = self
            .fetch_events_for_account_ids(account_ids, KIND_NOSTR_METADATA, source_relays)
            .await?;
        let profiles =
            latest_fresh_profiles_from_records(records, self.directory_freshness()).value;
        {
            let directory = self.clone();
            let account_ids = account_ids.to_vec();
            let remembered = profiles.clone();
            blocking_directory_task(move || {
                for account_id in &account_ids {
                    directory.remember_directory_user(account_id)?;
                }
                for (account_id, profile) in &remembered {
                    directory.remember_directory_profile_if_newer(account_id, profile)?;
                }
                Ok(())
            })
            .await?;
        }
        Ok(profiles.len())
    }

    /// Fetch and cache a single account's own Nostr kind:0 profile from
    /// relays. Unlike `refresh_user_directory_for_account_id` (which refreshes
    /// the account's *follows'* profiles), this targets the account itself, so
    /// its display name / avatar become locally available right away.
    pub async fn refresh_profile_for_account_id(
        &self,
        account_id_hex: &str,
        source_relays: Vec<TransportEndpoint>,
    ) -> Result<(), DirectoryError> {
        self.refresh_directory_profiles(&[account_id_hex.to_owned()], &source_relays)
            .await?;
        Ok(())
    }

    /// Fetch and cache Nostr kind:0 profiles for up to [`MAX_CACHED_IDENTITY_PAGE_SIZE`]
    /// account IDs using MDK-selected relays for `account_id_hex`:
    /// - Trusted relays (up to 16 endpoints: configured directory/default relays
    ///   plus `account_id_hex`'s cached safe NIP-65 write relays) are each queried
    ///   individually for the full valid batch so one bad/over-budget relay cannot
    ///   discard healthy replies from another trusted relay.
    /// - Cached peer NIP-65 write relays (at most `SEARCH_MAX_WRITE_RELAYS_PER_AUTHOR`
    ///   per peer, filled round-robin up to 32 distinct peer relays) are queried
    ///   strictly for the authors that named each relay, preventing peer-relay
    ///   correlation of unrelated identities. Peers past the 32-relay peer cap are
    ///   still queried on trusted relays.
    /// - Individual per-relay fetch failures are isolated so a dead, unreadable,
    ///   or hostile relay cannot discard results from healthy relays; the call
    ///   returns `Err` only if every attempted fetch fails.
    /// - Refreshed profiles that are found are cached in the directory; IDs with
    ///   no profile returned are not added to `directory_users`.
    ///
    /// Returns one cached identity projection row per input in order (duplicates
    /// preserved; invalid IDs become rows with `account_id_hex = None`).
    pub async fn refresh_profiles_for_account_ids(
        &self,
        account_id_hex: &str,
        account_id_hexes: &[String],
    ) -> Result<Vec<CachedIdentityProjection>, DirectoryError> {
        use futures::stream::{self, StreamExt};

        const MAX_TRUSTED_RELAYS_PER_BATCH: usize = 16;
        const MAX_PEER_OUTBOX_RELAYS_PER_BATCH: usize = 32;
        const MAX_CONCURRENT_BATCH_FETCHES: usize = 8;

        if account_id_hexes.len() > MAX_CACHED_IDENTITY_PAGE_SIZE {
            return Err(DirectoryError::InvalidCachedIdentityPage(format!(
                "requested {} accounts; maximum page size is {MAX_CACHED_IDENTITY_PAGE_SIZE}",
                account_id_hexes.len()
            )));
        }
        let requester_id = parse_account_id_hex(account_id_hex)?;
        if account_id_hexes.is_empty() {
            return Ok(Vec::new());
        }
        let mut valid_ids = account_id_hexes
            .iter()
            .filter_map(|id| parse_account_id_hex(id).ok())
            .collect::<Vec<_>>();
        valid_ids.sort();
        valid_ids.dedup();
        if !valid_ids.is_empty() {
            let directory = self.clone();
            let peer_ids = valid_ids.clone();
            let (account_relays, peer_relay_entries) = blocking_directory_task(move || {
                let caches = directory.resources.current_caches()?;
                let shared_storage = directory.resources.shared_storage()?;
                let local_accounts = directory.local_accounts_by_id()?;
                let account_relays = directory
                    .directory_entry_for_account_id_with_handles(
                        &requester_id,
                        &caches,
                        &shared_storage,
                        &local_accounts,
                    )?
                    .map(|entry| entry.relay_lists.nip65.relays)
                    .unwrap_or_default();
                let mut peer_relay_entries = Vec::with_capacity(peer_ids.len());
                for peer_id in &peer_ids {
                    if let Some(entry) = directory.directory_entry_for_account_id_with_handles(
                        peer_id,
                        &caches,
                        &shared_storage,
                        &local_accounts,
                    )? && !entry.relay_lists.nip65.relays.is_empty()
                    {
                        peer_relay_entries.push((peer_id.clone(), entry.relay_lists.nip65.relays));
                    }
                }
                Ok((account_relays, peer_relay_entries))
            })
            .await?;

            let mut trusted_relays: Vec<TransportEndpoint> = Vec::new();
            let push_unique = |relays: &mut Vec<TransportEndpoint>, endpoint: TransportEndpoint| {
                if !relays
                    .iter()
                    .any(|existing| transport_nostr::same_relay(&existing.0, &endpoint.0))
                {
                    relays.push(endpoint);
                }
            };
            for endpoint in self.directory_source_relays(&[]) {
                push_unique(&mut trusted_relays, endpoint);
            }
            for endpoint in self.relay_plane.retain_safe_discovered_endpoints(
                account_relays.into_iter().map(TransportEndpoint).collect(),
                "profile refresh",
            ) {
                push_unique(&mut trusted_relays, endpoint);
            }
            trusted_relays.truncate(MAX_TRUSTED_RELAYS_PER_BATCH);

            let per_peer_safe: Vec<(String, Vec<TransportEndpoint>)> = peer_relay_entries
                .into_iter()
                .map(|(peer_id, list)| {
                    let mut unique: Vec<TransportEndpoint> = Vec::new();
                    for endpoint in self.relay_plane.retain_safe_discovered_endpoints(
                        list.into_iter().map(TransportEndpoint).collect(),
                        "profile refresh",
                    ) {
                        let already_trusted = trusted_relays
                            .iter()
                            .any(|existing| transport_nostr::same_relay(&existing.0, &endpoint.0));
                        let already_listed = unique
                            .iter()
                            .any(|existing| transport_nostr::same_relay(&existing.0, &endpoint.0));
                        if !already_trusted && !already_listed {
                            unique.push(endpoint);
                            if unique.len() >= crate::search::SEARCH_MAX_WRITE_RELAYS_PER_AUTHOR {
                                break;
                            }
                        }
                    }
                    (peer_id, unique)
                })
                .filter(|(_, list)| !list.is_empty())
                .collect();

            // Interleave peer outboxes round-robin up to the global peer-relay cap,
            // preserving exact per-relay author lists so no peer outbox ever sees
            // unrelated identities from the batch.
            let mut peer_jobs: Vec<(TransportEndpoint, Vec<String>)> = Vec::new();
            for slot in 0..crate::search::SEARCH_MAX_WRITE_RELAYS_PER_AUTHOR {
                for (peer_id, list) in &per_peer_safe {
                    let Some(endpoint) = list.get(slot) else {
                        continue;
                    };
                    if let Some((_, authors)) = peer_jobs
                        .iter_mut()
                        .find(|(ep, _)| transport_nostr::same_relay(&ep.0, &endpoint.0))
                    {
                        if !authors.contains(peer_id) {
                            authors.push(peer_id.clone());
                        }
                    } else if peer_jobs.len() < MAX_PEER_OUTBOX_RELAYS_PER_BATCH {
                        peer_jobs.push((endpoint.clone(), vec![peer_id.clone()]));
                    }
                }
            }

            // Query each trusted relay as its own single-endpoint job so a bad,
            // unreadable, or over-budget relay cannot discard valid profiles
            // returned by another trusted relay in the same batch.
            let mut fetch_jobs: Vec<(Vec<String>, Vec<TransportEndpoint>)> =
                Vec::with_capacity(trusted_relays.len() + peer_jobs.len());
            for endpoint in trusted_relays {
                fetch_jobs.push((valid_ids.clone(), vec![endpoint]));
            }
            for (endpoint, mut authors) in peer_jobs {
                authors.sort();
                fetch_jobs.push((authors, vec![endpoint]));
            }

            if !fetch_jobs.is_empty() {
                let freshness = self.directory_freshness();
                let mut folded: HashMap<String, (u64, String, UserProfileMetadata)> =
                    HashMap::new();
                let mut succeeded = 0usize;
                let mut first_error = None;
                let mut fetches = stream::iter(fetch_jobs)
                    .map(|(authors, endpoints)| async move {
                        self.fetch_events_for_account_ids(&authors, KIND_NOSTR_METADATA, &endpoints)
                            .await
                    })
                    .buffer_unordered(MAX_CONCURRENT_BATCH_FETCHES);
                while let Some(result) = fetches.next().await {
                    match result {
                        Ok(records) => {
                            succeeded += 1;
                            crate::records::fold_fresh_profiles_from_records(
                                &mut folded,
                                records,
                                freshness,
                            );
                        }
                        Err(err) => {
                            tracing::warn!(
                                target: "nostr_directory::methods",
                                method = "refresh_profiles_batch",
                                "batch profile refresh fetch failed"
                            );
                            if first_error.is_none() {
                                first_error = Some(err);
                            }
                        }
                    }
                }
                if succeeded == 0
                    && let Some(err) = first_error
                {
                    return Err(err);
                }
                if !folded.is_empty() {
                    let directory = self.clone();
                    blocking_directory_task(move || {
                        for (account_id, (_, _, profile)) in &folded {
                            directory.remember_directory_profile_if_newer(account_id, profile)?;
                        }
                        Ok(())
                    })
                    .await?;
                }
            }
        }
        let directory = self.clone();
        let requested = account_id_hexes.to_vec();
        blocking_directory_task(move || {
            directory.cached_identity_projections_for_account_ids(&requested)
        })
        .await
    }

    pub fn directory_entries(&self) -> Result<Vec<UserDirectoryRecord>, DirectoryError> {
        let local_accounts = self.local_accounts_by_id()?;
        let mut entries_by_id = BTreeMap::new();
        for cache in self.resources.current_caches()? {
            for entry in cache.entries()? {
                upsert_newer_directory_entry(
                    &mut entries_by_id,
                    hydrate_directory_record(entry, &local_accounts)?,
                );
            }
        }
        for record in self.resources.shared_storage()?.public_directory_users()? {
            let entry = hydrate_directory_record(
                user_directory_record_from_public(record)?,
                &local_accounts,
            )?;
            upsert_newer_directory_entry(&mut entries_by_id, entry);
        }
        Ok(entries_by_id.into_values().collect())
    }

    pub(crate) fn directory_sync_plan(&self) -> Result<DirectorySyncPlan, DirectoryError> {
        let local_account_ids = self
            .resources
            .local_accounts()?
            .into_iter()
            .filter(|account| account.active_signing)
            .map(|account| account.account_id_hex)
            .collect::<Vec<_>>();
        let mut known_user_ids = Vec::new();
        for cache in self.resources.current_caches()? {
            for account_id in cache.known_user_ids()? {
                known_user_ids.push(parse_account_id_hex(&account_id)?);
            }
        }
        for account_id in self
            .resources
            .shared_storage()?
            .public_directory_user_ids()?
        {
            known_user_ids.push(parse_account_id_hex(&account_id)?);
        }
        known_user_ids.extend(local_account_ids.iter().cloned());
        Ok(plan_directory_sync(
            self.config.default_relays.clone(),
            local_account_ids,
            known_user_ids,
            None,
        ))
    }

    fn directory_search_records(
        &self,
        searcher_account_id_hex: &str,
        radius_end: u8,
    ) -> Result<Vec<(UserDirectoryRecord, u8)>, DirectoryError> {
        let mut records = Vec::new();
        let mut seen = HashSet::new();
        let mut frontier = vec![parse_account_id_hex(searcher_account_id_hex)?];
        let caches = self.resources.current_caches()?;
        // One instant for the whole traversal: a layer must not disagree with
        // itself about whether a cached profile has expired.
        let now = crate::unix_now_seconds() as i64;

        for radius in 0..=radius_end {
            let mut next = Vec::new();
            frontier.sort();
            frontier.dedup();

            for account_id in frontier {
                if seen.len() >= USER_DIRECTORY_SEARCH_MAX_VISITED {
                    return Ok(records);
                }
                if !seen.insert(account_id.clone()) {
                    continue;
                }

                let Some(mut record) =
                    Self::directory_search_record_from_caches(&caches, &account_id, now)?
                else {
                    continue;
                };
                if radius == 0 {
                    record.follows = self
                        .cached_search_follow_list(&account_id)?
                        .unwrap_or_default();
                }
                if radius < radius_end {
                    for follow in &record.follows {
                        if next.len() >= USER_DIRECTORY_SEARCH_MAX_FRONTIER {
                            break;
                        }
                        if !seen.contains(follow) {
                            next.push(follow.clone());
                        }
                    }
                }
                records.push((record, radius));
            }

            frontier = next;
        }

        Ok(records)
    }

    fn directory_search_record_from_caches(
        caches: &[DirectoryCache],
        account_id_hex: &str,
        now: i64,
    ) -> Result<Option<UserDirectoryRecord>, DirectoryError> {
        for cache in caches {
            if let Some(entry) = cache.search_record(account_id_hex, now)? {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }
}

pub fn cached_or_unknown_follow_list(
    cached: Option<UserDirectoryRecord>,
    source_relays: &[TransportEndpoint],
) -> FetchedFollowList {
    if let Some(entry) = cached {
        return FetchedFollowList {
            follows: entry.follows,
            source_relays: entry.follow_source_relays,
            created_at: entry.follows_created_at,
        };
    }
    FetchedFollowList {
        follows: Vec::new(),
        source_relays: source_relays
            .iter()
            .map(|endpoint| endpoint.0.clone())
            .collect(),
        created_at: 0,
    }
}
