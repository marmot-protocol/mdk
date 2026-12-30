//! The directory store: reading and writing directory entries across the
//! per-account caches and the shared public tier, ingesting relay events,
//! and the freshness bound they share. Writes ask the resources for caches
//! at the moment they write.

use std::collections::HashMap;

use storage_sqlite::{PublicKeyPackageEvidenceSnapshot, SqliteSharedStorage};
use transport_nostr::{
    DirectoryRelayEventRecord as RelayEventRecord, VerifiedDirectoryRelayEventRecord,
};
use transport_nostr_adapter::{
    KIND_MARMOT_INBOX_RELAY_LIST, KIND_MARMOT_KEY_PACKAGE, KIND_NIP65_RELAY_LIST,
};

use super::cache::{PROFILE_QUERY_BATCH_SIZE, follow_recency_accepts};
use super::error::{DirectoryError, blocking_directory_task};
use super::ids::{
    normalize_account_ids, npub_for_account_id, npub_for_account_id_lossy, parse_account_id_hex,
};
use super::published_records::{
    AccountRelayListStatus, DirectoryFreshness, FetchedKeyPackage, cache_watermarks_allow,
    evidence_allows_cached_key_package, evidence_allows_fetched_key_package,
    key_package_from_record, merge_relay_list_status, network_package_allows, push_unique_strings,
    relay_list_state_from_event,
};
use super::records::{
    DirectoryKeyPackage, DirectoryProfileSummary, FetchedFollowList, KIND_NOSTR_CONTACT_LIST,
    KIND_NOSTR_METADATA, LocalAccountNames, UserDirectoryLocalAccount, UserDirectoryRecord,
    UserProfileMetadata, follow_list_from_record, profile_from_record,
    public_directory_user_record, select_newer_directory_entry, source_relays_from_record,
    user_directory_record_from_public,
};
use super::resources::DirectoryResources;
use super::{Directory, DirectoryCache};

#[derive(Clone, Copy, PartialEq, Eq)]
enum DeletionEvidenceScope {
    KeyPackageQuery,
    ScopedTarget,
}

type JournalEntries = (
    Vec<storage_sqlite::PublicKeyPackageReplacementRecord>,
    Vec<storage_sqlite::PublicKeyPackageBarrierRecord>,
);

fn record_selected_package(
    shared: &SqliteSharedStorage,
    fetched: &FetchedKeyPackage,
    observed_at: u64,
) -> Result<(), DirectoryError> {
    shared.put_public_key_package_replacement(
        &storage_sqlite::PublicKeyPackageReplacementRecord {
            account_id_hex: fetched.account_id_hex.clone(),
            key_package_id: fetched.key_package_id.clone(),
            event_id_hex: fetched.key_package_event_id.clone(),
            event_created_at: fetched.created_at,
            observed_at,
        },
    )?;
    Ok(())
}

fn deletion_barriers(
    record: &RelayEventRecord,
    evidence_scope: DeletionEvidenceScope,
) -> Vec<storage_sqlite::PublicKeyPackageBarrierRecord> {
    let account_id_hex = record.event.pubkey.clone();
    let targets_key_packages = record.event.tags.iter().any(|tag| {
        tag.first().is_some_and(|name| name == "k")
            && tag.get(1).and_then(|value| value.parse::<u64>().ok())
                == Some(KIND_MARMOT_KEY_PACKAGE)
    });
    let has_kind_hint = record
        .event
        .tags
        .iter()
        .any(|tag| tag.first().is_some_and(|name| name == "k"));
    let has_event_target = record
        .event
        .tags
        .iter()
        .any(|tag| tag.first().is_some_and(|name| name == "e"));
    let has_address_target = record
        .event
        .tags
        .iter()
        .any(|tag| tag.first().is_some_and(|name| name == "a"));
    if evidence_scope == DeletionEvidenceScope::KeyPackageQuery
        && !targets_key_packages
        && (has_kind_hint || !(has_event_target || has_address_target))
    {
        return Vec::new();
    }
    record
        .event
        .tags
        .iter()
        .filter(|tag| tag.first().is_some_and(|name| name == "a"))
        .filter_map(|tag| {
            let mut parts = tag.get(1)?.splitn(3, ':');
            let kind = parts.next()?.parse::<u64>().ok()?;
            let author = parts.next()?;
            let slot = parts.next()?;
            (kind == KIND_MARMOT_KEY_PACKAGE && author.eq_ignore_ascii_case(&account_id_hex))
                .then_some(storage_sqlite::PublicKeyPackageBarrierRecord {
                    account_id_hex: account_id_hex.clone(),
                    key_package_id: slot.to_owned(),
                    kind: storage_sqlite::PublicKeyPackageBarrierKind::Deletion,
                    event_id_hex: record.event.id.clone(),
                    deleted_event_id: None,
                    event_created_at: record.event.created_at,
                    observed_at: 0,
                })
        })
        .chain(
            record
                .event
                .tags
                .iter()
                .filter(|tag| tag.first().is_some_and(|name| name == "e"))
                .filter_map(|tag| {
                    Some(storage_sqlite::PublicKeyPackageBarrierRecord {
                        account_id_hex: account_id_hex.clone(),
                        key_package_id: String::new(),
                        kind: storage_sqlite::PublicKeyPackageBarrierKind::Deletion,
                        event_id_hex: record.event.id.clone(),
                        deleted_event_id: Some(tag.get(1)?.to_ascii_lowercase()),
                        event_created_at: record.event.created_at,
                        observed_at: 0,
                    })
                }),
        )
        .collect()
}

impl<R: DirectoryResources> Directory<R> {
    pub(super) async fn journal_key_package_records(
        &self,
        account_id_hex: &str,
        records: &[RelayEventRecord],
    ) -> Result<(), DirectoryError> {
        self.journal_evidence([Self::key_package_journal_entries(
            account_id_hex,
            records,
            DeletionEvidenceScope::KeyPackageQuery,
            self.directory_freshness(),
        )])
        .await
    }

    pub(super) async fn journal_key_package_reply<'a>(
        &self,
        authors: impl Clone + Iterator<Item = (&'a str, &'a [RelayEventRecord])>,
    ) -> Result<(), DirectoryError> {
        let freshness = self.directory_freshness();
        // A future event may become eligible while an earlier author is
        // writing. Keep per-author clock checks for such replies; otherwise
        // use the same cutoff for the whole reply, even if the clock steps.
        if authors
            .clone()
            .flat_map(|(_, records)| records)
            .any(|record| {
                matches!(record.event.kind, KIND_MARMOT_KEY_PACKAGE | 5)
                    && !freshness.accepts(record)
            })
        {
            for (account, records) in authors {
                self.journal_key_package_records(account, records).await?;
            }
            return Ok(());
        }
        let evidence = authors
            .map(|(account, records)| {
                Self::key_package_journal_entries(
                    account,
                    records,
                    DeletionEvidenceScope::KeyPackageQuery,
                    freshness,
                )
            })
            .filter(|(replacements, barriers)| !replacements.is_empty() || !barriers.is_empty())
            .collect::<Vec<_>>();
        self.journal_evidence(evidence).await
    }

    pub(super) async fn journal_scoped_deletion_records(
        &self,
        account_id_hex: &str,
        records: &[RelayEventRecord],
    ) -> Result<(), DirectoryError> {
        self.journal_evidence([Self::key_package_journal_entries(
            account_id_hex,
            records,
            DeletionEvidenceScope::ScopedTarget,
            self.directory_freshness(),
        )])
        .await
    }

    async fn journal_evidence(
        &self,
        evidence: impl AsRef<[JournalEntries]> + Send + 'static,
    ) -> Result<(), DirectoryError> {
        if evidence
            .as_ref()
            .iter()
            .all(|(replacements, barriers)| replacements.is_empty() && barriers.is_empty())
        {
            return Ok(());
        }
        let directory = self.clone();
        blocking_directory_task(move || {
            directory
                .resources
                .shared_storage()?
                .put_key_package_evidence(evidence.as_ref())?;
            Ok(())
        })
        .await
    }

    /// Journals what a KeyPackage read returned for an account, then reads
    /// back every replacement and deletion the journal knows for it, in one
    /// blocking step, so evidence another lookup recorded meanwhile counts.
    pub(super) async fn journal_and_read_key_package_evidence(
        &self,
        account_id_hex: &str,
        records: &[RelayEventRecord],
    ) -> Result<PublicKeyPackageEvidenceSnapshot, DirectoryError> {
        let (replacements, barriers) = Self::key_package_journal_entries(
            account_id_hex,
            records,
            DeletionEvidenceScope::KeyPackageQuery,
            self.directory_freshness(),
        );
        let directory = self.clone();
        let account = account_id_hex.to_owned();
        blocking_directory_task(move || {
            let shared = directory.resources.shared_storage()?;
            shared.put_key_package_evidence(&[(replacements, barriers)])?;
            Ok(shared.key_package_evidence_snapshot(&account)?)
        })
        .await
    }

    fn key_package_journal_entries(
        account_id_hex: &str,
        records: &[RelayEventRecord],
        evidence_scope: DeletionEvidenceScope,
        freshness: DirectoryFreshness,
    ) -> JournalEntries {
        let replacements = records
            .iter()
            .filter(|record| {
                record.event.kind == KIND_MARMOT_KEY_PACKAGE
                    && record.event.pubkey == account_id_hex
                    && freshness.accepts(record)
                    && record.event.to_verified_nostr_event().is_ok()
            })
            .map(|record| storage_sqlite::PublicKeyPackageReplacementRecord {
                account_id_hex: account_id_hex.to_owned(),
                key_package_id: record.event.tag_value("d").unwrap_or_default().to_owned(),
                event_id_hex: record.event.id.clone(),
                event_created_at: record.event.created_at,
                observed_at: freshness.now,
            })
            .collect::<Vec<_>>();
        let barriers = records
            .iter()
            .filter(|record| {
                record.event.kind == 5
                    && record.event.pubkey == account_id_hex
                    && freshness.accepts(record)
                    && record.event.to_verified_nostr_event().is_ok()
            })
            .flat_map(|record| deletion_barriers(record, evidence_scope))
            .map(|mut barrier| {
                barrier.observed_at = freshness.now;
                barrier
            })
            .collect::<Vec<_>>();
        (replacements, barriers)
    }

    pub fn local_accounts_by_id(
        &self,
    ) -> Result<HashMap<String, LocalAccountNames>, DirectoryError> {
        let mut local = HashMap::new();
        for account in self.resources.local_accounts()? {
            // Preserve first-record directory links and last-label display fallback for aliases.
            local
                .entry(account.account_id_hex)
                .and_modify(|names: &mut LocalAccountNames| names.label = account.label.clone())
                .or_insert_with(|| LocalAccountNames {
                    directory: UserDirectoryLocalAccount {
                        label: account.label.clone(),
                        local_signing: account.local_signing,
                    },
                    label: account.label,
                });
        }
        Ok(local)
    }

    pub(crate) fn directory_entry(
        &self,
        account_id_hex: &str,
    ) -> Result<Option<UserDirectoryRecord>, DirectoryError> {
        let account_id_hex = parse_account_id_hex(account_id_hex)?;
        let caches = self.resources.current_caches()?;
        let shared_storage = self.resources.shared_storage()?;
        let local_accounts = self.local_accounts_by_id()?;
        self.directory_entry_for_account_id_with_handles(
            &account_id_hex,
            &caches,
            &shared_storage,
            &local_accounts,
        )
    }

    pub(crate) fn cached_relay_list_status(
        &self,
        account_id_hex: &str,
    ) -> Result<AccountRelayListStatus, DirectoryError> {
        Ok(self
            .directory_entry(account_id_hex)?
            .map(|entry| entry.relay_lists)
            .unwrap_or_else(AccountRelayListStatus::empty))
    }

    pub(crate) fn directory_freshness(&self) -> DirectoryFreshness {
        if let Some(clock) = &self.config.test_clock {
            return DirectoryFreshness::at(
                clock.load(std::sync::atomic::Ordering::SeqCst),
                self.config.max_future_skew,
            );
        }
        DirectoryFreshness::from_now(self.config.max_future_skew)
    }

    /// Locally cached kind-3 follow list for `account_id_hex`, reconciling
    /// promoted `directory_users` entries with `directory_search_graph_follows`
    /// so accounts whose follow list was cached before a full directory entry
    /// still return their follows without network I/O.
    pub fn cached_follows_for_account_id(
        &self,
        account_id_hex: &str,
    ) -> Result<Vec<String>, DirectoryError> {
        let account_id_hex = parse_account_id_hex(account_id_hex)?;
        let caches = self.resources.current_caches()?;
        let shared_storage = self.resources.shared_storage()?;
        let local_accounts = self.local_accounts_by_id()?;
        let entry = self.directory_entry_for_account_id_with_handles(
            &account_id_hex,
            &caches,
            &shared_storage,
            &local_accounts,
        )?;
        match entry {
            Some(mut record) => {
                reconcile_entry_follows_from_search_graph(&mut record, &caches)?;
                Ok(record.follows)
            }
            None => Ok(latest_search_graph_follows(&caches, &account_id_hex)?
                .map(|(follows, _)| follows)
                .unwrap_or_default()),
        }
    }

    pub fn directory_entry_for_account_id_with_handles(
        &self,
        account_id_hex: &str,
        caches: &[DirectoryCache],
        shared_storage: &SqliteSharedStorage,
        local_accounts: &HashMap<String, LocalAccountNames>,
    ) -> Result<Option<UserDirectoryRecord>, DirectoryError> {
        let freshness = self.directory_freshness();
        let cached_entry = directory_entry_from_caches(caches, account_id_hex)?
            .map(|entry| hydrate_directory_record(entry, local_accounts))
            .transpose()?;
        let shared_entry = shared_storage
            .public_directory_user(account_id_hex)?
            .map(|record| {
                hydrate_directory_record(user_directory_record_from_public(record)?, local_accounts)
            })
            .transpose()?;
        let mut entry =
            select_newer_directory_entry_with_freshness(cached_entry, shared_entry, freshness);
        if let Some(record) = entry.as_mut() {
            clear_future_relay_lists(record, freshness);
        }
        // A closed account cache reopened after a live kind-5 deletion or newer
        // replacement can still hold a fenced KeyPackage that `select_newer_directory_entry`
        // would preserve over the cleared shared row. Re-check the shared journal on read.
        if let Some(record) = entry.as_mut()
            && let Some(cached) = record.key_package.as_ref()
        {
            let evidence = shared_storage.key_package_evidence_snapshot(account_id_hex)?;
            if !evidence_allows_cached_key_package(&evidence, cached, freshness) {
                record.key_package = None;
            }
        }
        Ok(entry)
    }

    /// Whether any stored directory tier (account cache or shared storage)
    /// holds a kind-10050 inbox list for `account_id_hex`, including one that
    /// is currently future-dated after a backward clock correction. Used by
    /// onboarding's automatic inbox creation guard so clock skew cannot cause
    /// a silent overwrite of a previously observed inbox list.
    pub fn has_stored_inbox_relay_list_for_account_id(
        &self,
        account_id_hex: &str,
    ) -> Result<bool, DirectoryError> {
        let account_id_hex = parse_account_id_hex(account_id_hex)?;
        let caches = self.resources.current_caches()?;
        for cache in &caches {
            if let Some(entry) = cache.entry(&account_id_hex)?
                && is_populated_relay_list(&entry.relay_lists.inbox)
            {
                return Ok(true);
            }
        }
        let shared_storage = self.resources.shared_storage()?;
        if let Some(record) = shared_storage.public_directory_user(&account_id_hex)? {
            let entry = user_directory_record_from_public(record)?;
            if is_populated_relay_list(&entry.relay_lists.inbox) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// `created_at` of the newest kind-3 contact list that any stored directory
    /// tier holds for `account_id_hex`, zero for none. An account cache holds
    /// one in its search graph also for an account without a directory entry.
    /// A list dated beyond the future limit does not count, and does not hide
    /// an older one in another tier.
    pub fn latest_follow_list_created_at_for_account_id(
        &self,
        account_id_hex: &str,
    ) -> Result<u64, DirectoryError> {
        let account_id_hex = parse_account_id_hex(account_id_hex)?;
        let mut dates = Vec::new();
        for cache in self.resources.current_caches()? {
            dates.extend(cache.follow_list_dates(&account_id_hex)?);
        }
        let shared_storage = self.resources.shared_storage()?;
        if let Some(record) = shared_storage.public_directory_user(&account_id_hex)? {
            dates.push(record.follows_created_at);
        }
        let limit = self.directory_freshness().max_created_at;
        dates.retain(|created_at| *created_at <= limit);
        Ok(dates.into_iter().max().unwrap_or(0))
    }

    /// Resolve compact cached kind:0 profile summaries (`name`, `display_name`,
    /// `picture`, `created_at`) for a set of canonical account IDs using
    /// chunked `O(stores * ceil(ids / 900))` per-store reads, preserving the
    /// exact profile-selection semantics of
    /// [`Self::directory_entry_for_account_id_with_handles`] without reading
    /// follow edges, relay lists, key-package evidence, or retaining unused
    /// profile metadata (such as `extra` JSON fields).
    ///
    /// Callers must pass canonical lowercase 64-character hex account IDs;
    /// non-canonical IDs (such as uppercase hex or `npub...`) will miss SQLite
    /// `IN (...)` lookups in both account caches and the shared tier.
    ///
    /// - The first account cache containing a `directory_users` row for an ID
    ///   wins across account caches, even when that row has no profile (`NULL`),
    ///   matching `directory_entry_from_caches`.
    /// - A shared-storage profile replaces the cached profile only when the
    ///   cached profile is absent or the shared profile has a strictly greater
    ///   `created_at` (account-cache ties win, matching
    ///   `select_newer_directory_entry`).
    /// - Local-only: never triggers relay fetches or mutates any store.
    pub fn profile_summaries_for_account_ids_with_handles(
        &self,
        account_ids: &[String],
        caches: &[DirectoryCache],
        shared_storage: &SqliteSharedStorage,
    ) -> Result<HashMap<String, DirectoryProfileSummary>, DirectoryError> {
        let mut unique_ids = account_ids.to_vec();
        unique_ids.sort();
        unique_ids.dedup();
        if unique_ids.is_empty() {
            return Ok(HashMap::new());
        }

        let mut profiles =
            HashMap::<String, Option<DirectoryProfileSummary>>::with_capacity(unique_ids.len());
        if let Some((first, rest)) = caches.split_first() {
            profiles.extend(first.profiles_for_ids(&unique_ids)?);
            if !rest.is_empty() {
                let mut missing: Vec<String> = unique_ids
                    .iter()
                    .filter(|id| !profiles.contains_key(id.as_str()))
                    .cloned()
                    .collect();
                for cache in rest {
                    if missing.is_empty() {
                        break;
                    }
                    profiles.extend(cache.profiles_for_ids(&missing)?);
                    // The first cache row wins even when it contains no profile.
                    missing.retain(|id| !profiles.contains_key(id));
                }
            }
        }
        // Chunk shared reads here so raw `profile_json` strings are decoded into
        // compact summaries and dropped one chunk at a time.
        for chunk in unique_ids.chunks(PROFILE_QUERY_BATCH_SIZE) {
            for record in shared_storage.directory_profiles_for_ids(chunk)? {
                let Some(json) = record.profile_json else {
                    continue;
                };
                let candidate: DirectoryProfileSummary = serde_json::from_str(&json)?;
                let profile = profiles.entry(record.account_id_hex).or_default();
                // Match select_newer_directory_entry: account-cache ties win.
                if profile
                    .as_ref()
                    .is_none_or(|current| candidate.created_at > current.created_at)
                {
                    *profile = Some(candidate);
                }
            }
        }
        Ok(profiles
            .into_iter()
            .filter_map(|(id, profile)| profile.map(|profile| (id, profile)))
            .collect())
    }

    pub fn remember_directory_relay_lists(
        &self,
        account_id_hex: &str,
        relay_lists: &AccountRelayListStatus,
    ) -> Result<(), DirectoryError> {
        let freshness = self.directory_freshness();
        self.update_directory_entry(account_id_hex, |entry| {
            entry.relay_lists = merge_relay_list_status_with_freshness(
                entry.relay_lists.clone(),
                relay_lists.clone(),
                freshness,
            );
            true
        })
    }

    pub fn remember_directory_key_package(
        &self,
        fetched: &FetchedKeyPackage,
    ) -> Result<(), DirectoryError> {
        self.remember_directory_key_package_inner(fetched, true, true)
    }

    fn remember_directory_key_package_inner(
        &self,
        fetched: &FetchedKeyPackage,
        replace_cross_slot: bool,
        record_evidence: bool,
    ) -> Result<(), DirectoryError> {
        let freshness = self.directory_freshness();
        if record_evidence {
            record_selected_package(&self.resources.shared_storage()?, fetched, freshness.now)?;
        }
        self.project_key_package(
            &fetched.account_id_hex,
            &fetched.relay_lists,
            replace_cross_slot,
            freshness,
            |_, evidence| {
                Ok(
                    evidence_allows_fetched_key_package(evidence, fetched, freshness)
                        .then_some(fetched),
                )
            },
        )
    }

    pub(super) fn filter_allowed_founding_candidates(
        &self,
        account_id_hex: &str,
        candidates: &mut Vec<crate::published_records::FoundingCandidate>,
    ) -> Result<(), DirectoryError> {
        let shared = self.resources.shared_storage()?;
        let evidence = shared.key_package_evidence_snapshot(account_id_hex)?;
        candidates.retain(|candidate| network_package_allows(&evidence, &candidate.fetched));
        Ok(())
    }

    pub(super) fn project_member_key_packages(
        &self,
        account_id_hex: &str,
        relay_lists: &AccountRelayListStatus,
        packages: &mut Vec<FetchedKeyPackage>,
    ) -> Result<(), DirectoryError> {
        let freshness = self.directory_freshness();
        self.project_key_package(
            account_id_hex,
            relay_lists,
            true,
            freshness,
            move |shared, evidence| {
                packages.retain(|fetched| network_package_allows(evidence, fetched));
                let Some(fetched) = packages.first() else {
                    return Ok(None);
                };
                // Preserve positive evidence when the bounded journal lacks
                // the selected publication. Later silence cannot prove absence.
                if !evidence.replacements.iter().any(|entry| {
                    entry.key_package_id == fetched.key_package_id
                        && entry.event_id_hex == fetched.key_package_event_id
                        && entry.event_created_at == fetched.created_at
                }) {
                    record_selected_package(shared, fetched, freshness.now)?;
                }
                Ok(cache_watermarks_allow(
                    evidence,
                    &fetched.key_package_event_id,
                    fetched.created_at,
                    freshness,
                )
                .then_some(fetched))
            },
        )
    }

    fn project_key_package<'a>(
        &self,
        account_id_hex: &str,
        relay_lists: &AccountRelayListStatus,
        replace_cross_slot: bool,
        freshness: DirectoryFreshness,
        select: impl FnOnce(
            &SqliteSharedStorage,
            &PublicKeyPackageEvidenceSnapshot,
        ) -> Result<Option<&'a FetchedKeyPackage>, DirectoryError>,
    ) -> Result<(), DirectoryError> {
        self.update_directory_entry_with_options(
            account_id_hex,
            "directory",
            true,
            true,
            |entry, shared, _caches| {
                let Some(entry) = entry else {
                    return Ok(false);
                };
                let evidence = shared.key_package_evidence_snapshot(&entry.account_id_hex)?;
                let merged_relays = merge_relay_list_status_with_freshness(
                    entry.relay_lists.clone(),
                    relay_lists.clone(),
                    freshness,
                );
                // A selector also owns the relay-list update. Check that the
                // cache copies agree even if the merged entry is unchanged.
                let mut mutated = replace_cross_slot || merged_relays != entry.relay_lists;
                entry.relay_lists = merged_relays;

                // Drop any cached KeyPackage that the shared journal now fences
                // (deleted by kind-5 or superseded by a newer replacement).
                if let Some(cached) = entry.key_package.as_ref()
                    && !evidence_allows_cached_key_package(&evidence, cached, freshness)
                {
                    entry.key_package = None;
                    mutated = true;
                }

                let Some(fetched) = select(shared, &evidence)? else {
                    return Ok(mutated);
                };

                match entry.key_package.as_mut() {
                    Some(cached)
                        if cached.created_at == fetched.created_at
                            && cached.key_package_event_id == fetched.key_package_event_id =>
                    {
                        let before = cached.source_relays.len();
                        push_unique_strings(
                            &mut cached.source_relays,
                            fetched.source_relays.clone(),
                        );
                        mutated |= cached.source_relays.len() != before;
                    }
                    // Live relay ingest receives arbitrary slots one event at a time;
                    // keep the newer cached slot instead of letting an older-slot replay
                    // regress the cache and churn writes/callbacks. Explicit selector
                    // callers pass `replace_cross_slot = true` so their chosen slot wins.
                    Some(cached)
                        if !replace_cross_slot && cached.created_at >= fetched.created_at => {}
                    _ => {
                        entry.key_package = Some(DirectoryKeyPackage {
                            key_package_id: fetched.key_package_id.clone(),
                            key_package_ref_hex: fetched.key_package_ref_hex.clone(),
                            key_package_event_id: fetched.key_package_event_id.clone(),
                            key_package_hex: hex::encode(fetched.key_package.bytes()),
                            created_at: fetched.created_at,
                            source_relays: fetched.source_relays.clone(),
                        });
                        mutated = true;
                    }
                }
                Ok(mutated)
            },
        )
    }

    fn reconcile_cached_key_package_against_evidence(
        &self,
        account_id_hex: &str,
    ) -> Result<(), DirectoryError> {
        let freshness = self.directory_freshness();
        self.update_directory_entry_with_options(
            account_id_hex,
            "directory",
            false,
            true,
            |entry, shared, _caches| {
                let Some(entry) = entry else {
                    return Ok(false);
                };
                let Some(cached) = entry.key_package.as_ref() else {
                    return Ok(false);
                };
                let evidence = shared.key_package_evidence_snapshot(&entry.account_id_hex)?;
                if !evidence_allows_cached_key_package(&evidence, cached, freshness) {
                    entry.key_package = None;
                    return Ok(true);
                }
                Ok(false)
            },
        )
    }

    pub(crate) fn remember_directory_user(
        &self,
        account_id_hex: &str,
    ) -> Result<(), DirectoryError> {
        self.remember_directory_user_with_reason(account_id_hex, "directory")
    }

    pub(crate) fn remember_directory_user_with_reason(
        &self,
        account_id_hex: &str,
        reason: &str,
    ) -> Result<(), DirectoryError> {
        self.update_directory_entry_with_reason(account_id_hex, reason, true, |_| true)
    }

    pub fn remember_directory_message_sender(
        &self,
        sender_account_id_hex: &str,
    ) -> Result<(), DirectoryError> {
        self.remember_directory_user_with_reason(sender_account_id_hex, "message")
    }

    pub(crate) fn remember_directory_follow_list(
        &self,
        account_id_hex: &str,
        follow_list: &FetchedFollowList,
    ) -> Result<(), DirectoryError> {
        let mut accepted = false;
        self.update_directory_entry_with_options(
            account_id_hex,
            "directory",
            true,
            false,
            |entry, _shared, caches| {
                let Some(entry) = entry else {
                    return Ok(false);
                };
                let reconciled = reconcile_entry_follows_from_search_graph(entry, caches)?;
                if !follow_recency_accepts(entry.follows_created_at, follow_list.created_at, false)
                {
                    return Ok(reconciled);
                }
                entry.follows = follow_list.follows.clone();
                entry.follow_source_relays = follow_list.source_relays.clone();
                if follow_list.created_at > 0 {
                    entry.follows_created_at = follow_list.created_at;
                }
                accepted = true;
                Ok(true)
            },
        )?;
        if !accepted {
            return Ok(());
        }
        // Finish graph maintenance and user promotion after releasing the
        // record lane: those paths may perform their own directory updates.
        // Timestamped or non-empty lists were already written to the search
        // graph inside `cache.put_with_reason`; only an explicit untimestamped
        // empty kind-3 needs an extra graph write so `follows_known` is set.
        if follow_list.created_at == 0 && follow_list.follows.is_empty() {
            self.remember_directory_follow_edges_for_search(account_id_hex, follow_list)?;
        }
        for follow in &follow_list.follows {
            self.remember_directory_user(follow)?;
        }
        Ok(())
    }

    /// Persist the follow edges from an ingested remote contact list for
    /// bounded directory search, without promoting the author's follows into
    /// known directory entries.
    ///
    /// Promoting every followed pubkey via [`Self::remember_directory_user`]
    /// would schedule a directory-sync rebuild that watches the new pubkeys,
    /// whose own contact lists would in turn be ingested — an unbounded
    /// transitive social-graph crawl (mdk#687). Instead the edges are
    /// recorded in the per-account search graph, which directory search reads
    /// but `MarmotApp::directory_sync_plan` does not. When the author is already a
    /// known directory entry (e.g. a local account whose contact list we sync),
    /// its own cached follow edges are refreshed too, but its follows are still
    /// not promoted.
    pub fn remember_directory_follow_edges_for_search(
        &self,
        account_id_hex: &str,
        follow_list: &FetchedFollowList,
    ) -> Result<(), DirectoryError> {
        self.remember_directory_follow_edges_for_search_inner(account_id_hex, follow_list, false)
    }

    fn remember_directory_follow_edges_for_search_inner(
        &self,
        account_id_hex: &str,
        follow_list: &FetchedFollowList,
        require_strictly_newer: bool,
    ) -> Result<(), DirectoryError> {
        let account_id_hex = parse_account_id_hex(account_id_hex)?;
        let npub = npub_for_account_id(&account_id_hex)?;
        let mut needs_empty_graph_write = false;
        self.update_directory_entry_with_options(
            &account_id_hex,
            "directory",
            false,
            false,
            |entry, _shared, caches| {
                let Some(entry) = entry else {
                    // Graph-only ingestion must not promote an unknown author.
                    let graph_created_at = latest_search_graph_follows(caches, &account_id_hex)?
                        .map_or(0, |(_, created_at)| created_at);
                    if !follow_recency_accepts(
                        graph_created_at,
                        follow_list.created_at,
                        require_strictly_newer,
                    ) {
                        return Ok(false);
                    }
                    for cache in caches {
                        cache.remember_search_graph_follows(
                            &account_id_hex,
                            &npub,
                            &follow_list.follows,
                            follow_list.created_at,
                            require_strictly_newer,
                        )?;
                    }
                    return Ok(false);
                };
                // Reconcile any pre-existing lagging promoted row from the search
                // graph's already-accepted follows rather than trusting an incoming
                // equal-timestamp event payload.
                let reconciled = reconcile_entry_follows_from_search_graph(entry, caches)?;
                if follow_recency_accepts(
                    entry.follows_created_at,
                    follow_list.created_at,
                    require_strictly_newer,
                ) {
                    // For known authors, `update_directory_entry_with_options` commits
                    // `shared_storage` first and then `cache.put_with_reason` updates both
                    // `directory_users` and `directory_search_graph_users` in one SQLite
                    // transaction, so a shared-storage write failure never advances the graph.
                    entry.follows = follow_list.follows.clone();
                    entry.follow_source_relays = follow_list.source_relays.clone();
                    if follow_list.created_at > 0 {
                        entry.follows_created_at = follow_list.created_at;
                    }
                    needs_empty_graph_write = !require_strictly_newer
                        && follow_list.created_at == 0
                        && follow_list.follows.is_empty();
                    return Ok(true);
                }
                // Even when the incoming event is rejected (e.g. exact retry after
                // shared storage committed but an account cache write failed), let
                // `update_directory_entry_with_options` propagate the already-accepted
                // `entry` into any lagging cache without adopting the incoming payload.
                let mut cache_lags = false;
                if entry.follows_created_at > 0 {
                    for cache in caches {
                        let graph_at = cache
                            .search_graph_follows_with_created_at(&account_id_hex)?
                            .map_or(0, |(_, created_at)| created_at);
                        if graph_at < entry.follows_created_at {
                            cache_lags = true;
                            break;
                        }
                    }
                }
                Ok(reconciled || cache_lags)
            },
        )?;
        // `put_search_graph_snapshot` skips untimestamped empty follow lists so bare
        // promotion does not erase graph edges; record explicit empty lists here after
        // the promoted write succeeds.
        if needs_empty_graph_write {
            for cache in self.resources.current_caches()? {
                cache.remember_search_graph_follows(
                    &account_id_hex,
                    &npub,
                    &follow_list.follows,
                    0,
                    false,
                )?;
            }
        }
        Ok(())
    }

    pub fn remember_directory_profile(
        &self,
        account_id_hex: &str,
        profile: &UserProfileMetadata,
    ) -> Result<(), DirectoryError> {
        self.update_directory_entry(account_id_hex, |entry| {
            entry.profile = Some(profile.clone());
            true
        })
    }

    pub(crate) fn remember_directory_profile_if_newer(
        &self,
        account_id_hex: &str,
        profile: &UserProfileMetadata,
    ) -> Result<(), DirectoryError> {
        self.update_directory_entry(account_id_hex, |entry| {
            // Check and mutate in the same lane. Equal-second relay echoes
            // still cannot undo the just-published local value (mdk#206).
            if entry
                .profile
                .as_ref()
                .is_some_and(|cached| cached.created_at >= profile.created_at)
            {
                return false;
            }
            entry.profile = Some(profile.clone());
            true
        })
    }

    fn remember_directory_relay_list_event(
        &self,
        account_id_hex: &str,
        record: &RelayEventRecord,
    ) -> Result<(), DirectoryError> {
        let Some(state) = relay_list_state_from_event(&record.event) else {
            return Ok(());
        };
        let freshness = self.directory_freshness();
        self.update_directory_entry(account_id_hex, |entry| {
            // Keep the existing cached-on-equality policy (mdk#920), while
            // letting an eligible event replace a cached entry that became
            // future-dated after a backward clock correction (mdk#3726).
            match record.event.kind {
                KIND_NIP65_RELAY_LIST
                    if entry.relay_lists.nip65.created_at != 0
                        && entry.relay_lists.nip65.created_at <= freshness.max_created_at
                        && entry.relay_lists.nip65.created_at >= record.event.created_at =>
                {
                    return false;
                }
                KIND_MARMOT_INBOX_RELAY_LIST
                    if entry.relay_lists.inbox.created_at != 0
                        && entry.relay_lists.inbox.created_at <= freshness.max_created_at
                        && entry.relay_lists.inbox.created_at >= record.event.created_at =>
                {
                    return false;
                }
                KIND_NIP65_RELAY_LIST => entry.relay_lists.nip65 = state,
                KIND_MARMOT_INBOX_RELAY_LIST => entry.relay_lists.inbox = state,
                _ => return false,
            }
            push_unique_strings(
                &mut entry.relay_lists.bootstrap_relays,
                source_relays_from_record(record),
            );
            entry.relay_lists.refresh();
            true
        })
    }

    /// Ingest authenticated directory data. Invalid or future-dated events
    /// are ignored before either directory store is changed. KeyPackage content
    /// validation follows the shared journal write so malformed replacements
    /// still fence stale availability.
    pub fn ingest_directory_relay_event(
        &self,
        record: RelayEventRecord,
    ) -> Result<(), DirectoryError> {
        if !self.directory_freshness().accepts(&record) {
            return Ok(());
        }
        // This public DTO ingress also serves producers outside the live SDK
        // forwarder. Verify its bytes independently before any durable write.
        if record.event.to_verified_nostr_event().is_err() {
            return Ok(());
        }
        let account_id_hex = parse_account_id_hex(&record.event.pubkey)?;
        self.ingest_verified_directory_relay_event(&account_id_hex, record)
    }

    fn ingest_verified_directory_relay_event(
        &self,
        account_id_hex: &str,
        record: RelayEventRecord,
    ) -> Result<(), DirectoryError> {
        match record.event.kind {
            KIND_MARMOT_KEY_PACKAGE => {
                let shared = self.resources.shared_storage()?;
                let observed_at = self.directory_freshness().now;
                let replacement =
                    Self::replacement_evidence_for_record(account_id_hex, &record, observed_at);
                shared.put_public_key_package_replacement(&replacement)?;
                self.project_key_package_after_evidence(account_id_hex, record)?;
            }
            5 => {
                let mut barriers =
                    deletion_barriers(&record, DeletionEvidenceScope::KeyPackageQuery);
                if !barriers.is_empty() {
                    let shared = self.resources.shared_storage()?;
                    let observed_at = self.directory_freshness().now;
                    Self::stamp_evidence_observed_at(&mut [], &mut barriers, observed_at);
                    shared.put_key_package_evidence(&[(&[][..], &barriers[..])])?;
                    self.reconcile_cached_key_package_against_evidence(account_id_hex)?;
                }
            }
            _ => {
                self.project_directory_metadata_event(account_id_hex, record)?;
            }
        }
        Ok(())
    }

    pub(crate) fn ingest_directory_relay_events(&self, records: Vec<RelayEventRecord>) {
        if records.is_empty() {
            return;
        }
        let freshness = self.directory_freshness();
        let authenticated = records
            .into_iter()
            .filter(|record| {
                freshness.accepts(record) && record.event.to_verified_nostr_event().is_ok()
            })
            .collect();
        self.ingest_authenticated_directory_relay_events(authenticated);
    }

    pub(crate) fn ingest_verified_directory_relay_events(
        &self,
        records: Vec<VerifiedDirectoryRelayEventRecord>,
    ) {
        if records.is_empty() {
            return;
        }
        let freshness = self.directory_freshness();
        let authenticated = records
            .into_iter()
            .filter(|record| freshness.accepts(record.as_record()))
            .map(VerifiedDirectoryRelayEventRecord::into_record)
            .collect();
        self.ingest_authenticated_directory_relay_events(authenticated);
    }

    fn ingest_authenticated_directory_relay_events(&self, records: Vec<RelayEventRecord>) {
        if records.is_empty() {
            return;
        }
        let mut prepared = Vec::with_capacity(records.len());
        let mut evidence_groups: Vec<(
            Vec<storage_sqlite::PublicKeyPackageReplacementRecord>,
            Vec<storage_sqlite::PublicKeyPackageBarrierRecord>,
        )> = Vec::new();
        for record in records {
            let Ok(account_id_hex) = parse_account_id_hex(&record.event.pubkey) else {
                continue;
            };
            let has_barriers = match record.event.kind {
                KIND_MARMOT_KEY_PACKAGE => {
                    evidence_groups.push((
                        vec![Self::replacement_evidence_for_record(
                            &account_id_hex,
                            &record,
                            0,
                        )],
                        Vec::new(),
                    ));
                    false
                }
                5 => {
                    let barriers =
                        deletion_barriers(&record, DeletionEvidenceScope::KeyPackageQuery);
                    let non_empty = !barriers.is_empty();
                    if non_empty {
                        evidence_groups.push((Vec::new(), barriers));
                    }
                    non_empty
                }
                _ => false,
            };
            prepared.push((account_id_hex, record, has_barriers));
        }

        if !evidence_groups.is_empty() {
            let commit_result: Result<(), DirectoryError> =
                self.resources.shared_storage().and_then(|shared| {
                    let observed_at = self.directory_freshness().now;
                    for (replacements, barriers) in &mut evidence_groups {
                        Self::stamp_evidence_observed_at(replacements, barriers, observed_at);
                    }
                    shared
                        .put_key_package_evidence(&evidence_groups)
                        .map_err(Into::into)
                });
            if let Err(error) = commit_result {
                tracing::warn!(
                    target: "nostr_directory::store",
                    method = "ingest_authenticated_directory_relay_events",
                    error_kind = error.privacy_safe_kind(),
                    group_count = evidence_groups.len(),
                    "batched key-package evidence commit failed; falling back to per-event ingest"
                );
                for (account_id_hex, record, _) in prepared {
                    let _ = self.ingest_verified_directory_relay_event(&account_id_hex, record);
                }
                return;
            }
        }

        for (account_id_hex, record, has_barriers) in prepared {
            match record.event.kind {
                KIND_MARMOT_KEY_PACKAGE => {
                    let _ = self.project_key_package_after_evidence(&account_id_hex, record);
                }
                5 => {
                    if has_barriers {
                        let _ = self.reconcile_cached_key_package_against_evidence(&account_id_hex);
                    }
                }
                _ => {
                    let _ = self.project_directory_metadata_event(&account_id_hex, record);
                }
            }
        }
    }

    fn replacement_evidence_for_record(
        account_id_hex: &str,
        record: &RelayEventRecord,
        observed_at: u64,
    ) -> storage_sqlite::PublicKeyPackageReplacementRecord {
        storage_sqlite::PublicKeyPackageReplacementRecord {
            account_id_hex: account_id_hex.to_owned(),
            key_package_id: record.event.tag_value("d").unwrap_or_default().to_owned(),
            event_id_hex: record.event.id.clone(),
            event_created_at: record.event.created_at,
            observed_at,
        }
    }

    fn stamp_evidence_observed_at(
        replacements: &mut [storage_sqlite::PublicKeyPackageReplacementRecord],
        barriers: &mut [storage_sqlite::PublicKeyPackageBarrierRecord],
        observed_at: u64,
    ) {
        for replacement in replacements {
            replacement.observed_at = observed_at;
        }
        for barrier in barriers {
            barrier.observed_at = observed_at;
        }
    }

    fn project_key_package_after_evidence(
        &self,
        account_id_hex: &str,
        record: RelayEventRecord,
    ) -> Result<(), DirectoryError> {
        let fetched = match key_package_from_record(record) {
            Ok(fetched) => fetched,
            Err(error) => {
                if let Err(reconcile_error) =
                    self.reconcile_cached_key_package_against_evidence(account_id_hex)
                {
                    tracing::warn!(
                        target: "nostr_directory::store",
                        method = "project_key_package_after_evidence",
                        error_kind = reconcile_error.privacy_safe_kind(),
                        "failed to reconcile cached key package after malformed replacement"
                    );
                }
                return Err(error);
            }
        };
        // `key_package_from_record` initializes `fetched.relay_lists` empty, and
        // `project_key_package` merges it with the entry's cached relay lists
        // inside `update_directory_entry_with_options`, avoiding a redundant pre-read.
        self.remember_directory_key_package_inner(&fetched, false, false)
    }

    fn project_directory_metadata_event(
        &self,
        account_id_hex: &str,
        record: RelayEventRecord,
    ) -> Result<(), DirectoryError> {
        match record.event.kind {
            KIND_NOSTR_METADATA => {
                if let Some((profile_account_id, profile)) = profile_from_record(record) {
                    self.remember_directory_profile_if_newer(&profile_account_id, &profile)?;
                }
            }
            KIND_NOSTR_CONTACT_LIST => {
                let follow_list = follow_list_from_record(record);
                self.remember_directory_follow_edges_for_search_inner(
                    account_id_hex,
                    &follow_list,
                    true,
                )?;
            }
            KIND_NIP65_RELAY_LIST | KIND_MARMOT_INBOX_RELAY_LIST => {
                self.remember_directory_relay_list_event(account_id_hex, &record)?;
            }
            _ => {}
        }
        Ok(())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn save_directory_entry(
        &self,
        entry: &UserDirectoryRecord,
    ) -> Result<(), DirectoryError> {
        self.save_directory_entry_with_reason(entry, "directory")
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn save_directory_entry_with_reason(
        &self,
        entry: &UserDirectoryRecord,
        reason: &str,
    ) -> Result<(), DirectoryError> {
        self.update_directory_entry_with_reason(&entry.account_id_hex, reason, true, |current| {
            *current = entry.clone();
            true
        })
    }

    fn update_directory_entry(
        &self,
        account_id_hex: &str,
        update: impl FnOnce(&mut UserDirectoryRecord) -> bool,
    ) -> Result<(), DirectoryError> {
        self.update_directory_entry_with_reason(account_id_hex, "directory", true, update)
    }

    fn update_directory_entry_with_reason(
        &self,
        account_id_hex: &str,
        reason: &str,
        create_missing: bool,
        update: impl FnOnce(&mut UserDirectoryRecord) -> bool,
    ) -> Result<(), DirectoryError> {
        self.update_directory_entry_with_options(
            account_id_hex,
            reason,
            create_missing,
            false,
            |entry, _, _| Ok(entry.is_some_and(update)),
        )
    }

    fn update_directory_entry_with_options(
        &self,
        account_id_hex: &str,
        reason: &str,
        create_missing: bool,
        replace_key_package: bool,
        update: impl FnOnce(
            Option<&mut UserDirectoryRecord>,
            &SqliteSharedStorage,
            &[DirectoryCache],
        ) -> Result<bool, DirectoryError>,
    ) -> Result<(), DirectoryError> {
        let account_id_hex = parse_account_id_hex(account_id_hex)?;
        // The host owns cache opening/eviction. Acquire its handles before the
        // lane so account lifecycle locks cannot invert the directory lock.
        let local_accounts = self.local_accounts_by_id()?;
        let shared_storage = self.resources.shared_storage()?;
        let caches = self.resources.current_caches()?;
        let empty = UserDirectoryRecord {
            account_id_hex: account_id_hex.clone(),
            npub: npub_for_account_id(&account_id_hex)?,
            local_account: local_accounts
                .get(&account_id_hex)
                .map(|names| names.directory.clone()),
            profile: None,
            follows: Vec::new(),
            follow_source_relays: Vec::new(),
            follows_created_at: 0,
            relay_lists: AccountRelayListStatus::empty(),
            key_package: None,
        };
        let mut changed = false;
        let mut created_new_user = false;
        let result: Result<(), DirectoryError> = (|| {
            let _lane = self
                .state
                .entry_updates
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let freshness = self.directory_freshness();
            let cached_entry = directory_entry_from_caches(&caches, &account_id_hex)?
                .map(|entry| hydrate_directory_record(entry, &local_accounts))
                .transpose()?;
            let shared_record = shared_storage.public_directory_user(&account_id_hex)?;
            let shared_entry = shared_record
                .clone()
                .map(|record| {
                    hydrate_directory_record(
                        user_directory_record_from_public(record)?,
                        &local_accounts,
                    )
                })
                .transpose()?;
            let mut current =
                select_newer_directory_entry_with_freshness(cached_entry, shared_entry, freshness);
            created_new_user = current.is_none();
            let mut proposed = match current.clone() {
                Some(existing) => Some(existing),
                None if create_missing => {
                    // Seed a newly promoted row from any already-accepted search-graph
                    // contact list so `directory_users` never starts lagging behind
                    // `directory_search_graph_users`.
                    let mut seeded = empty;
                    if let Some((follows, created_at)) =
                        latest_search_graph_follows(&caches, &account_id_hex)?
                    {
                        seeded.follows = follows;
                        seeded.follows_created_at = created_at;
                    }
                    Some(seeded)
                }
                None => None,
            };
            if !update(proposed.as_mut(), &shared_storage, &caches)? {
                return Ok(());
            }
            let Some(proposed) = proposed else {
                return Ok(());
            };
            // When the update explicitly owns `key_package` (clearing a deleted/superseded
            // package or storing a selector-chosen slot), prevent the sibling recency merge
            // from reverting `proposed.key_package` back to `current.key_package`.
            if replace_key_package && let Some(existing) = current.as_mut() {
                existing.key_package = None;
            }
            // A profile dated beyond the future limit comes from a wrong clock, then
            // or now. The recency merge must not put it back over one dated within it.
            let limit = freshness.max_created_at;
            if proposed
                .profile
                .as_ref()
                .is_some_and(|saved| saved.created_at <= limit)
                && let Some(existing) = current.as_mut()
            {
                existing
                    .profile
                    .take_if(|profile| profile.created_at > limit);
            }
            let proposed = hydrate_directory_record(proposed, &local_accounts)?;
            // Preserve the existing component-wise recency merge: an explicit
            // local candidate wins equality, but cannot drag older siblings
            // across cache boundaries, and eligible relay lists always beat
            // future-dated ones after a backward clock correction.
            let entry =
                select_newer_directory_entry_with_freshness(Some(proposed), current, freshness)
                    .expect("proposed directory entry should be present");
            let public_entry = public_directory_user_record(&entry)?;
            let shared_matches = shared_record.as_ref() == Some(&public_entry);
            let mut caches_match = true;
            for cache in &caches {
                let cached = cache
                    .entry(&account_id_hex)?
                    .map(|record| hydrate_directory_record(record, &local_accounts))
                    .transpose()?;
                if cached.as_ref() != Some(&entry) {
                    caches_match = false;
                    break;
                }
            }
            if shared_matches && caches_match {
                // Duplicate receive traffic must not amplify writes merely to
                // refresh a provenance reason's last_seen_at.
                return Ok(());
            }
            shared_storage.put_public_directory_user(&public_entry)?;
            changed = true;
            for cache in &caches {
                cache.put_with_reason(&entry, reason)?;
            }
            Ok(())
        })();
        // Host callbacks may read or write directory state. Also notify when
        // the shared row changed but a later account-cache write failed.
        if changed {
            self.resources.directory_entry_changed(&account_id_hex);
            if result.is_ok() && created_new_user {
                self.request_directory_sync_rebuild();
            }
        }
        result
    }

    fn request_directory_sync_rebuild(&self) {
        let handle = self
            .state
            .sync_handle
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(handle) = handle {
            handle.request_rebuild();
        }
    }

    pub(crate) fn empty_directory_record(&self, account_id_hex: &str) -> UserDirectoryRecord {
        UserDirectoryRecord {
            account_id_hex: account_id_hex.to_owned(),
            npub: npub_for_account_id_lossy(account_id_hex),
            local_account: self.local_account_for_id(account_id_hex),
            profile: None,
            follows: Vec::new(),
            follow_source_relays: Vec::new(),
            follows_created_at: 0,
            relay_lists: AccountRelayListStatus::empty(),
            key_package: None,
        }
    }

    pub(crate) fn local_account_for_id(
        &self,
        account_id_hex: &str,
    ) -> Option<UserDirectoryLocalAccount> {
        self.resources
            .local_accounts()
            .ok()?
            .into_iter()
            .find(|account| account.account_id_hex == account_id_hex)
            .map(|account| UserDirectoryLocalAccount {
                label: account.label,
                local_signing: account.local_signing,
            })
    }
}

fn directory_entry_from_caches(
    caches: &[DirectoryCache],
    account_id_hex: &str,
) -> Result<Option<UserDirectoryRecord>, DirectoryError> {
    for cache in caches {
        if let Some(entry) = cache.entry(account_id_hex)? {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}

fn latest_search_graph_follows(
    caches: &[DirectoryCache],
    account_id_hex: &str,
) -> Result<Option<(Vec<String>, u64)>, DirectoryError> {
    let mut best: Option<(Vec<String>, u64)> = None;
    for cache in caches {
        if let Some((follows, created_at)) =
            cache.search_graph_follows_with_created_at(account_id_hex)?
            && best
                .as_ref()
                .is_none_or(|(_, current)| created_at > *current)
        {
            best = Some((follows, created_at));
        }
    }
    Ok(best)
}

fn reconcile_entry_follows_from_search_graph(
    entry: &mut UserDirectoryRecord,
    caches: &[DirectoryCache],
) -> Result<bool, DirectoryError> {
    let Some((graph_follows, graph_created_at)) =
        latest_search_graph_follows(caches, &entry.account_id_hex)?
    else {
        return Ok(false);
    };
    if graph_created_at > entry.follows_created_at {
        entry.follows = graph_follows;
        entry.follows_created_at = graph_created_at;
        return Ok(true);
    }
    Ok(false)
}

/// Clear cached NIP-65 / inbox relay lists that have become future-dated after
/// a backward local clock correction so reads ignore them without deleting the
/// stored observation evidence on disk.
fn clear_future_relay_lists(entry: &mut UserDirectoryRecord, freshness: DirectoryFreshness) {
    let mut cleared = false;
    if entry.relay_lists.nip65.created_at > freshness.max_created_at {
        entry.relay_lists.nip65 = AccountRelayListStatus::empty().nip65;
        cleared = true;
    }
    if entry.relay_lists.inbox.created_at > freshness.max_created_at {
        entry.relay_lists.inbox = AccountRelayListStatus::empty().inbox;
        cleared = true;
    }
    if cleared {
        entry.relay_lists.refresh();
    }
}

fn is_populated_relay_list(state: &crate::AccountRelayListState) -> bool {
    state.created_at > 0 || !state.relays.is_empty()
}

fn is_eligible_populated_relay_list(
    state: &crate::AccountRelayListState,
    freshness: DirectoryFreshness,
) -> bool {
    state.created_at <= freshness.max_created_at && is_populated_relay_list(state)
}

/// Choose between `preferred` and `alternate` relay-list states under
/// `freshness`: any eligible populated declaration beats a future-dated or
/// empty one; two eligible declarations compare by `created_at` (`preferred`
/// wins ties); future-dated evidence is retained only when neither side holds
/// an eligible declaration.
fn choose_relay_list_state(
    preferred: crate::AccountRelayListState,
    alternate: crate::AccountRelayListState,
    freshness: DirectoryFreshness,
) -> crate::AccountRelayListState {
    let pref_eligible = is_eligible_populated_relay_list(&preferred, freshness);
    let alt_eligible = is_eligible_populated_relay_list(&alternate, freshness);
    match (pref_eligible, alt_eligible) {
        (true, true) if alternate.created_at > preferred.created_at => alternate,
        (true, _) => preferred,
        (false, true) => alternate,
        (false, false) => {
            if alternate.created_at > preferred.created_at
                || (!is_populated_relay_list(&preferred) && is_populated_relay_list(&alternate))
            {
                alternate
            } else {
                preferred
            }
        }
    }
}

fn select_newer_directory_entry_with_freshness(
    preferred: Option<UserDirectoryRecord>,
    alternate: Option<UserDirectoryRecord>,
    freshness: DirectoryFreshness,
) -> Option<UserDirectoryRecord> {
    match (preferred, alternate) {
        (Some(preferred), Some(alternate)) => {
            let nip65 = choose_relay_list_state(
                preferred.relay_lists.nip65.clone(),
                alternate.relay_lists.nip65.clone(),
                freshness,
            );
            let inbox = choose_relay_list_state(
                preferred.relay_lists.inbox.clone(),
                alternate.relay_lists.inbox.clone(),
                freshness,
            );
            let mut merged = select_newer_directory_entry(Some(preferred), Some(alternate))?;
            merged.relay_lists.nip65 = nip65;
            merged.relay_lists.inbox = inbox;
            merged.relay_lists.refresh();
            Some(merged)
        }
        (Some(entry), None) | (None, Some(entry)) => Some(entry),
        (None, None) => None,
    }
}

fn merge_relay_list_status_with_freshness(
    mut current: AccountRelayListStatus,
    candidate: AccountRelayListStatus,
    freshness: DirectoryFreshness,
) -> AccountRelayListStatus {
    if current.nip65.created_at > freshness.max_created_at
        && is_eligible_populated_relay_list(&candidate.nip65, freshness)
    {
        current.nip65 = AccountRelayListStatus::empty().nip65;
    }
    if current.inbox.created_at > freshness.max_created_at
        && is_eligible_populated_relay_list(&candidate.inbox, freshness)
    {
        current.inbox = AccountRelayListStatus::empty().inbox;
    }
    merge_relay_list_status(current, candidate)
}

pub fn hydrate_directory_record(
    mut entry: UserDirectoryRecord,
    local_accounts: &HashMap<String, LocalAccountNames>,
) -> Result<UserDirectoryRecord, DirectoryError> {
    entry.account_id_hex = parse_account_id_hex(&entry.account_id_hex)?;
    entry.npub = npub_for_account_id(&entry.account_id_hex)?;
    entry.local_account = local_accounts
        .get(&entry.account_id_hex)
        .map(|names| names.directory.clone());
    entry.follows = normalize_account_ids(entry.follows)?;
    entry.follow_source_relays.sort();
    entry.follow_source_relays.dedup();
    Ok(entry)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod deletion_barrier_tests {
    use super::*;
    use transport_nostr_peeler::NostrTransportEvent;

    #[test]
    fn deletion_barriers_ignore_empty_and_incomplete_tags() {
        let record = RelayEventRecord {
            endpoints: Vec::new(),
            event: NostrTransportEvent::new_unsigned(
                "11".repeat(32),
                5,
                vec![vec![], vec!["e".into()], vec!["a".into()]],
                String::new(),
                &cgka_traits::SystemWallClock,
            ),
        };

        assert!(deletion_barriers(&record, DeletionEvidenceScope::KeyPackageQuery).is_empty());
    }
}
