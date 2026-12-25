//! Test hooks for `marmot-app`'s directory tests, built only with the
//! `test-support` feature. Each wraps a crate-private method so production
//! callers cannot reach it; the free items those tests need are re-exported
//! from the crate root under the same gate.

use std::sync::{Arc, Mutex};

use cgka_traits::TransportEndpoint;
use rusqlite::OptionalExtension;
use transport_nostr::{DirectoryRelayEventRecord, DirectorySyncPlan, MarmotRelayPlane};

use crate::FetchedKeyPackage;
use crate::cache::{DirectoryCache, DirectorySearchGraphRecord};
use crate::error::DirectoryError;
use crate::key_package_recovery::KeyPackageRecoveryRequest;
use crate::member_key_packages::{
    MemberKeyPackagePrewarmCache, MemberResolutionPurpose, ResolvedMemberKeyPackages,
};
use crate::observer::DirectoryObserver;
use crate::published_records::{DirectoryFreshness, MAX_KEY_PACKAGES_PER_ACCOUNT};
use crate::records::{
    FetchedFollowList, LocalAccountNames, UserDirectoryLocalAccount, UserDirectoryRecord,
    UserProfileMetadata,
};
use crate::resources::DirectoryAccount;
use crate::resources::{BlockListSink, DirectoryResources};
use crate::service::{Directory, DirectoryState};
use crate::sync::DirectorySyncHandle;

impl DirectoryCache {
    pub fn entry_for_test(
        &self,
        account_id_hex: &str,
    ) -> Result<Option<UserDirectoryRecord>, DirectoryError> {
        self.entry(account_id_hex)
    }

    pub fn entries_for_test(&self) -> Result<Vec<UserDirectoryRecord>, DirectoryError> {
        self.entries()
    }

    pub fn availability_evidence_revision_for_test(
        &self,
        follow_account_id_hex: &str,
    ) -> Result<i64, DirectoryError> {
        self.lock()?
            .query_row(
                "SELECT evidence_revision FROM follow_availability
                 WHERE follow_account_id_hex = ?1",
                [follow_account_id_hex],
                |row| row.get(0),
            )
            .optional()
            .map(|revision| revision.unwrap_or(0))
            .map_err(Into::into)
    }

    pub fn search_record_for_test(
        &self,
        account_id_hex: &str,
        now: i64,
    ) -> Result<Option<UserDirectoryRecord>, DirectoryError> {
        self.search_record(account_id_hex, now)
    }

    pub fn search_graph_follows_for_test(
        &self,
        account_id_hex: &str,
    ) -> Result<Option<Vec<String>>, DirectoryError> {
        self.search_graph_follows(account_id_hex)
    }

    pub fn put_search_graph_record_for_test(
        &self,
        record: &DirectorySearchGraphRecord,
        now: i64,
    ) -> Result<(), DirectoryError> {
        self.put_search_graph_record(record, now)
    }

    pub fn remember_search_graph_follows_for_test(
        &self,
        account_id_hex: &str,
        npub: &str,
        follows: &[String],
    ) -> Result<(), DirectoryError> {
        self.remember_search_graph_follows(account_id_hex, npub, follows, 0, false)?;
        Ok(())
    }

    /// Install a SQLite statement/row trace for dependent-crate regression tests.
    /// SQL and row identities must never be logged by production code.
    pub fn trace_queries_for_test(
        &self,
        mask: rusqlite::trace::TraceEventCodes,
        callback: Option<fn(rusqlite::trace::TraceEvent<'_>)>,
    ) -> Result<(), DirectoryError> {
        self.lock()?.trace_v2(mask, callback)?;
        Ok(())
    }
}

impl DirectoryFreshness {
    /// The bound a directory with this clock and skew applies.
    pub fn at_for_test(now: u64, max_future_skew: std::time::Duration) -> Self {
        Self::at(now, max_future_skew)
    }
}

impl LocalAccountNames {
    pub fn directory_for_test(&self) -> &UserDirectoryLocalAccount {
        &self.directory
    }
}

impl DirectoryState {
    pub fn member_key_package_prewarm_cache_for_test(
        &self,
    ) -> &Arc<Mutex<MemberKeyPackagePrewarmCache>> {
        &self.member_key_package_prewarm_cache
    }
}

impl DirectorySyncHandle {
    pub fn spawn_for_test<R: DirectoryResources + DirectoryObserver + BlockListSink>(
        directory: Directory<R>,
        relay_plane: MarmotRelayPlane,
    ) -> Self {
        Self::spawn(directory, relay_plane)
    }

    pub fn request_rebuild_for_test(&self) {
        self.request_rebuild()
    }
}

impl<R: DirectoryResources + DirectoryObserver> Directory<R> {
    pub async fn resolve_member_key_packages_for_purpose_for_test(
        &self,
        member_refs: Vec<String>,
        purpose: MemberResolutionPurpose,
        requirements: Option<&cgka_engine::key_package::KeyPackageRequirements>,
    ) -> Result<ResolvedMemberKeyPackages, DirectoryError> {
        self.resolve_member_key_packages_for_purpose(member_refs, purpose, requirements)
            .await
    }

    pub fn directory_sync_plan_for_test(&self) -> Result<DirectorySyncPlan, DirectoryError> {
        self.directory_sync_plan()
    }
}

impl<R: DirectoryResources> Directory<R> {
    pub fn public_event_query_relays_for_test(&self) -> Vec<TransportEndpoint> {
        self.public_event_query_relays()
    }

    pub fn public_event_supplementary_relays_for_test(
        &self,
        queried: &[TransportEndpoint],
        discovery_indexers: &[TransportEndpoint],
        author_relays: Vec<TransportEndpoint>,
    ) -> Vec<TransportEndpoint> {
        self.public_event_supplementary_relays(queried, discovery_indexers, author_relays)
    }

    pub fn public_event_refresh_cooling_down_for_test(&self, key: &str) -> bool {
        self.public_event_refresh_cooling_down(key)
    }

    pub fn start_public_event_refresh_cooldown_for_test(&self, key: String) {
        self.start_public_event_refresh_cooldown(key)
    }

    pub fn directory_entry_for_test(
        &self,
        account_id_hex: &str,
    ) -> Result<Option<UserDirectoryRecord>, DirectoryError> {
        self.directory_entry(account_id_hex)
    }

    pub fn directory_freshness_for_test(&self) -> DirectoryFreshness {
        self.directory_freshness()
    }

    pub fn reset_availability_for_test(&self, account_id_hex: &str) {
        Directory::reset_availability_cadence(self, account_id_hex);
    }

    pub fn notify_availability_admission_for_test(&self) -> Arc<tokio::sync::Notify> {
        let notify = Arc::new(tokio::sync::Notify::new());
        *self
            .state
            .availability_admission
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(notify.clone());
        notify
    }

    pub fn availability_evidence_revision_for_test(
        &self,
        account: &DirectoryAccount,
        follow_account_id_hex: &str,
    ) -> Result<i64, DirectoryError> {
        self.resources
            .cache_for_account(account)?
            .availability_evidence_revision_for_test(follow_account_id_hex)
    }

    pub fn remember_directory_user_with_reason_for_test(
        &self,
        account_id_hex: &str,
        reason: &str,
    ) -> Result<(), DirectoryError> {
        self.remember_directory_user_with_reason(account_id_hex, reason)
    }

    pub fn remember_directory_follow_list_for_test(
        &self,
        account_id_hex: &str,
        follow_list: &FetchedFollowList,
    ) -> Result<(), DirectoryError> {
        self.remember_directory_follow_list(account_id_hex, follow_list)
    }

    pub fn remember_directory_profile_if_newer_for_test(
        &self,
        account_id_hex: &str,
        profile: &UserProfileMetadata,
    ) -> Result<(), DirectoryError> {
        self.remember_directory_profile_if_newer(account_id_hex, profile)
    }

    pub fn save_directory_entry_for_test(
        &self,
        entry: &UserDirectoryRecord,
    ) -> Result<(), DirectoryError> {
        self.save_directory_entry(entry)
    }

    pub fn save_directory_entry_with_reason_for_test(
        &self,
        entry: &UserDirectoryRecord,
        reason: &str,
    ) -> Result<(), DirectoryError> {
        self.save_directory_entry_with_reason(entry, reason)
    }

    pub fn local_account_for_id_for_test(
        &self,
        account_id_hex: &str,
    ) -> Option<UserDirectoryLocalAccount> {
        self.local_account_for_id(account_id_hex)
    }

    pub fn empty_directory_record_for_test(&self, account_id_hex: &str) -> UserDirectoryRecord {
        self.empty_directory_record(account_id_hex)
    }

    /// Runs recovery over `observed` and an earlier read's `hints`, with
    /// `discovery` as its supplementary relays, then final selection after
    /// losing the packages recovery selected, as wall-clock revalidation can.
    pub async fn recover_then_lose_selection_for_test(
        &self,
        account_id_hex: &str,
        observed: Vec<DirectoryRelayEventRecord>,
        hints: Vec<DirectoryRelayEventRecord>,
        primary_complete: bool,
        discovery: Vec<TransportEndpoint>,
        requirements: &cgka_engine::key_package::KeyPackageRequirements,
    ) -> Result<Vec<FetchedKeyPackage>, DirectoryError> {
        let mut recovered = self
            .recover_key_package_records(KeyPackageRecoveryRequest {
                account: account_id_hex,
                searched: &[],
                observed,
                hints,
                primary_complete,
                discovery: &discovery,
                requirements: Some(requirements),
                allowed_ciphersuites: None,
                fence: None,
                cached_target: None,
                wanted: MAX_KEY_PACKAGES_PER_ACCOUNT,
            })
            .await?;
        let lost = recovered
            .select(account_id_hex, None)?
            .into_iter()
            .map(|fetched| fetched.key_package_event_id)
            .collect::<Vec<_>>();
        recovered
            .records
            .retain(|record| !lost.contains(&record.event.id));
        recovered.select(account_id_hex, None)
    }
}

#[cfg(test)]
pub(crate) mod fixtures {
    use super::*;
    use cgka_engine::account_identity_proof::{
        AccountIdentityProofRequest, AccountIdentityProofSigner,
    };
    use cgka_traits::engine::KeyPackage;
    use nostr::prelude::{Event, EventBuilder, FinalizeEvent, Keys, Kind, Tag, Timestamp};
    use transport_nostr_adapter::{KIND_MARMOT_KEY_PACKAGE, NostrKeyPackagePublication};
    use transport_nostr_peeler::NostrTransportEvent;

    pub(crate) fn config() -> crate::DirectoryConfig {
        crate::DirectoryConfig {
            directory_relays: vec![],
            default_relays: vec![],
            discovery_indexers: vec![],
            max_future_skew: std::time::Duration::from_secs(60),
            open_ranking: None,
            fallback_seeds: vec![],
            http_builder: || Err("test HTTP builder unused"),
            test_clock: None,
        }
    }

    struct TestProofSigner(Keys);

    impl AccountIdentityProofSigner for TestProofSigner {
        fn sign_account_identity_proof(
            &self,
            request: &AccountIdentityProofRequest,
        ) -> Result<[u8; 64], String> {
            let event = request
                .proof_event()
                .and_then(|event| event.finalize(&self.0).map_err(|err| err.to_string()))?;
            request.signature_from_signed_event(event)
        }
    }

    pub(crate) fn engine_builder(
        keys: &Keys,
    ) -> cgka_engine::EngineBuilder<storage_sqlite::SqliteAccountStorage> {
        cgka_engine::EngineBuilder::new(storage_sqlite::SqliteAccountStorage::in_memory().unwrap())
            .identity(keys.public_key().to_bytes().to_vec())
            .account_identity_proof_signer(Arc::new(TestProofSigner(keys.clone())))
            .peeler(Box::new(transport_nostr_peeler::NostrMlsPeeler::default()))
    }

    pub(crate) fn relay_record(event: &Event) -> DirectoryRelayEventRecord {
        DirectoryRelayEventRecord {
            endpoints: vec![TransportEndpoint("wss://relay.example".into())],
            event: NostrTransportEvent::from_nostr_event(event).unwrap(),
        }
    }

    pub(crate) fn publication(
        keys: &Keys,
        key_package: KeyPackage,
        slot: &str,
    ) -> NostrKeyPackagePublication {
        let metadata = cgka_engine::key_package_metadata(&key_package).unwrap();
        let tag = |id: &u16| format!("0x{id:04x}");
        NostrKeyPackagePublication {
            client_name: None,
            account_id: cgka_traits::MemberId::new(keys.public_key().to_bytes().to_vec()),
            key_package,
            key_package_slot_id: slot.to_owned(),
            key_package_ref: metadata.key_package_ref_hex,
            mls_ciphersuite: tag(&metadata.ciphersuite),
            mls_extensions: metadata.mls_extensions.iter().map(tag).collect(),
            mls_proposals: metadata.mls_proposals.iter().map(tag).collect(),
            app_components: metadata
                .app_components
                .iter()
                .filter(|id| {
                    **id >= cgka_traits::app_components::PRIVATE_USE_APP_COMPONENT_ID_START
                })
                .map(tag)
                .collect(),
            publish_endpoints: vec![TransportEndpoint("wss://relay.example".into())],
        }
    }

    pub(crate) fn sign_package(
        keys: &Keys,
        publication: NostrKeyPackagePublication,
        created_at: u64,
    ) -> Event {
        let event = publication.to_event_at(created_at).unwrap();
        EventBuilder::new(Kind::from(KIND_MARMOT_KEY_PACKAGE as u16), event.content)
            .tags(event.tags.into_iter().map(|tag| Tag::parse(tag).unwrap()))
            .custom_created_at(Timestamp::from_secs(created_at))
            .finalize(keys)
            .unwrap()
    }
}
