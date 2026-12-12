//! Directory, identity-resolution, profile, and Markdown-preview commands.

use std::sync::Arc;

use marmot_app::UserSearchParams;

use crate::conversions::{
    CachedIdentityProjectionFfi, UserProfileMetadataFfi, normalize_member_ref_ffi,
};
use crate::errors::MarmotKitError;
use crate::markdown::{self, MarkdownDocumentFfi};
use crate::subscriptions::UserSearchSubscription;
use crate::{Marmot, conversions, endpoints};

#[marmot_uniffi_macros::on_tokio_runtime]
#[uniffi::export]
impl Marmot {
    /// Best-effort cached display name for an account id. Returns the Nostr
    /// kind:0 display_name/name when the runtime has projected one, or the
    /// local account label if the id refers to one of our own accounts.
    /// `None` when nothing is known yet — call `refresh_directory` to fetch.
    pub fn display_name(&self, account_id_hex: String) -> Option<String> {
        self.runtime.display_name_for_account_id(&account_id_hex)
    }

    /// Convert a hex account id (Nostr public key) into its `npub…` bech32
    /// form for display. `None` if the hex isn't a valid public key.
    pub fn npub(&self, account_id_hex: String) -> Option<String> {
        marmot_app::npub_for_account_id(&account_id_hex).ok()
    }

    /// Normalize a public-key reference (hex, `npub`, `nostr:npub`,
    /// `nprofile`, `nostr:nprofile`, or a `marmot://profile/` link) to
    /// canonical hex. `None` if it isn't a valid public identity
    /// reference. nprofile relay hints are discarded. Duplicate type-0
    /// TLV entries keep the first key. After wrapper normalization, the
    /// nprofile fallback rejects encoded tokens longer than 1023 UTF-8
    /// bytes; a valid 1023-byte token still decodes when wrapped. Used
    /// to resolve a scanned or deep-linked mention back to the account
    /// id the rest of the API expects.
    pub fn account_id_hex(&self, reference: String) -> Option<String> {
        normalize_member_ref_ffi(&reference)
            .ok()
            .map(|normalized| normalized.account_id_hex)
    }

    /// Deterministic cosmetic display name for a canonical hex account id.
    ///
    /// The seed is hashed as supplied UTF-8 text and is not normalized.
    /// Decode a scanned reference with [`Self::account_id_hex`] first.
    /// This does not start networking or mutate a profile.
    pub fn default_profile_pseudonym(&self, account_id_hex: String) -> String {
        marmot_app::default_profile_pseudonym(&account_id_hex)
    }

    /// Random cosmetic display name from the shared wordlists.
    ///
    /// This does not generate a signing key, create an account, or
    /// promise uniqueness or anonymity.
    pub fn random_profile_pseudonym(&self) -> String {
        marmot_app::random_profile_pseudonym()
    }

    /// Parse plaintext message content into the same Markdown AST returned on
    /// message and timeline records. Useful for draft previews and host-side
    /// fallback rendering.
    pub fn parse_markdown(&self, text: String) -> MarkdownDocumentFfi {
        markdown::parse_markdown_document(&text)
    }

    /// Full cached Nostr kind:0 profile for an account id (name, display
    /// name, about, picture, nip05, lud16), if the runtime has one
    /// projected. The local account's own profile is cached immediately
    /// after `publish_user_profile` from the submitted value, without
    /// reparsing it. Other accounts' profiles populate via
    /// `refresh_profile` / `refresh_directory` and are sanitized on ingest:
    /// `about` keeps normalized LF line breaks, and every other known
    /// string stays single-line. Tab and other controls (NUL, ESC, BEL,
    /// DEL, C1) are removed. A cached bio flattened by an older build stays
    /// until a newer event replaces it; an equal timestamp does not.
    /// Returns `None` when nothing is cached yet.
    pub fn user_profile(
        &self,
        account_id_hex: String,
    ) -> Result<Option<UserProfileMetadataFfi>, MarmotKitError> {
        let entry = self
            .app
            .directory()
            .directory_entry_for_account_id(&account_id_hex)?;
        Ok(entry.and_then(|record| record.profile).map(Into::into))
    }

    /// Bounded local cached-identity page for many account IDs.
    ///
    /// This is a cache read, not a network refresh. The page is order-stable
    /// and returns one row per input, including duplicates. Invalid IDs become
    /// rows with `account_id_hex = None` rather than failing the page.
    /// `profile` is the only signal that remotely cached kind:0 metadata is
    /// available; a local-only `resolved_name` must not be treated as remote
    /// identity. Maximum page size is 100 account IDs.
    pub fn cached_identity_projections(
        &self,
        account_id_hexes: Vec<String>,
    ) -> Result<Vec<CachedIdentityProjectionFfi>, MarmotKitError> {
        if account_id_hexes.len() > marmot_app::MAX_CACHED_IDENTITY_PAGE_SIZE {
            return Err(MarmotKitError::InvalidCachedIdentityPage {
                max_accounts: marmot_app::MAX_CACHED_IDENTITY_PAGE_SIZE as u64,
            });
        }
        Ok(self
            .app
            .directory()
            .cached_identity_projections_for_account_ids(&account_id_hexes)?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// Network-free availability of the selected account's direct follows.
    /// Results are keyset-paged by canonical account id, at most 100 rows.
    /// `Ready` means a current compatible KeyPackage was selected; it never
    /// proves installation of any particular client.
    pub fn follow_availability_page(
        &self,
        account_ref: String,
        after: Option<String>,
        limit: u32,
    ) -> Result<conversions::FollowAvailabilityPageFfi, MarmotKitError> {
        Ok(self
            .runtime
            .follow_availability_page(&account_ref, after.as_deref(), limit as usize)?
            .into())
    }

    /// Refresh at most 100 direct follows with bounded target lookups. Partial
    /// results persist as each target finishes and remain readable while this
    /// call runs. Repeated calls share an active refresh and completed refreshes
    /// have a 60-second cadence. Clean negatives expire after 15 minutes.
    pub async fn refresh_follow_availability(
        &self,
        account_ref: String,
    ) -> Result<conversions::FollowAvailabilityRefreshStatusFfi, MarmotKitError> {
        Ok(self
            .runtime
            .refresh_follow_availability(&account_ref)
            .await?
            .into())
    }

    /// Current or last direct-follow refresh progress for this account.
    pub fn follow_availability_status(
        &self,
        account_ref: String,
    ) -> Result<conversions::FollowAvailabilityRefreshStatusFfi, MarmotKitError> {
        Ok(self
            .runtime
            .follow_availability_status(&account_ref)?
            .into())
    }

    /// Cancel only the operation returned by the refresh status API. Returns
    /// false when that operation already finished or a newer one replaced it.
    pub fn cancel_follow_availability(
        &self,
        account_ref: String,
        operation_id: u64,
    ) -> Result<bool, MarmotKitError> {
        Ok(self
            .runtime
            .cancel_follow_availability(&account_ref, operation_id)?)
    }

    /// Cached Nostr kind:0 `website` metadata for an account id, when it is a
    /// string. The generic profile record intentionally exposes the fields the
    /// host can publish; this read-only accessor preserves arbitrary kind:0
    /// metadata while still making the standard website field available to
    /// profile presentation surfaces.
    pub fn user_profile_website(
        &self,
        account_id_hex: String,
    ) -> Result<Option<String>, MarmotKitError> {
        let entry = self
            .app
            .directory()
            .directory_entry_for_account_id(&account_id_hex)?;
        Ok(entry.and_then(|record| record.profile).and_then(|profile| {
            profile
                .extra
                .get("website")
                .and_then(|value| value.as_str())
                .map(str::to_owned)
        }))
    }

    /// Fetch and cache an account's own Nostr kind:0 profile from `relays`.
    /// After this resolves, `user_profile` / `display_name` return the
    /// freshly-fetched metadata (name, picture, etc.) for that account.
    pub async fn refresh_profile(
        &self,
        account_id_hex: String,
        relays: Vec<String>,
    ) -> Result<(), MarmotKitError> {
        self.app
            .directory()
            .refresh_profile_for_account_id(&account_id_hex, endpoints(&relays))
            .await?;
        Ok(())
    }

    /// Fetch and cache Nostr kind:0 profiles for up to 100 account IDs in
    /// batched relay queries using MDK-selected relays for `account_ref`
    /// (up to 16 trusted directory/default and account safe NIP-65 write relays
    /// queried per endpoint for failure isolation, plus up to 32 author-scoped
    /// cached peer NIP-65 write relays capped at 4 per peer and run up to 8 at
    /// a time; peers past the 32-relay peer cap are still queried on trusted
    /// relays), then return the refreshed cached identity projections in input
    /// order. Refreshed profiles that are found are cached in the directory;
    /// IDs with no profile returned are not added. Duplicates are preserved;
    /// invalid IDs become rows with `account_id_hex = None` rather than failing
    /// the batch. Empty input validates `account_ref` with no network I/O;
    /// passing more than 100 IDs fails with `InvalidCachedIdentityPage`.
    pub async fn refresh_profiles(
        &self,
        account_ref: String,
        account_id_hexes: Vec<String>,
    ) -> Result<Vec<CachedIdentityProjectionFfi>, MarmotKitError> {
        Ok(self
            .runtime
            .refresh_profiles_for_account_ids(&account_ref, &account_id_hexes)
            .await?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// Cached NIP-65 and inbox relay lists for any account id — no network.
    /// An account with nothing cached yet returns an empty status with both
    /// kinds in `missing` rather than erroring; call
    /// `refresh_user_relay_lists` to fetch.
    pub fn user_relay_lists(
        &self,
        account_id_hex: String,
    ) -> Result<conversions::AccountRelayListsFfi, MarmotKitError> {
        Ok(self
            .app
            .directory()
            .account_relay_list_status_for_account_id(&account_id_hex)?
            .into())
    }

    /// Fetch an account's published NIP-65 and inbox relay lists from
    /// `relays`, updating the cache. An account with nothing published
    /// reports both kinds in `missing` rather than erroring.
    pub async fn refresh_user_relay_lists(
        &self,
        account_id_hex: String,
        relays: Vec<String>,
    ) -> Result<conversions::AccountRelayListsFfi, MarmotKitError> {
        Ok(self
            .app
            .directory()
            .fetch_account_relay_list_status_for_account_id(&account_id_hex, endpoints(&relays))
            .await?
            .into())
    }

    /// Search public identities cached through any connected account, without
    /// network or group-membership work. Follow flags refer only to the selected
    /// searcher. Call off the UI thread; zero limit returns no rows.
    pub fn search_cached_users(
        &self,
        account_id_hex: String,
        query: String,
        limit: u32,
    ) -> Result<Vec<conversions::UserDirectorySearchResultFfi>, MarmotKitError> {
        Ok(self
            .app
            .directory()
            .search_cached_users(&account_id_hex, &query, limit as usize)?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// Stream cached public identities across accounts, then independent provider
    /// and graph results. The radius window bounds known social distances;
    /// cached/provider identities without a known distance remain discoverable.
    /// Those identities can recur when paging radii: deduplicate by account id
    /// across pages as well as within each subscription.
    ///
    /// Returns without waiting for group membership. Consume until completion,
    /// inserting `new_results` and replacing `updated_results` by account id.
    /// Release the subscription on query/account changes to cancel its work.
    /// Direct-follow labels use `is_followed_by_searcher`, not radius 1 (which
    /// also includes group co-members). Search never promotes strangers into
    /// the directory's live subscription set.
    pub async fn search_users(
        &self,
        account_id_hex: String,
        query: String,
        radius_start: u8,
        radius_end: u8,
    ) -> Result<Arc<UserSearchSubscription>, MarmotKitError> {
        let inner = self
            .runtime
            .search_users(UserSearchParams {
                searcher_account_id_hex: account_id_hex,
                query,
                radius_start,
                radius_end,
                radius_one_seeds: Vec::new(),
            })
            .await?;
        Ok(UserSearchSubscription::new(inner))
    }
}

#[cfg(test)]
mod tests {
    use cgka_traits::TransportEndpoint;
    use marmot_account::AccountHome;
    use marmot_app::{AccountSetupReadiness, AccountSetupRequest, MarmotApp, MarmotAppRuntime};
    use nostr_relay_builder::MockRelay;

    use super::*;
    use crate::conversions::{
        MatchQualityFfi, MatchedFieldFfi, SearchUpdateTriggerFfi, UserSearchUpdateFfi,
    };

    async fn wait_for_network_ready(runtime: &MarmotAppRuntime, account_ref: &str) {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                if runtime.account_setup_readiness(account_ref).unwrap()
                    == AccountSetupReadiness::NetworkReady
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("generated identity must become network-ready");
    }

    #[test]
    fn user_relay_lists_cached_path_reads_without_network() {
        let dir = tempfile::tempdir().expect("tempdir");
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        let runtime = app.runtime();
        let kit = Marmot { app, runtime };

        // Valid but unknown id: empty status reporting both kinds missing,
        // not an error. The relay URL above is never dialed.
        let unknown = format!("{:064x}", 47);
        let status = kit.user_relay_lists(unknown).expect("unknown id");
        assert!(!status.complete);
        assert_eq!(status.missing.len(), 2);
        assert!(status.nip65.relays.is_empty());
        assert!(status.inbox.relays.is_empty());

        let error = kit
            .user_relay_lists("not-a-public-key".to_owned())
            .expect_err("malformed id");
        assert!(matches!(error, MarmotKitError::InvalidIdentity { .. }));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn user_relay_list_bindings_cover_published_missing_and_invalid_ids() {
        let relay = MockRelay::run().await.expect("start mock relay");
        let relay_url = relay.url().await.to_string();
        let root = tempfile::tempdir().expect("tempdir");
        let app = MarmotApp::with_relays(root.path(), vec![relay_url.clone()]);
        let runtime = app.runtime();
        let kit = Marmot { app, runtime };
        let endpoint = TransportEndpoint(relay_url.clone());
        let account = kit
            .runtime
            .create_identity(AccountSetupRequest {
                default_relays: vec![endpoint.clone()],
                bootstrap_relays: vec![endpoint],
                publish_missing_relay_lists: true,
                publish_initial_key_package: false,
                ..AccountSetupRequest::default()
            })
            .await
            .expect("create identity");
        let account_id_hex = account.account.account_id_hex;
        wait_for_network_ready(&kit.runtime, &account_id_hex).await;

        let fetched = kit
            .refresh_user_relay_lists(account_id_hex.clone(), vec![relay_url.clone()])
            .await
            .expect("fetch published lists");
        assert!(fetched.complete);
        assert!(!fetched.nip65.relays.is_empty());
        assert!(!fetched.inbox.relays.is_empty());

        let cached = kit
            .user_relay_lists(account_id_hex)
            .expect("cached read after fetch");
        assert!(cached.complete);

        let unknown = format!("{:064x}", 47);
        let absent = kit
            .refresh_user_relay_lists(unknown, vec![relay_url])
            .await
            .expect("unpublished id reports missing, not error");
        assert!(!absent.complete);
        assert_eq!(absent.missing.len(), 2);

        let error = kit
            .refresh_user_relay_lists("not-a-public-key".to_owned(), Vec::new())
            .await
            .expect_err("malformed id");
        assert!(matches!(error, MarmotKitError::InvalidIdentity { .. }));
    }

    #[test]
    fn cached_identity_projections_cover_mixed_local_unknown_duplicate_and_malformed_ids() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = AccountHome::open(dir.path());
        let alice = home.create_account("alice").expect("create alice");
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        let runtime = app.runtime();
        let kit = Marmot { app, runtime };
        let unknown = format!("{:064x}", 47);

        let page = kit
            .cached_identity_projections(vec![
                alice.account_id_hex.clone(),
                "not-a-public-key".to_owned(),
                unknown.clone(),
                alice.account_id_hex.clone(),
            ])
            .expect("project page");

        assert_eq!(page.len(), 4);
        assert_eq!(
            page[0].account_id_hex.as_deref(),
            Some(alice.account_id_hex.as_str())
        );
        assert!(page[0].profile.is_none());
        assert_eq!(page[0].local_label.as_deref(), Some("alice"));
        assert_eq!(page[0].resolved_name.as_deref(), Some("alice"));

        assert_eq!(page[1].requested_id, "not-a-public-key");
        assert_eq!(page[1].account_id_hex, None);
        assert!(page[1].profile.is_none());
        assert_eq!(page[1].resolved_name, None);

        assert_eq!(page[2].account_id_hex.as_deref(), Some(unknown.as_str()));
        assert!(page[2].profile.is_none());
        assert_eq!(page[2].local_label, None);
        assert_eq!(page[2].resolved_name, None);

        assert_eq!(page[3].requested_id, alice.account_id_hex);
        assert_eq!(page[3].local_label.as_deref(), Some("alice"));
    }

    #[test]
    fn cached_identity_projections_reject_an_oversized_page() {
        let dir = tempfile::tempdir().expect("tempdir");
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        let runtime = app.runtime();
        let kit = Marmot { app, runtime };
        let oversized = vec!["00".repeat(32); marmot_app::MAX_CACHED_IDENTITY_PAGE_SIZE + 1];

        assert!(matches!(
            kit.cached_identity_projections(oversized),
            Err(MarmotKitError::InvalidCachedIdentityPage { max_accounts: 100 })
        ));
    }

    #[test]
    fn cached_identity_projections_include_a_published_local_profile() {
        let test_thread = std::thread::Builder::new()
            .name("ffi-cached-identity-profile".to_owned())
            .stack_size(4 * 1024 * 1024)
            .spawn(|| {
                let test_runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                test_runtime.block_on(cached_identity_published_profile_body());
            })
            .unwrap();
        test_thread.join().unwrap();
    }

    async fn cached_identity_published_profile_body() {
        let relay = MockRelay::run().await.expect("start mock relay");
        let relay_url = relay.url().await.to_string();
        let root = tempfile::tempdir().expect("tempdir");
        let app = MarmotApp::with_relays(root.path(), vec![relay_url.clone()]);
        let runtime = app.runtime();
        let kit = Marmot { app, runtime };
        let endpoint = TransportEndpoint(relay_url);
        let account = kit
            .runtime
            .create_identity(AccountSetupRequest {
                default_relays: vec![endpoint.clone()],
                bootstrap_relays: vec![endpoint],
                publish_missing_relay_lists: true,
                publish_initial_key_package: true,
                ..AccountSetupRequest::default()
            })
            .await
            .expect("create identity");
        let account_id_hex = account.account.account_id_hex;
        wait_for_network_ready(&kit.runtime, &account_id_hex).await;

        kit.publish_user_profile(
            account_id_hex.clone(),
            UserProfileMetadataFfi {
                name: Some("needle".to_owned()),
                display_name: Some("Needle".to_owned()),
                ..Default::default()
            },
            Vec::new(),
            Vec::new(),
        )
        .await
        .expect("publish profile");

        let unknown = format!("{:064x}", 47);
        let page = kit
            .cached_identity_projections(vec![account_id_hex.clone(), unknown.clone()])
            .expect("project page");

        assert_eq!(
            page[0].account_id_hex.as_deref(),
            Some(account_id_hex.as_str())
        );
        assert_eq!(
            page[0]
                .profile
                .as_ref()
                .and_then(|profile| profile.display_name.as_deref()),
            Some("Needle")
        );
        assert!(page[0].local_label.is_some());
        assert_eq!(page[0].resolved_name.as_deref(), Some("Needle"));
        assert_eq!(page[1].account_id_hex.as_deref(), Some(unknown.as_str()));
        assert!(page[1].profile.is_none());
        assert_eq!(page[1].resolved_name, None);
    }

    #[test]
    fn fetched_profile_preserves_multiline_about_through_bindings() {
        let test_thread = std::thread::Builder::new()
            .name("ffi-multiline-profile".to_owned())
            .stack_size(4 * 1024 * 1024)
            .spawn(|| {
                let test_runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                test_runtime.block_on(fetched_multiline_profile_body());
            })
            .unwrap();
        test_thread.join().unwrap();
    }

    async fn fetched_multiline_profile_body() {
        let relay = MockRelay::run().await.expect("start mock relay");
        let relay_url = relay.url().await.to_string();
        let publisher_root = tempfile::tempdir().expect("publisher tempdir");
        let publisher = MarmotApp::with_relays(publisher_root.path(), vec![relay_url.clone()]);
        let publisher_runtime = publisher.runtime();
        let publisher_kit = Marmot {
            app: publisher,
            runtime: publisher_runtime,
        };
        let endpoint = TransportEndpoint(relay_url.clone());
        let account = publisher_kit
            .runtime
            .create_identity(AccountSetupRequest {
                default_relays: vec![endpoint.clone()],
                bootstrap_relays: vec![endpoint],
                publish_missing_relay_lists: true,
                publish_initial_key_package: false,
                ..AccountSetupRequest::default()
            })
            .await
            .expect("create publisher identity");
        let account_id_hex = account.account.account_id_hex;
        wait_for_network_ready(&publisher_kit.runtime, &account_id_hex).await;

        let payload = "  first\r\nsecond\u{1b}[2J\n\nthird  ";
        publisher_kit
            .publish_user_profile(
                account_id_hex.clone(),
                UserProfileMetadataFfi {
                    name: Some(payload.to_owned()),
                    display_name: Some(payload.to_owned()),
                    about: Some(payload.to_owned()),
                    picture: Some(payload.to_owned()),
                    banner: Some(payload.to_owned()),
                    nip05: Some(payload.to_owned()),
                    lud16: Some(payload.to_owned()),
                },
                Vec::new(),
                Vec::new(),
            )
            .await
            .expect("publish mixed profile");

        let reader_root = tempfile::tempdir().expect("reader tempdir");
        let reader = MarmotApp::with_relays(reader_root.path(), vec![relay_url.clone()]);
        let reader_runtime = reader.runtime();
        let reader_kit = Marmot {
            app: reader,
            runtime: reader_runtime,
        };
        reader_kit
            .refresh_profile(account_id_hex.clone(), vec![relay_url])
            .await
            .expect("reader fetches published profile");

        let expected_about = "first\nsecond[2J\n\nthird";
        let expected_single = "firstsecond[2Jthird";
        let fetched = reader_kit
            .user_profile(account_id_hex.clone())
            .expect("cached profile")
            .expect("profile present");
        assert_eq!(fetched.about.as_deref(), Some(expected_about));
        assert_eq!(fetched.name.as_deref(), Some(expected_single));
        assert_eq!(fetched.display_name.as_deref(), Some(expected_single));
        assert_eq!(fetched.picture.as_deref(), Some(expected_single));
        assert_eq!(fetched.banner.as_deref(), Some(expected_single));
        assert_eq!(fetched.nip05.as_deref(), Some(expected_single));
        assert_eq!(fetched.lud16.as_deref(), Some(expected_single));

        let page = reader_kit
            .cached_identity_projections(vec![account_id_hex.clone()])
            .expect("projection");
        assert_eq!(
            page[0]
                .profile
                .as_ref()
                .and_then(|profile| profile.about.as_deref()),
            Some(expected_about)
        );
        assert_eq!(
            page[0]
                .profile
                .as_ref()
                .and_then(|profile| profile.name.as_deref()),
            Some(expected_single)
        );

        let reread = reader_kit
            .user_profile(account_id_hex.clone())
            .expect("reread")
            .expect("still cached");
        assert_eq!(reread.about.as_deref(), Some(expected_about));

        drop(reader_kit);
        let reopened = MarmotApp::with_relays(reader_root.path(), Vec::new());
        let reopened_runtime = reopened.runtime();
        let reopened_kit = Marmot {
            app: reopened,
            runtime: reopened_runtime,
        };
        let persisted = reopened_kit
            .user_profile(account_id_hex)
            .expect("reopened profile")
            .expect("persisted");
        assert_eq!(persisted.about.as_deref(), Some(expected_about));
        assert_eq!(persisted.name.as_deref(), Some(expected_single));
    }

    #[test]
    fn user_search_streams_typed_results_through_the_ffi_subscription() {
        // Composes UniFFI, the app runtime, and the search traversal. Debug
        // builds need more than libtest's default 2 MiB stack for that chain,
        // matching `draft_round_trip_crosses_runtime_and_ffi_boundaries`.
        let test_thread = std::thread::Builder::new()
            .name("ffi-user-search-stream".to_owned())
            .stack_size(4 * 1024 * 1024)
            .spawn(|| {
                let test_runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                test_runtime.block_on(user_search_stream_body());
            })
            .unwrap();
        test_thread.join().unwrap();
    }

    async fn user_search_stream_body() {
        let relay = MockRelay::run().await.expect("start mock relay");
        let relay_url = relay.url().await.to_string();
        let root = tempfile::tempdir().expect("tempdir");
        let app = MarmotApp::with_relays(root.path(), vec![relay_url.clone()]);
        let runtime = app.runtime();
        let kit = Marmot { app, runtime };
        let endpoint = TransportEndpoint(relay_url);
        let account = kit
            .runtime
            .create_identity(AccountSetupRequest {
                default_relays: vec![endpoint.clone()],
                bootstrap_relays: vec![endpoint],
                publish_missing_relay_lists: true,
                publish_initial_key_package: true,
                ..AccountSetupRequest::default()
            })
            .await
            .expect("create identity");
        let account_id_hex = account.account.account_id_hex;
        wait_for_network_ready(&kit.runtime, &account_id_hex).await;

        // Publishing the local account's own profile caches it, which puts a
        // findable record at radius 0 without reaching past the relay boundary.
        kit.publish_user_profile(
            account_id_hex.clone(),
            UserProfileMetadataFfi {
                name: Some("needle".to_owned()),
                ..Default::default()
            },
            Vec::new(),
            Vec::new(),
        )
        .await
        .expect("publish profile");

        let cached = kit
            .search_cached_users(account_id_hex.clone(), "needle".into(), 20)
            .unwrap();
        assert_eq!(cached.len(), 1);
        assert_eq!(cached[0].account_id_hex, account_id_hex);
        assert!(!cached[0].is_followed_by_searcher);

        let subscription = kit
            .search_users(account_id_hex.clone(), "needle".to_owned(), 0, 0)
            .await
            .expect("start search");

        let mut updates: Vec<UserSearchUpdateFfi> = Vec::new();
        while let Some(update) = subscription.next_update().await {
            updates.push(update);
        }

        let matched = updates
            .iter()
            .flat_map(|update| &update.new_results)
            .find(|result| result.account_id_hex == account_id_hex)
            .expect("the published profile is findable at radius 0");
        assert_eq!(matched.radius, 0);
        assert!(matches!(matched.matched_field, MatchedFieldFfi::Name));
        assert!(matches!(matched.match_quality, MatchQualityFfi::Exact));

        // The stream must terminate, and terminate exactly once, on the
        // terminal trigger — a host loops on `next_update` until it sees `None`.
        assert!(matches!(
            updates.last().expect("at least one update").trigger,
            SearchUpdateTriggerFfi::SearchCompleted
        ));
        assert!(subscription.next_update().await.is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn availability_ffi() {
        let root = tempfile::tempdir().unwrap();
        let app = MarmotApp::with_relay(root.path(), "wss://relay.example");
        let runtime = app.runtime();
        let kit = Marmot { app, runtime };
        let account = kit
            .runtime
            .create_identity_local_ready(AccountSetupRequest {
                default_relays: vec![TransportEndpoint("wss://relay.example".into())],
                ..AccountSetupRequest::default()
            })
            .await
            .unwrap()
            .account;

        let idle = kit
            .follow_availability_status(account.account_id_hex.clone())
            .unwrap();
        assert_eq!(idle.operation_id, None);
        assert!(matches!(
            idle.phase,
            conversions::FollowAvailabilityRefreshPhaseFfi::Idle
        ));
        assert!(
            kit.follow_availability_page(account.account_id_hex.clone(), None, 100)
                .unwrap()
                .rows
                .is_empty()
        );

        let complete = kit
            .refresh_follow_availability(account.account_id_hex.clone())
            .await
            .unwrap();
        assert!(matches!(
            complete.phase,
            conversions::FollowAvailabilityRefreshPhaseFfi::Complete
        ));
        assert_eq!(complete.total, 0);
        let throttled = kit
            .refresh_follow_availability(account.account_id_hex.clone())
            .await
            .unwrap();
        assert!(matches!(
            throttled.phase,
            conversions::FollowAvailabilityRefreshPhaseFfi::Throttled
        ));
        assert!(
            !kit.cancel_follow_availability(
                account.account_id_hex,
                complete.operation_id.unwrap(),
            )
            .unwrap()
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn refresh_profiles_batches_fetches_and_returns_ordered_projections() {
        let dir_relay = MockRelay::run().await.expect("start directory mock relay");
        let dir_url = dir_relay.url().await.to_string();
        let peer_outbox_relay = MockRelay::run()
            .await
            .expect("start peer outbox mock relay");
        let peer_outbox_url = peer_outbox_relay.url().await.to_string();

        // Bob publishes his kind:0 profile on the configured directory relay.
        let bob_hex = {
            let root = tempfile::tempdir().expect("bob tempdir");
            let app = MarmotApp::with_relays(root.path(), vec![dir_url.clone()]);
            let runtime = app.runtime();
            let kit = Marmot { app, runtime };
            let endpoint = TransportEndpoint(dir_url.clone());
            let created = kit
                .runtime
                .create_identity(AccountSetupRequest {
                    default_relays: vec![endpoint.clone()],
                    bootstrap_relays: vec![endpoint],
                    publish_missing_relay_lists: false,
                    publish_initial_key_package: false,
                    ..AccountSetupRequest::default()
                })
                .await
                .expect("create bob identity");
            let hex = created.account.account_id_hex;
            kit.publish_user_profile(
                hex.clone(),
                UserProfileMetadataFfi {
                    name: Some("bob".to_owned()),
                    display_name: Some("Bob Dir".to_owned()),
                    ..Default::default()
                },
                Vec::new(),
                vec![dir_url.clone()],
            )
            .await
            .expect("publish bob profile");
            hex
        };

        // Carol publishes her kind:0 profile ONLY on her own NIP-65 outbox relay
        // (not on `dir_relay` and not on the requester's relays), and advertises
        // that outbox relay in her NIP-65 relay list on `dir_relay`.
        let carol_hex = {
            let root = tempfile::tempdir().expect("carol tempdir");
            let app = MarmotApp::with_relays(root.path(), vec![dir_url.clone()]);
            let runtime = app.runtime();
            let kit = Marmot { app, runtime };
            let endpoint = TransportEndpoint(dir_url.clone());
            let created = kit
                .runtime
                .create_identity(AccountSetupRequest {
                    default_relays: vec![endpoint.clone()],
                    bootstrap_relays: vec![endpoint],
                    publish_missing_relay_lists: false,
                    publish_initial_key_package: false,
                    ..AccountSetupRequest::default()
                })
                .await
                .expect("create carol identity");
            let label = created.account.label;
            let hex = created.account.account_id_hex;
            kit.runtime
                .set_account_nip65_relays(
                    &label,
                    vec![TransportEndpoint(peer_outbox_url.clone())],
                    vec![TransportEndpoint(dir_url.clone())],
                )
                .await
                .expect("publish carol nip65 list to dir_relay");
            kit.publish_user_profile(
                hex.clone(),
                UserProfileMetadataFfi {
                    name: Some("carol".to_owned()),
                    display_name: Some("Carol Outbox".to_owned()),
                    ..Default::default()
                },
                Vec::new(),
                vec![peer_outbox_url.clone()],
            )
            .await
            .expect("publish carol profile only to peer_outbox_relay");
            hex
        };

        let root = tempfile::tempdir().expect("tempdir");
        let app = MarmotApp::with_relays(root.path(), vec![dir_url.clone()]);
        let runtime = app.runtime();
        let kit = Marmot { app, runtime };
        let account = kit
            .runtime
            .create_identity_local_ready(AccountSetupRequest {
                default_relays: vec![TransportEndpoint(dir_url.clone())],
                bootstrap_relays: vec![TransportEndpoint(dir_url.clone())],
                ..AccountSetupRequest::default()
            })
            .await
            .expect("create account")
            .account;

        // Cache Carol's NIP-65 relay list in the requester's directory so MDK
        // knows her outbox relay without the host passing any relay list.
        let carol_lists = kit
            .refresh_user_relay_lists(carol_hex.clone(), vec![dir_url])
            .await
            .expect("cache carol nip65 relay list");
        assert!(carol_lists.nip65.relays.contains(&peer_outbox_url));

        // Oversized page fails before network work.
        let oversized = vec!["00".repeat(32); marmot_app::MAX_CACHED_IDENTITY_PAGE_SIZE + 1];
        assert!(matches!(
            kit.refresh_profiles(account.label.clone(), oversized).await,
            Err(MarmotKitError::InvalidCachedIdentityPage { max_accounts: 100 })
        ));

        // Unknown account_ref fails even on empty input.
        assert!(
            kit.refresh_profiles("no-such-account".to_owned(), Vec::new())
                .await
                .is_err()
        );

        // Empty batch for valid account returns empty immediately.
        assert!(
            kit.refresh_profiles(account.label.clone(), Vec::new())
                .await
                .expect("empty batch")
                .is_empty()
        );

        let before = kit
            .cached_identity_projections(vec![bob_hex.clone(), carol_hex.clone()])
            .expect("cached before refresh");
        assert!(before[0].profile.is_none());
        assert!(before[1].profile.is_none());

        let rows = kit
            .refresh_profiles(
                account.label.clone(),
                vec![
                    bob_hex.clone(),
                    "not-a-pubkey".to_owned(),
                    carol_hex.clone(),
                    bob_hex.clone(),
                ],
            )
            .await
            .expect("batched refresh_profiles");

        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].account_id_hex.as_deref(), Some(bob_hex.as_str()));
        assert_eq!(rows[0].resolved_name.as_deref(), Some("Bob Dir"));
        assert!(rows[0].profile.is_some());

        assert_eq!(rows[1].requested_id, "not-a-pubkey");
        assert_eq!(rows[1].account_id_hex, None);
        assert!(rows[1].profile.is_none());

        assert_eq!(rows[2].account_id_hex.as_deref(), Some(carol_hex.as_str()));
        assert_eq!(rows[2].resolved_name.as_deref(), Some("Carol Outbox"));
        assert!(rows[2].profile.is_some());

        assert_eq!(rows[3].account_id_hex.as_deref(), Some(bob_hex.as_str()));
        assert_eq!(rows[3].resolved_name.as_deref(), Some("Bob Dir"));
    }
}
