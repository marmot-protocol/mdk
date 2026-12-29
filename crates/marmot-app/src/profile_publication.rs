//! Publication of the account's own profile and follow list.
//!
//! These publish the account's own state, so they stay in `marmot-app` rather
//! than in `nostr-directory`. They call the
//! directory to remember what they published.

use cgka_traits::{MemberId, TransportEndpoint};
use transport_nostr_peeler::NostrTransportEvent;

use crate::ids::normalize_account_ids;
use crate::key_package_records::publish_endpoints_from_bootstrap;
use crate::{
    AccountRelayListBootstrap, AccountRelayListStatus, AppError, KIND_NOSTR_CONTACT_LIST,
    KIND_NOSTR_METADATA, MarmotApp, blocking_app_task,
};
use nostr_directory::parse_account_id_hex;
use nostr_directory::{
    FetchedFollowList, UserProfileMetadata, followed_account_id, follows_from_tags,
    profile_content_json,
};

impl MarmotApp {
    pub async fn publish_user_profile(
        &self,
        label: &str,
        profile: UserProfileMetadata,
        bootstrap: AccountRelayListBootstrap,
    ) -> Result<(), AppError> {
        let account = self.account_home().account(label)?;
        let endpoints = self.outbox_endpoints(
            &account.account_id_hex,
            publish_endpoints_from_bootstrap(&bootstrap),
        );
        self.publish_user_profile_to_endpoints_and_indexers(
            &account.label,
            |_| profile,
            endpoints,
            bootstrap.indexer_relays,
            bootstrap
                .default_relays
                .into_iter()
                .chain(bootstrap.bootstrap_relays)
                .collect(),
        )
        .await
        .map(|_| ())
    }

    /// Publish what `edit` makes of the newest profile the directory holds, an
    /// empty one if it holds none, to an already-selected, account-scoped
    /// route. Returns it with the authored event's `created_at` for the local
    /// cache.
    ///
    /// This is the action boundary used when the runtime has captured one
    /// coherent relay-list snapshot and must not re-read it before publishing.
    pub(crate) async fn publish_user_profile_to_endpoints_and_indexers(
        &self,
        label: &str,
        edit: impl FnOnce(UserProfileMetadata) -> UserProfileMetadata,
        endpoints: Vec<TransportEndpoint>,
        indexer_relays: Vec<TransportEndpoint>,
        declared_relays: Vec<TransportEndpoint>,
    ) -> Result<UserProfileMetadata, AppError> {
        let observed = self.inner.product_analytics.observed(
            crate::ProductFamily::Directory,
            "publish",
            crate::ProductUnit::Attempt,
        );
        let work = async move {
            let account = self.account_home().account(label)?;
            let signer = self.account_signer_for_summary(&account)?;
            let indexers = self.public_indexer_publish_endpoints(
                &indexer_relays,
                &endpoints,
                &endpoints,
                &declared_relays,
            );
            let account_id = MemberId::new(hex::decode(&account.account_id_hex)?);
            let nostr_signer = signer.as_nostr_signer();
            // Read the version to edit once, and date the event after that same
            // version. If it were dated after one that arrives meanwhile, the
            // save would undo what that one changed.
            let current = self
                .directory()
                .directory_entry_for_account_id(&account.account_id_hex)?
                .and_then(|entry| entry.profile)
                .unwrap_or_default();
            let seen = current.created_at;
            let mut profile = edit(current);
            let event = NostrTransportEvent::new_unsigned_at(
                account.account_id_hex.clone(),
                KIND_NOSTR_METADATA,
                Vec::new(),
                serde_json::to_string(&profile_content_json(&profile))?,
                self.wall_now_seconds(),
            );
            let created_at =
                self.reserve_replaceable_identity_created_at_after(label, &event, seen)?;
            // Sign before sending so indexer copies carry the exact event the
            // account relays acknowledged.
            let event =
                crate::sign_replaceable_identity_event_at(nostr_signer.clone(), &event, created_at)
                    .await?;
            let outcome = self
                .publish_replaceable_event(&account, nostr_signer.clone(), &endpoints, &event)
                .await?;
            if outcome.accepted.is_empty() {
                return Err(AppError::Publish(
                    "no account relay acknowledged profile metadata".into(),
                ));
            }
            profile.created_at = event.created_at;
            let relay_client =
                self.relay_client_for_account_id(&account.account_id_hex, nostr_signer);
            if let Some(copy) =
                crate::PublicIndexerCopy::new(relay_client, account_id, vec![event], indexers)
            {
                self.spawn_public_indexer_copy(copy);
            }
            Ok(profile)
        };
        observed
            .run_async(work, marmot_observability::success_or_failure)
            .await
    }

    /// Select profile publication endpoints from one account relay-list
    /// snapshot. Prefer the account's published NIP-65 write relays, then its
    /// remembered bootstrap relays. A missing bootstrap list falls back to the
    /// snapshot's compatibility default/publish list.
    ///
    /// Every tier is filtered through the discovered-endpoint safety policy.
    /// If a tier contains only invalid, unsafe, or retired endpoints, selection
    /// continues to the next tier; no unusable endpoint reaches the dialer.
    pub(crate) fn account_profile_publish_endpoints(
        &self,
        relay_lists: &AccountRelayListStatus,
    ) -> Result<Vec<TransportEndpoint>, AppError> {
        let published = self.retain_safe_discovered_endpoints(
            relay_lists
                .nip65
                .relays
                .iter()
                .cloned()
                .map(TransportEndpoint)
                .collect(),
            "account-owned profile publish relays",
        );
        if !published.is_empty() {
            return Ok(published);
        }

        let bootstrap = if relay_lists.bootstrap_relays.is_empty() {
            &relay_lists.default_relays
        } else {
            &relay_lists.bootstrap_relays
        };
        let bootstrap = self.retain_safe_discovered_endpoints(
            bootstrap.iter().cloned().map(TransportEndpoint).collect(),
            "account-owned profile bootstrap relays",
        );
        if bootstrap.is_empty() {
            return Err(AppError::RelayDirectory(
                "account relay configuration has no usable profile publication endpoints".into(),
            ));
        }
        Ok(bootstrap)
    }

    pub async fn publish_account_follow_list(
        &self,
        label: &str,
        follows: &[&str],
        bootstrap: AccountRelayListBootstrap,
    ) -> Result<(), AppError> {
        let cached_follows =
            normalize_account_ids(follows.iter().map(|follow| (*follow).to_owned()).collect())?;
        let tags = cached_follows
            .iter()
            .map(|account_id| vec!["p".to_owned(), account_id.clone()])
            .collect();
        self.publish_account_follow_list_event(
            label,
            None,
            tags,
            String::new(),
            cached_follows,
            bootstrap,
        )
        .await
    }

    /// Follow or unfollow one account by editing the current kind-3 event
    /// fetched from `source_relays`, returning the follows it publishes.
    ///
    /// A follow appends one `p` tag and an unfollow removes that account's
    /// `p` tags; every other tag and the content are republished verbatim.
    /// Nothing is published when the list already says so, when the relays
    /// answer with no list or this device has seen a newer one than theirs
    /// (`FollowListUnavailable`), or when the list has
    /// `MAX_FOLLOW_LIST_ENTRIES` follows or more (`FollowListTooLarge`),
    /// because MDK reads no more than that from one list. Callers serialize
    /// edits per account.
    pub async fn update_account_follow_list(
        &self,
        label: &str,
        user_account_id_hex: &str,
        following: bool,
        source_relays: Vec<TransportEndpoint>,
        bootstrap: AccountRelayListBootstrap,
    ) -> Result<Vec<String>, AppError> {
        let account = self.account_home().account(label)?;
        let target = parse_account_id_hex(user_account_id_hex)?;
        let current = self
            .directory()
            .fetch_current_follow_list_event_for_account_id(&account.account_id_hex, source_relays)
            .await?
            .ok_or(AppError::FollowListUnavailable)?;
        let edited_at = current.follow_list.created_at;
        self.require_current_follow_list(&account.account_id_hex, edited_at)?;
        if current.reached_cap() {
            return Err(AppError::FollowListTooLarge);
        }
        let Some(tags) = edit_follow_list_tags(current.tags, &target, following) else {
            return Ok(current.follow_list.follows);
        };
        let follows = follows_from_tags(&tags);
        self.publish_account_follow_list_event(
            &account.label,
            Some(edited_at),
            tags,
            current.content,
            follows.clone(),
            bootstrap,
        )
        .await?;
        Ok(follows)
    }

    /// Refuse to edit a list dated `edited_at` once this device has seen a
    /// newer one: the edit would undo what changed since.
    fn require_current_follow_list(
        &self,
        account_id_hex: &str,
        edited_at: u64,
    ) -> Result<(), AppError> {
        if self.newest_seen_version(account_id_hex, KIND_NOSTR_CONTACT_LIST)? > edited_at {
            return Err(AppError::FollowListUnavailable);
        }
        Ok(())
    }

    /// Sign and publish a kind-3 event, then cache `cached_follows` as the
    /// account's follow edges. An edit says in `edited_at` when the list it
    /// started from is dated.
    pub(crate) async fn publish_account_follow_list_event(
        &self,
        label: &str,
        edited_at: Option<u64>,
        tags: Vec<Vec<String>>,
        content: String,
        cached_follows: Vec<String>,
        bootstrap: AccountRelayListBootstrap,
    ) -> Result<(), AppError> {
        let account = self.account_home().account(label)?;
        let signer = self.account_signer_for_summary(&account)?;
        let endpoints = self.outbox_endpoints(
            &account.account_id_hex,
            publish_endpoints_from_bootstrap(&bootstrap),
        );
        let nostr_signer = signer.as_nostr_signer();
        let event = self
            .sign_replaceable_identity_event(
                label,
                nostr_signer.clone(),
                &NostrTransportEvent::new_unsigned_at(
                    account.account_id_hex.clone(),
                    KIND_NOSTR_CONTACT_LIST,
                    tags,
                    content,
                    self.wall_now_seconds(),
                ),
            )
            .await?;
        // Signing can wait for a person, and a newer list can arrive meanwhile.
        if let Some(edited_at) = edited_at {
            self.require_current_follow_list(&account.account_id_hex, edited_at)?;
        }
        self.publish_replaceable_event(&account, nostr_signer, &endpoints, &event)
            .await?;
        // Publishing a local kind-3 list must make its own cached edge set
        // immediately available to the bindings, without admitting every
        // followed account as a watched directory entry.
        {
            let app = self.clone();
            let account_id = account.account_id_hex.clone();
            let follow_list = FetchedFollowList {
                follows: cached_follows,
                source_relays: endpoints
                    .iter()
                    .map(|endpoint| endpoint.0.clone())
                    .collect(),
                created_at: event.created_at,
            };
            match blocking_app_task(move || {
                Ok(app
                    .directory()
                    .remember_directory_follow_edges_for_search(&account_id, &follow_list)?)
            })
            .await
            {
                Ok(()) => {
                    self.inner.presentation_signals.wake_account(&account.label);
                }
                Err(error) => {
                    tracing::warn!(
                        target: "marmot_app::profile_publication",
                        method = "publish_account_follow_list_event",
                        error_kind = error.privacy_safe_kind(),
                        "follow list published but local cache update failed"
                    );
                }
            }
        }
        Ok(())
    }
}

/// Add or remove `target`'s `p` tag in a kind-3 tag list, keeping every other
/// tag in place. `None` means the list already says so.
fn edit_follow_list_tags(
    mut tags: Vec<Vec<String>>,
    target: &str,
    following: bool,
) -> Option<Vec<Vec<String>>> {
    let is_target = |tag: &Vec<String>| followed_account_id(tag).is_some_and(|id| id == target);
    if following {
        if tags.iter().any(is_target) {
            return None;
        }
        tags.push(vec!["p".to_owned(), target.to_owned()]);
    } else {
        let previous_len = tags.len();
        tags.retain(|tag| !is_target(tag));
        if tags.len() == previous_len {
            return None;
        }
    }
    Some(tags)
}

#[cfg(test)]
mod tests {
    use super::edit_follow_list_tags;

    fn id(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    fn tag(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn tags_with_metadata() -> Vec<Vec<String>> {
        vec![
            tag(&["p", &id(1), "wss://one.example", "alice"]),
            tag(&["t", "nostr"]),
            tag(&["p", &id(2), "", "bob"]),
            tag(&["custom"]),
        ]
    }

    #[test]
    fn follow_appends_one_tag_and_keeps_the_rest_verbatim() {
        let tags = edit_follow_list_tags(tags_with_metadata(), &id(3), true).expect("changed");
        let mut expected = tags_with_metadata();
        expected.push(tag(&["p", &id(3)]));
        assert_eq!(tags, expected);
    }

    #[test]
    fn following_an_existing_follow_changes_nothing() {
        assert_eq!(
            edit_follow_list_tags(tags_with_metadata(), &id(2), true),
            None
        );
    }

    #[test]
    fn unfollow_removes_only_that_accounts_p_tags() {
        let mut tags = tags_with_metadata();
        let target = id(0xab);
        let uppercase = target.to_ascii_uppercase();
        assert_ne!(target, uppercase);
        tags.insert(2, tag(&["p", &target, "", "carol"]));
        tags.push(tag(&["p", &uppercase]));
        let tags = edit_follow_list_tags(tags, &target, false).expect("changed");
        assert_eq!(
            tags,
            vec![
                tag(&["p", &id(1), "wss://one.example", "alice"]),
                tag(&["t", "nostr"]),
                tag(&["p", &id(2), "", "bob"]),
                tag(&["custom"]),
            ]
        );
    }

    #[test]
    fn unfollowing_a_stranger_changes_nothing() {
        assert_eq!(
            edit_follow_list_tags(tags_with_metadata(), &id(9), false),
            None
        );
    }
}
