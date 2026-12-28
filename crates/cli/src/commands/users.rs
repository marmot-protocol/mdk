//! `users` command namespace handlers.

use marmot_account::AccountSummary;
use marmot_app::{
    AppError, MarmotApp, SearchUpdateTrigger, UserDirectorySearchResult, UserSearchParams,
    sort_user_search_results,
};
use serde_json::json;

use crate::commands::{CommandContext, RuntimeHost};
use crate::{
    CommandOutput, UsersCommand, WnError, npub_for_account_id, parse_public_key,
    terminal_safe_json_display, terminal_safe_text,
};

pub(crate) async fn users_command(
    ctx: &CommandContext<'_>,
    command: UsersCommand,
) -> Result<CommandOutput, WnError> {
    let app = ctx.app;
    match command {
        UsersCommand::Show { pubkey } => {
            let account_id = parse_public_key(&pubkey)?;
            let entry = app
                .directory()
                .directory_entry_for_account_id(&account_id)?
                .ok_or_else(|| AppError::MissingDirectoryEntry(account_id.clone()))?;
            Ok(CommandOutput {
                plain: terminal_safe_json_display(
                    &serde_json::to_string_pretty(&entry)
                        .expect("JSON response serialization cannot fail"),
                ),
                json: json!({ "user": entry }),
            })
        }
        UsersCommand::Search { query, radius } => {
            let account = ctx.account()?;
            let (results, completeness) = collect_user_search(
                app,
                UserSearchParams {
                    searcher_account_id_hex: account.account_id_hex.clone(),
                    query: query.clone(),
                    radius_start: radius.0,
                    radius_end: radius.1,
                    radius_one_seeds: radius_one_seeds(ctx, &account, radius.1).await?,
                },
            )
            .await?;
            let mut plain = if results.is_empty() {
                "no users".to_owned()
            } else {
                results
                    .iter()
                    .map(|result| terminal_safe_text(&result.npub))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            let mut json = json!({
                "account_id": account.account_id_hex,
                "npub": npub_for_account_id(&account.account_id_hex)?,
                "query": query,
                "users": results,
                "complete": completeness.reason().is_none(),
            });
            if let Some(reason) = completeness.reason() {
                json["incomplete_reason"] = json!(reason);
                plain.push_str(&format!(
                    "\n(partial results: {})",
                    terminal_safe_text(reason)
                ));
            }
            Ok(CommandOutput { plain, json })
        }
    }
}

/// Accounts to widen radius 1 with, when there is anyone to ask about.
///
/// Sharing a group is social proximity even when neither person has followed
/// the other, but that membership is live MLS state, so it takes both a running
/// runtime and an account that actually has sessions. Neither absence is a
/// degraded answer:
///
/// - a standalone `wn` with no daemon has no session open, so this process cannot
///   know, and search covers the follow graph, which is everything it can know;
/// - a watch-only or signed-out account has no MLS sessions at all, so it
///   shares no groups. Asking anyway would make the runtime refuse and turn an
///   enhancement into a failed search for accounts that search fine today.
/// - a window that stops at radius 0 cannot use radius-1 seeds, and gathering
///   them costs a membership read per group.
async fn radius_one_seeds(
    ctx: &CommandContext<'_>,
    account: &AccountSummary,
    radius_end: u8,
) -> Result<Vec<String>, WnError> {
    let hosted = matches!(ctx.host, RuntimeHost::Daemon { .. });
    if !hosted || radius_end == 0 || !account.is_active_signing() {
        return Ok(Vec::new());
    }
    Ok(ctx.runtime.group_co_members(&account.label).await?)
}

/// Whether a traversal delivered everything it was asked for.
///
/// A radius that ran out of time or overflowed the candidate cap still yields
/// valid matches -- just not all of them. That is worth reporting rather than
/// failing on: dropping real results is worse than returning them labelled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SearchCompleteness {
    Complete,
    RadiusTimeout,
    RadiusTruncated,
}

impl SearchCompleteness {
    /// Fold one update's trigger in. The first shortfall sticks: a later radius
    /// finishing cleanly does not restore the results an earlier one lost, and
    /// the first reason is the one that explains the shape of the answer.
    fn observe(&mut self, trigger: &SearchUpdateTrigger) {
        if *self != Self::Complete {
            return;
        }
        *self = match trigger {
            SearchUpdateTrigger::RadiusTimeout { .. } => Self::RadiusTimeout,
            SearchUpdateTrigger::RadiusTruncated { .. } => Self::RadiusTruncated,
            _ => return,
        };
    }

    /// Why the result list is short, or `None` when it is not.
    fn reason(self) -> Option<&'static str> {
        match self {
            Self::Complete => None,
            Self::RadiusTimeout => Some("radius_timeout"),
            Self::RadiusTruncated => Some("radius_truncated"),
        }
    }
}

/// Run a web-of-trust search to completion and collect every match.
///
/// One CLI invocation renders one result, so it consumes the whole stream
/// rather than reporting progress. Updates carry incremental batches and each
/// radius emits cached matches before fetched ones, so the aggregate is
/// re-ranked to recover best-first order.
///
/// A traversal that *fails* is reported as an error rather than as a short
/// result list. A traversal that merely fell short -- a radius timed out, or a
/// layer hit the candidate cap -- returns its matches along with the reason,
/// because an incomplete search presented as a complete one is the more
/// expensive mistake either way.
async fn collect_user_search(
    app: &MarmotApp,
    params: UserSearchParams,
) -> Result<(Vec<UserDirectorySearchResult>, SearchCompleteness), WnError> {
    let mut subscription = app.directory().search_users(params).await?;
    let mut results = std::collections::BTreeMap::new();
    let mut completeness = SearchCompleteness::Complete;
    while let Some(update) = subscription.next_update().await {
        if let SearchUpdateTrigger::Error { message } = update.trigger {
            return Err(WnError::UserSearch(message));
        }
        completeness.observe(&update.trigger);
        for result in update.new_results.into_iter().chain(update.updated_results) {
            results.insert(result.account_id_hex.clone(), result);
        }
    }
    let mut results = results.into_values().collect::<Vec<_>>();
    sort_user_search_results(&mut results);
    Ok((results, completeness))
}

#[cfg(test)]
mod tests {
    use marmot_account::AccountHome;

    use super::*;
    use crate::commands::relays::RelayListEdits;

    /// Group co-members come from live MLS sessions, which only an account
    /// with a usable signing identity has. Asking on behalf of a watch-only or
    /// signed-out account is a category error, and the runtime refuses it --
    /// so a search for one of those accounts must not ask, or the enhancement
    /// would turn into a failed search for people who can still search fine
    /// today. A radius-0 window also skips co-members: cached Bob remains at
    /// radius 255, whereas a radius-1 seed would move him into the window. So
    /// does a search without a daemon, which has no session open to ask.
    #[tokio::test]
    async fn an_account_that_cannot_sign_is_never_asked_for_co_members() {
        let relay = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
        let url = relay.url().await.to_string();
        let alice_dir = tempfile::tempdir().unwrap();
        let bob_dir = tempfile::tempdir().unwrap();
        let alice_home = AccountHome::open(alice_dir.path());
        let alice = alice_home.create_nostr_account().unwrap();
        let bob = AccountHome::open(bob_dir.path())
            .create_nostr_account()
            .unwrap();
        let config = marmot_app::MarmotAppConfig::white_noise()
            .with_allow_loopback_relay_endpoints(true)
            .with_open_ranking_provider(None, Vec::new());
        let bob_app = MarmotApp::with_relay_and_config(bob_dir.path(), url.clone(), config.clone());
        bob_app
            .client(&bob.account_id_hex)
            .await
            .unwrap()
            .publish_key_package()
            .await
            .unwrap();
        bob_app
            .publish_user_profile(
                &bob.account_id_hex,
                marmot_app::UserProfileMetadata {
                    about: Some("co-member-needle".into()),
                    ..Default::default()
                },
                marmot_app::AccountRelayListBootstrap::new(vec![url.clone().into()], Vec::new()),
            )
            .await
            .unwrap();
        let app = MarmotApp::with_relay_and_config(alice_dir.path(), url.clone(), config);
        let runtime = app.runtime();
        runtime.start().await.unwrap();
        marmot_app::worker_fences::worker_startup_finished(&runtime, &alice.account_id_hex)
            .await
            .unwrap();
        runtime
            .create_group(
                &alice.account_id_hex,
                "search peers",
                std::slice::from_ref(&bob.account_id_hex),
                None,
            )
            .await
            .unwrap()
            .operation
            .expect("available peer group created");
        // Explicitly fetch and persist the real published profile. Search's
        // ephemeral tier and the background directory sync are not a fence for
        // a later signed-out read of the shared directory.
        let profile = app
            .directory()
            .fetch_current_user_profile_for_account_id(&bob.account_id_hex, vec![url.into()])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(profile.about.as_deref(), Some("co-member-needle"));
        let relay_list_edits = RelayListEdits::default();
        let hosted = RuntimeHost::Daemon {
            relay_list_edits: &relay_list_edits,
            pairing_offers: None,
        };
        let search = async |host, account_id: &str, radius| {
            let ctx = CommandContext {
                account_home: &alice_home,
                app: &app,
                runtime: &runtime,
                account_flag: Some(account_id.to_owned()),
                relay: None,
                setup_relays: Default::default(),
                host,
            };
            let query = "co-member-needle".into();
            users_command(&ctx, UsersCommand::Search { query, radius }).await
        };
        let found = search(hosted, &alice.account_id_hex, (1, 1)).await.unwrap();
        assert_eq!(found.json["users"].as_array().unwrap().len(), 1);
        assert_eq!(found.json["users"][0]["account_id_hex"], bob.account_id_hex);
        assert_eq!(found.json["users"][0]["radius"], 1);
        assert_eq!(found.json["users"][0]["matched_field"], "about");
        let one_shot = search(RuntimeHost::OneShot, &alice.account_id_hex, (1, 1))
            .await
            .unwrap();
        assert_eq!(one_shot.json["users"][0]["radius"], 255);
        let radius_zero = search(hosted, &alice.account_id_hex, (0, 0)).await.unwrap();
        assert_eq!(radius_zero.json["users"].as_array().unwrap().len(), 1);
        assert_eq!(
            radius_zero.json["users"][0]["account_id_hex"],
            bob.account_id_hex
        );
        assert_eq!(radius_zero.json["users"][0]["radius"], 255);
        alice_home
            .set_account_signed_out(&alice.account_id_hex, true)
            .unwrap();
        runtime.reconcile_accounts().await.unwrap();
        let shared_bob = app
            .directory()
            .directory_entry_for_account_id(&bob.account_id_hex)
            .unwrap()
            .unwrap();
        assert_eq!(
            shared_bob
                .profile
                .as_ref()
                .and_then(|profile| profile.about.as_deref()),
            Some("co-member-needle")
        );
        let signed_out = search(hosted, &alice.account_id_hex, (1, 1))
            .await
            .expect("signed-out searches do not require an MLS worker");
        assert_eq!(signed_out.json["users"].as_array().unwrap().len(), 1);
        assert_eq!(
            signed_out.json["users"][0]["account_id_hex"],
            bob.account_id_hex
        );
        assert_eq!(signed_out.json["users"][0]["radius"], 255);
        alice_home.add_public_account(&bob.account_id_hex).unwrap();
        runtime.reconcile_accounts().await.unwrap();
        let public_only = search(hosted, &bob.account_id_hex, (1, 1))
            .await
            .expect("public-only searches do not require an MLS worker");
        assert_eq!(public_only.json["account_id"], bob.account_id_hex);
        runtime.shutdown().await;
        relay.shutdown();
    }

    #[test]
    fn a_clean_traversal_reports_complete() {
        let mut completeness = SearchCompleteness::Complete;
        for trigger in [
            SearchUpdateTrigger::RadiusStarted { radius: 0 },
            SearchUpdateTrigger::ResultsFound { radius: 0 },
            SearchUpdateTrigger::RadiusCompleted { radius: 0 },
            SearchUpdateTrigger::SearchCompleted,
        ] {
            completeness.observe(&trigger);
        }

        assert_eq!(completeness, SearchCompleteness::Complete);
        assert_eq!(completeness.reason(), None);
    }

    /// A radius that timed out or overflowed the candidate cap curtailed the
    /// search. The matches already delivered are valid, so they are still
    /// returned -- but the caller has to be told the list is short, which is
    /// the whole point of the engine emitting these triggers.
    #[test]
    fn a_curtailed_traversal_keeps_the_first_reason_it_fell_short() {
        for (trigger, reason) in [
            (
                SearchUpdateTrigger::RadiusTimeout { radius: 1 },
                "radius_timeout",
            ),
            (
                SearchUpdateTrigger::RadiusTruncated { radius: 1 },
                "radius_truncated",
            ),
        ] {
            let mut completeness = SearchCompleteness::Complete;
            completeness.observe(&trigger);
            assert_eq!(completeness.reason(), Some(reason));

            // A later radius finishing cleanly does not undo the shortfall.
            completeness.observe(&SearchUpdateTrigger::RadiusCompleted { radius: 2 });
            completeness.observe(&SearchUpdateTrigger::SearchCompleted);
            assert_eq!(completeness.reason(), Some(reason));
        }
    }

    #[test]
    fn the_first_shortfall_is_not_overwritten_by_a_later_one() {
        let mut completeness = SearchCompleteness::Complete;
        completeness.observe(&SearchUpdateTrigger::RadiusTruncated { radius: 1 });
        completeness.observe(&SearchUpdateTrigger::RadiusTimeout { radius: 2 });

        assert_eq!(completeness.reason(), Some("radius_truncated"));
    }
}
