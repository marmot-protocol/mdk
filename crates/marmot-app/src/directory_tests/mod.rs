//! Directory tests that need a real `MarmotApp`. They drive the directory
//! through the app's resources (its caches, relay plane, account home and
//! runtime), so they live with the app rather than in `nostr-directory`.
//! The directory's own tests stay beside its code.

use marmot_account::AccountSummary;
use nostr_sdk::prelude::{EventBuilder, FinalizeEvent, Kind, Tag, Timestamp};
use transport_nostr_peeler::NostrTransportEvent;

use crate::MarmotApp;
use crate::tests::MemberResolutionDirectoryFetcher;

mod availability;
mod cached_search;
mod member_key_packages;
mod methods;
mod previews;
mod search;
mod sync;

fn following_owner(app: &MarmotApp, accounts: &[AccountSummary]) -> AccountSummary {
    let owner = app
        .account_home()
        .create_account("availability-owner")
        .unwrap();
    let follows = accounts
        .iter()
        .map(|account| account.account_id_hex.clone())
        .collect();
    remember_follows(app, &owner, follows);
    owner
}

fn remember_follows(app: &MarmotApp, owner: &AccountSummary, follows: Vec<String>) {
    app.directory()
        .remember_directory_follow_list_for_test(
            &owner.account_id_hex,
            &nostr_directory::FetchedFollowList {
                follows,
                source_relays: Vec::new(),
                created_at: 0,
            },
        )
        .unwrap();
}

fn malformed_replacement(
    app: &MarmotApp,
    account: &AccountSummary,
    fetcher: &MemberResolutionDirectoryFetcher,
) -> NostrTransportEvent {
    let events = fetcher.events.lock().unwrap();
    let original = events
        .iter()
        .find(|event| {
            event.kind == transport_nostr_adapter::KIND_MARMOT_KEY_PACKAGE
                && event.pubkey == account.account_id_hex
        })
        .unwrap();
    let builder = EventBuilder::new(Kind::from(original.kind as u16), "not-base64")
        .tags(
            original
                .tags
                .iter()
                .map(|tag| Tag::parse(tag.clone()).unwrap()),
        )
        .custom_created_at(Timestamp::from_secs(original.created_at.saturating_add(1)));
    drop(events);
    let signed = builder
        .finalize(
            &app.account_home()
                .load_signing_keys(&account.label)
                .unwrap(),
        )
        .unwrap();
    NostrTransportEvent::from_nostr_event(&signed).unwrap()
}
