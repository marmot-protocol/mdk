//! Directory record hydration over a real `MarmotApp`'s account home.

use crate::MarmotApp;
use nostr_directory::hydrate_directory_record;

#[test]
fn hydration_uses_one_catalog() {
    let root = tempfile::tempdir().unwrap();
    let app = MarmotApp::with_relays(root.path(), vec![]);
    let home = app.account_home();
    let alice = home.create_account("alice").unwrap();
    // Legacy homes can retain two labels for one identity.
    let mut alias = alice.clone();
    alias.label = "z-alias".into();
    let alias_dir = home.account_dir(&alias.label);
    fs_private::create_dir_all_private(&alias_dir).unwrap();
    fs_private::write_private(
        &alias_dir.join("account.json"),
        &serde_json::to_vec(&alias).unwrap(),
    )
    .unwrap();
    let local_accounts = app.directory().local_accounts_by_id().unwrap();
    let local = &local_accounts[&alice.account_id_hex];
    assert_eq!(
        *local.directory_for_test(),
        app.directory()
            .local_account_for_id_for_test(&alice.account_id_hex)
            .unwrap()
    );
    assert_eq!(local.label, home.accounts().unwrap().last().unwrap().label);
    assert_ne!(local.directory_for_test().label, local.label);
    // Notification's existing single-entry reader keeps the first alias.
    assert_eq!(
        app.display_name_from_directory_entry(&alice.account_id_hex, None)
            .unwrap()
            .as_deref(),
        Some(local.directory_for_test().label.as_str())
    );
    let entry = app
        .directory()
        .empty_directory_record_for_test(&alice.account_id_hex);
    for label in ["alice", "z-alias"] {
        fs_private::write_private(&home.account_dir(label).join("account.json"), b"broken")
            .unwrap();
    }
    for index in 0..1000 {
        let mut row = entry.clone();
        if index != 0 {
            row.account_id_hex = format!("{index:064x}");
        }
        let hydrated = hydrate_directory_record(row, &local_accounts).unwrap();
        if index == 0 {
            assert_eq!(hydrated.local_account.unwrap(), *local.directory_for_test());
        } else {
            assert!(hydrated.local_account.is_none());
        }
    }
    assert!(app.directory().local_accounts_by_id().unwrap().is_empty());
}

fn directory_record_with_name(
    account_id_hex: &str,
    name: Option<&str>,
    created_at: u64,
) -> crate::UserDirectoryRecord {
    crate::UserDirectoryRecord {
        account_id_hex: account_id_hex.to_owned(),
        npub: nostr_directory::npub_for_account_id_lossy(account_id_hex),
        local_account: None,
        profile: name.map(|name| crate::UserProfileMetadata {
            name: Some(name.to_owned()),
            created_at,
            ..Default::default()
        }),
        follows: Vec::new(),
        follow_source_relays: Vec::new(),
        follows_created_at: 0,
        relay_lists: crate::AccountRelayListStatus::empty(),
        key_package: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refresh_profiles_batches_single_query_across_account_and_default_relays() {
    use marmot_account::AccountHome;
    use nostr_sdk::prelude::FinalizeEvent;
    use std::sync::Arc;
    use transport_nostr::MarmotRelayPlane;
    use transport_nostr_peeler::NostrTransportEvent;

    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice = home.create_account("alice").unwrap();
    let fetcher = Arc::new(crate::tests::MemberResolutionDirectoryFetcher::default());
    let relay = Arc::new(crate::tests::ScriptedPushRelayClient::default());
    let mut app = MarmotApp::with_relay(dir.path(), "wss://default-dir.example");
    app.inner_mut().relay_plane =
        MarmotRelayPlane::new_with_directory_fetcher_for_test(None, relay, fetcher.clone(), false);
    let runtime = app.runtime();

    // Validation: invalid requester fails even on empty input; >100 IDs fails before network work.
    assert!(
        app.directory()
            .refresh_profiles_for_account_ids("not-hex", &[])
            .await
            .is_err(),
        "empty batch must still validate requester account id"
    );
    assert!(
        runtime
            .refresh_profiles_for_account_ids("no-such-account", &[])
            .await
            .is_err(),
        "unknown account_ref must fail even on empty input"
    );
    let oversized = vec!["00".repeat(32); crate::MAX_CACHED_IDENTITY_PAGE_SIZE + 1];
    assert!(
        runtime
            .refresh_profiles_for_account_ids(&alice.label, &oversized)
            .await
            .is_err(),
        "batch over MAX_CACHED_IDENTITY_PAGE_SIZE must fail"
    );
    assert!(
        runtime
            .refresh_profiles_for_account_ids(&alice.label, &[])
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        fetcher.requests.lock().unwrap().is_empty(),
        "validation and empty batch must perform no network I/O"
    );

    // Seed alice's cached NIP-65 list with safe write relays (including an equivalent
    // trailing-slash duplicate of default-dir and an unsafe loopback URL) plus a read-only relay.
    let mut alice_entry = directory_record_with_name(&alice.account_id_hex, Some("Alice"), 1);
    alice_entry.relay_lists.nip65.relays = vec![
        "wss://default-dir.example/".to_owned(),
        "wss://alice-write.example".to_owned(),
        "ws://127.0.0.1:9999".to_owned(),
    ];
    alice_entry.relay_lists.nip65.read_relays = vec!["wss://alice-read-only.example".to_owned()];
    app.directory()
        .save_directory_entry_for_test(&alice_entry)
        .unwrap();

    // Peer B has a published kind:0 profile on alice's write relay; peer A is absent.
    let peer_a_keys = nostr::prelude::Keys::generate();
    let peer_b_keys = nostr::prelude::Keys::generate();
    let peer_a = peer_a_keys.public_key().to_hex();
    let peer_b = peer_b_keys.public_key().to_hex();
    let signed_b = nostr::prelude::EventBuilder::new(
        nostr::prelude::Kind::Metadata,
        r#"{"name":"peerb","display_name":"Peer B Fresh"}"#,
    )
    .finalize(&peer_b_keys)
    .expect("sign peer_b metadata");
    fetcher.events_by_endpoint.lock().unwrap().insert(
        "wss://alice-write.example".to_owned(),
        vec![NostrTransportEvent::from_nostr_event(&signed_b).expect("transport event")],
    );

    let rows = runtime
        .refresh_profiles_for_account_ids(
            &alice.label,
            &[
                peer_b.clone(),
                "not-a-pubkey".to_owned(),
                peer_a.clone(),
                peer_b.clone(),
            ],
        )
        .await
        .unwrap();

    assert_eq!(rows.len(), 4);
    assert_eq!(rows[0].account_id_hex.as_deref(), Some(peer_b.as_str()));
    assert_eq!(rows[0].resolved_name.as_deref(), Some("Peer B Fresh"));
    assert_eq!(rows[1].requested_id, "not-a-pubkey");
    assert_eq!(rows[1].account_id_hex, None);
    assert_eq!(rows[2].account_id_hex.as_deref(), Some(peer_a.as_str()));
    assert!(rows[2].profile.is_none());
    assert_eq!(rows[3].account_id_hex.as_deref(), Some(peer_b.as_str()));
    assert_eq!(rows[3].resolved_name.as_deref(), Some("Peer B Fresh"));

    assert!(
        app.directory()
            .directory_entry_for_test(&peer_a)
            .unwrap()
            .is_none(),
        "unfound peer must not be promoted into directory_users"
    );

    let mut expected_authors = vec![peer_a, peer_b];
    expected_authors.sort();
    {
        let requests = fetcher.requests.lock().unwrap();
        assert_eq!(
            requests.len(),
            1,
            "batch must issue one single relay lookup across MDK-selected relays"
        );
        let req = &requests[0];
        assert_eq!(req.queries.len(), 1);
        assert_eq!(req.queries[0].kind, 0);
        assert_eq!(req.queries[0].authors, expected_authors);
        let endpoints: Vec<&str> = req.endpoints.iter().map(|e| e.0.as_str()).collect();
        assert_eq!(
            endpoints,
            vec!["wss://alice-write.example", "wss://default-dir.example"],
            "endpoints must deduplicate trailing slashes and exclude read-only/unsafe relays"
        );
    }

    // Verify trusted relay list is capped at 16 endpoints.
    alice_entry.relay_lists.nip65.relays = (0..20)
        .map(|idx| format!("wss://alice-write-{idx:02}.example"))
        .collect();
    app.directory()
        .save_directory_entry_for_test(&alice_entry)
        .unwrap();
    fetcher.requests.lock().unwrap().clear();
    let _ = runtime
        .refresh_profiles_for_account_ids(&alice.label, &[peer_b_keys.public_key().to_hex()])
        .await
        .unwrap();
    let requests = fetcher.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].endpoints.len(),
        16,
        "selected trusted relays must be capped to 16"
    );
}
