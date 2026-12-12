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
async fn refresh_profiles_batches_single_query_and_routes_to_write_and_peer_relays() {
    use marmot_account::AccountHome;
    use std::sync::Arc;
    use transport_nostr::MarmotRelayPlane;

    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice = home.create_account("alice").unwrap();
    let fetcher = Arc::new(crate::tests::MemberResolutionDirectoryFetcher::default());
    let relay = Arc::new(crate::tests::ScriptedPushRelayClient::default());
    let mut app = MarmotApp::with_relay(dir.path(), "wss://default-dir.example");
    app.inner_mut().relay_plane =
        MarmotRelayPlane::new_with_directory_fetcher_for_test(None, relay, fetcher.clone(), false);

    // Direct directory callers must validate requester_id even on empty or all-invalid batches.
    assert!(
        app.directory()
            .refresh_profiles_for_account_ids("not-hex", &[])
            .await
            .is_err(),
        "empty batch must still validate requester account id"
    );

    // Seed alice's cached NIP-65 list with one write relay and one read-only relay:
    // `nip65.relays` holds the write-capable subset, while `read_relays` is excluded.
    let mut alice_entry = directory_record_with_name(&alice.account_id_hex, Some("Alice"), 1);
    alice_entry.relay_lists.nip65.relays = vec!["wss://alice-write.example".to_owned()];
    alice_entry.relay_lists.nip65.read_relays = vec!["wss://alice-read-only.example".to_owned()];
    app.directory()
        .save_directory_entry_for_test(&alice_entry)
        .unwrap();

    // Seed peer_b with its own cached NIP-65 outbox relay; leave peer_a absent from directory.
    let peer_a = format!("{:064x}", 0x11);
    let peer_b = format!("{:064x}", 0x22);
    let mut peer_b_entry = directory_record_with_name(&peer_b, Some("Peer B Cached"), 1);
    peer_b_entry.relay_lists.nip65.relays = vec![
        "wss://peer-b-outbox.example".to_owned(),
        "ws://127.0.0.1:9999".to_owned(),
    ];
    app.directory()
        .save_directory_entry_for_test(&peer_b_entry)
        .unwrap();

    let runtime = app.runtime();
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
    assert_eq!(rows[1].account_id_hex, None);
    assert_eq!(rows[2].account_id_hex.as_deref(), Some(peer_a.as_str()));
    assert_eq!(rows[3].account_id_hex.as_deref(), Some(peer_b.as_str()));

    assert!(
        app.directory()
            .directory_entry_for_test(&peer_a)
            .unwrap()
            .is_none(),
        "unfound peer must not be promoted into directory_users by a one-shot batch refresh"
    );

    let requests = fetcher.requests.lock().unwrap();
    assert_eq!(
        requests.len(),
        3,
        "batch must issue 1 isolated query per trusted relay (2) plus 1 scoped peer-outbox query"
    );

    let trusted_endpoints: Vec<&str> = requests
        .iter()
        .filter(|req| req.queries[0].authors == vec![peer_a.clone(), peer_b.clone()])
        .map(|req| {
            assert_eq!(
                req.endpoints.len(),
                1,
                "each trusted relay must be queried in its own isolated job"
            );
            assert_eq!(req.queries.len(), 1);
            assert_eq!(req.queries[0].kind, 0);
            req.endpoints[0].0.as_str()
        })
        .collect();
    assert_eq!(trusted_endpoints.len(), 2);
    assert!(trusted_endpoints.contains(&"wss://default-dir.example"));
    assert!(trusted_endpoints.contains(&"wss://alice-write.example"));
    assert!(
        !trusted_endpoints.contains(&"wss://alice-read-only.example"),
        "read-only NIP-65 relays must not be queried for kind:0"
    );
    assert!(
        !trusted_endpoints.contains(&"wss://peer-b-outbox.example"),
        "peer outboxes must not receive the full trusted-relay author batch"
    );

    let peer_req = requests
        .iter()
        .find(|req| {
            req.endpoints
                .iter()
                .any(|e| e.0 == "wss://peer-b-outbox.example")
        })
        .expect("peer_b outbox request");
    assert_eq!(peer_req.endpoints.len(), 1);
    assert_eq!(peer_req.queries.len(), 1);
    assert_eq!(peer_req.queries[0].kind, 0);
    assert_eq!(
        peer_req.queries[0].authors,
        vec![peer_b.clone()],
        "peer outbox must only receive authors who named it, never unrelated batch peers"
    );
    assert!(
        !requests
            .iter()
            .any(|req| req.endpoints.iter().any(|e| e.0 == "ws://127.0.0.1:9999")),
        "unsafe loopback peer relays must be filtered out"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refresh_profiles_isolates_failed_peer_outbox_and_enforces_wave_and_batch_caps() {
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

    // Seed alice with 18 safe NIP-65 write relays + 1 default = 19 trusted relays,
    // which must be capped to 16 isolated single-endpoint trusted queries.
    let mut alice_entry = directory_record_with_name(&alice.account_id_hex, Some("Alice"), 1);
    alice_entry.relay_lists.nip65.relays = (0..18)
        .map(|r| format!("wss://alice-trusted-{r:02}.example"))
        .collect();
    app.directory()
        .save_directory_entry_for_test(&alice_entry)
        .unwrap();

    // Seed 36 peers (indices 0..35) offering >32 distinct safe outboxes:
    // - Peer 0 advertises 40 safe relays (attacker-sized NIP-65 list), capped to 4
    //   and filled round-robin (so its 2nd..4th relays do not starve peers 1..31).
    // - Peer 1 advertises a dead/hostile outbox that returns an error.
    // - Peers 2..35 each advertise their own distinct primary outbox (plus secondary
    //   relays), with peer 2's profile on the default directory relay and peer 31's
    //   profile existing ONLY on its outbox relay.
    let mut peer_keys = Vec::new();
    for _ in 0..36 {
        let keys = nostr::prelude::Keys::generate();
        let hex = keys.public_key().to_hex();
        peer_keys.push((hex, keys));
    }
    peer_keys.sort_by(|a, b| a.0.cmp(&b.0));

    let failing_outbox = "wss://peer-01-broken.example".to_owned();
    for (idx, (peer_hex, _)) in peer_keys.iter().enumerate() {
        let mut entry = directory_record_with_name(peer_hex, None, 0);
        entry.relay_lists.nip65.relays = if idx == 0 {
            (0..40)
                .map(|r| format!("wss://peer-00-spam-{r:02}.example"))
                .collect()
        } else if idx == 1 {
            vec![failing_outbox.clone()]
        } else {
            vec![
                format!("wss://peer-{idx:02}-primary.example"),
                format!("wss://peer-{idx:02}-secondary.example"),
            ]
        };
        app.directory()
            .save_directory_entry_for_test(&entry)
            .unwrap();
    }

    let (peer2_hex, peer2_keys) = &peer_keys[2];
    let signed_dir = nostr::prelude::EventBuilder::new(
        nostr::prelude::Kind::Metadata,
        r#"{"name":"dir","display_name":"Default Dir Peer"}"#,
    )
    .finalize(peer2_keys)
    .expect("sign default dir peer metadata");
    fetcher.events_by_endpoint.lock().unwrap().insert(
        "wss://default-dir.example".to_owned(),
        vec![NostrTransportEvent::from_nostr_event(&signed_dir).expect("transport event")],
    );

    let (slot31_peer_hex, slot31_peer_keys) = &peer_keys[31];
    let slot31_outbox = "wss://peer-31-primary.example".to_owned();
    let signed = nostr::prelude::EventBuilder::new(
        nostr::prelude::Kind::Metadata,
        r#"{"name":"tail","display_name":"Tail Outbox Peer"}"#,
    )
    .finalize(slot31_peer_keys)
    .expect("sign tail peer metadata");
    fetcher.events_by_endpoint.lock().unwrap().insert(
        slot31_outbox.clone(),
        vec![NostrTransportEvent::from_nostr_event(&signed).expect("transport event")],
    );

    let requested: Vec<String> = peer_keys.iter().map(|(hex, _)| hex.clone()).collect();
    let runtime = app.runtime();

    // When every fetch fails, refresh_profiles returns Err before final projection,
    // confirming relay selection across all 36 peers + requester acquired directory
    // handles only once (on the blocking pool).
    fetcher
        .fail_all
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let before_handles = app.directory_handle_acquire_count_for_test();
    assert!(
        runtime
            .refresh_profiles_for_account_ids(&alice.label, &requested)
            .await
            .is_err()
    );
    let select_handle_delta = app.directory_handle_acquire_count_for_test() - before_handles;
    assert_eq!(
        select_handle_delta, 1,
        "relay selection for 36 peers + account must acquire directory handles once"
    );
    fetcher
        .fail_all
        .store(false, std::sync::atomic::Ordering::SeqCst);
    fetcher.requests.lock().unwrap().clear();

    // Make a trusted account write relay fail: because each trusted relay runs as
    // its own isolated fetch job, peer 2's profile from wss://default-dir.example
    // and peer 31's profile from its outbox must still be persisted and returned,
    // while trusted relays are capped to 16 and peer outboxes to 32 round-robin.
    *fetcher.failing_endpoint.lock().unwrap() = Some("wss://alice-trusted-00.example".to_owned());
    *fetcher.failing_endpoint_kind.lock().unwrap() = Some(0);

    let rows = runtime
        .refresh_profiles_for_account_ids(&alice.label, &requested)
        .await
        .expect("a failing trusted write relay must not discard healthy directory replies");

    assert_eq!(rows.len(), 36);
    assert_eq!(rows[2].account_id_hex.as_deref(), Some(peer2_hex.as_str()));
    assert_eq!(rows[2].resolved_name.as_deref(), Some("Default Dir Peer"));
    assert_eq!(
        rows[31].account_id_hex.as_deref(),
        Some(slot31_peer_hex.as_str())
    );
    assert_eq!(rows[31].resolved_name.as_deref(), Some("Tail Outbox Peer"));

    {
        let requests = fetcher.requests.lock().unwrap();
        let trusted_reqs: Vec<_> = requests
            .iter()
            .filter(|req| {
                req.endpoints.iter().any(|e| {
                    e.0 == "wss://default-dir.example" || e.0.starts_with("wss://alice-trusted-")
                })
            })
            .collect();
        assert_eq!(
            trusted_reqs.len(),
            16,
            "19 trusted relays must be capped to 16 isolated single-endpoint trusted queries"
        );
        assert!(
            trusted_reqs.iter().all(|req| req.endpoints.len() == 1),
            "every trusted relay query must be isolated to one endpoint"
        );

        let peer_outbox_reqs: Vec<_> = requests
            .iter()
            .filter(|req| req.endpoints.len() == 1 && req.endpoints[0].0.starts_with("wss://peer-"))
            .collect();
        assert_eq!(
            peer_outbox_reqs.len(),
            32,
            "global peer-outbox cap must bound peer relay fetches to 32 endpoints"
        );
        let peer_00_relays_queried = peer_outbox_reqs
            .iter()
            .filter(|req| req.endpoints[0].0.starts_with("wss://peer-00-spam-"))
            .count();
        assert_eq!(
            peer_00_relays_queried, 1,
            "round-robin must allocate every peer's primary slot before peer 0's 2nd..4th slots"
        );

        let peer_31_req = peer_outbox_reqs
            .iter()
            .find(|req| req.endpoints[0].0 == slot31_outbox)
            .expect("peer 31 primary outbox must fit within the 32-relay round-robin cap");
        assert_eq!(
            peer_31_req.queries[0].authors,
            vec![slot31_peer_hex.clone()],
            "peer 31 outbox must only receive peer 31's author id"
        );
    }

    // Refreshing peer 0 alone (40 advertised outboxes, plus an equivalent trailing-slash
    // spelling of slot 0) must deduplicate equivalent URLs via `same_relay` so all 4
    // distinct outboxes fit under the 4-relays-per-author cap and the 4th supplies the profile.
    let (peer0_hex, peer0_keys) = &peer_keys[0];
    let mut peer0_entry = directory_record_with_name(peer0_hex, None, 0);
    peer0_entry.relay_lists.nip65.relays = vec![
        "wss://peer-00-spam-00.example".to_owned(),
        "wss://peer-00-spam-00.example/".to_owned(),
        "wss://peer-00-spam-01.example".to_owned(),
        "wss://peer-00-spam-02.example".to_owned(),
        "wss://peer-00-spam-03.example".to_owned(),
        "wss://peer-00-spam-04.example".to_owned(),
    ];
    app.directory()
        .save_directory_entry_for_test(&peer0_entry)
        .unwrap();
    let signed_fourth = nostr::prelude::EventBuilder::new(
        nostr::prelude::Kind::Metadata,
        r#"{"name":"fourth","display_name":"Fourth Distinct Outbox"}"#,
    )
    .finalize(peer0_keys)
    .expect("sign fourth outbox metadata");
    fetcher.events_by_endpoint.lock().unwrap().insert(
        "wss://peer-00-spam-03.example".to_owned(),
        vec![NostrTransportEvent::from_nostr_event(&signed_fourth).expect("transport event")],
    );

    fetcher.requests.lock().unwrap().clear();
    let single_rows = runtime
        .refresh_profiles_for_account_ids(&alice.label, std::slice::from_ref(peer0_hex))
        .await
        .unwrap();
    assert_eq!(single_rows.len(), 1);
    assert_eq!(
        single_rows[0].resolved_name.as_deref(),
        Some("Fourth Distinct Outbox"),
        "equivalent trailing-slash URL must not burn a slot and starve the 4th distinct outbox"
    );
    let single_peer_outboxes = fetcher
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|req| {
            req.endpoints.len() == 1 && req.endpoints[0].0.starts_with("wss://peer-00-spam-")
        })
        .count();
    assert_eq!(
        single_peer_outboxes, 4,
        "oversized peer NIP-65 list must be capped to 4 distinct relays per author"
    );

    // Also verify a failing peer outbox is isolated without discarding a fresh healthy reply
    // (serve a newer profile with a new display name so this cannot pass from cache).
    let newer_ts = nostr_sdk::prelude::Timestamp::from(signed.created_at.as_secs() + 10);
    let signed_updated = nostr::prelude::EventBuilder::new(
        nostr::prelude::Kind::Metadata,
        r#"{"name":"tail","display_name":"Tail Outbox Updated"}"#,
    )
    .custom_created_at(newer_ts)
    .finalize(slot31_peer_keys)
    .expect("sign updated tail peer metadata");
    fetcher.events_by_endpoint.lock().unwrap().insert(
        slot31_outbox,
        vec![NostrTransportEvent::from_nostr_event(&signed_updated).expect("transport event")],
    );
    *fetcher.failing_endpoint.lock().unwrap() = Some(failing_outbox);
    *fetcher.failing_endpoint_kind.lock().unwrap() = Some(0);
    let peer_fail_rows = runtime
        .refresh_profiles_for_account_ids(
            &alice.label,
            &[peer_keys[1].0.clone(), slot31_peer_hex.clone()],
        )
        .await
        .expect("a failing peer outbox must not discard healthy peer replies");
    assert_eq!(peer_fail_rows.len(), 2);
    assert_eq!(
        peer_fail_rows[1].resolved_name.as_deref(),
        Some("Tail Outbox Updated")
    );
}
