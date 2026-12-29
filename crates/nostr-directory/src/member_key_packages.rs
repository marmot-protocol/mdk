//! Set-oriented group-member KeyPackage resolution.
//!
//! The create and invite paths know the whole requested roster before they
//! mutate MLS state. Resolve that set as a set: canonicalize aliases, collapse
//! duplicate account ids, reuse discovery routes, and fetch current KeyPackages
//! and their deletion requests from relays before every invitation. Each
//! account contributes one KeyPackage per selected device. Cached packages are
//! discovery hints, not evidence that a recipient still owns the private
//! bundle. Unsupported batch queries fall back to bounded single-author relay
//! requests.

use crate::error::{DirectoryError, MissingKeyPackageReason};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cgka_engine::key_package::{KeyPackageRequirements, key_package_metadata};
use cgka_traits::DEFAULT_CIPHERSUITE_ID;
use cgka_traits::TransportEndpoint;
use cgka_traits::app_components::{
    ACCOUNT_IDENTITY_PROOF_COMPONENT_ID, ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
};
use cgka_traits::engine::KeyPackage;
use cgka_traits::group::ProtocolProfile;
use futures::{Stream, StreamExt, future, stream};
use nostr_sdk::prelude::{PublicKey, RelayUrl};
use transport_nostr_adapter::{KIND_MARMOT_INBOX_RELAY_LIST, KIND_NIP65_RELAY_LIST};

use super::Directory;
use super::observer::{DirectoryObservation, DirectoryObserver, ObservedFamily, ObservedUnit};
use super::resources::DirectoryResources;
use crate::published_records::{
    FoundingCandidate, KeyPackageJournalFence, MAX_KEY_PACKAGES_PER_ACCOUNT,
    fresh_relay_list_status_from_records, key_package_queries, key_package_read_page_full,
    merge_relay_list_status, relay_list_state_from_event, select_fenced_founding_candidates,
    select_fenced_key_packages,
};
use crate::{AccountRelayListStatus, FetchedKeyPackage};
use transport_nostr::{
    DirectoryEventQuery, DirectoryFetchOutcome, DirectoryReadWait,
    MAX_LISTED_DIRECTORY_READ_ENDPOINTS,
};

/// Maximum authors placed in one Nostr directory filter.
pub(crate) const MEMBER_RESOLUTION_AUTHORS_PER_QUERY: usize = 32;
/// Concurrent endpoint-group/chunk requests within one resolution pass.
const MEMBER_RESOLUTION_RELAY_CONCURRENCY: usize = 4;
/// Existing per-member fallback concurrency, retained for incompatible relays.
const MEMBER_RESOLUTION_FALLBACK_CONCURRENCY: usize = 8;
/// One complete set resolution is bounded even when several relay sets stall.
// Relay-list discovery, normal reads, supplementary recovery and candidate-
// scoped deletion proof share one deadline. No per-route or candidate retry
// renews it; slow/incomplete coverage remains retryable rather than absence.
const MEMBER_RESOLUTION_DEADLINE: Duration = Duration::from_secs(50);
/// The longest one directory read waits: transport-nostr opens a connection
/// for each read (at most 5 s) and waits at most 3 s for a REQ's EOSE.
/// Relay-list and KeyPackage reads each send one REQ.
const MEMBER_RESOLUTION_READ_WORST: Duration = Duration::from_secs(8);
/// Under Partial, how long after the start each step that waits for the whole
/// set may wait. At its cut-off a listed read stops waiting for unfinished
/// relays and returns verified records from relays that finished before the
/// cut-off; any batch that has not answered leaves its members `Incomplete`.
/// A step that ends sooner leaves its time to the steps after it. Each cut-off
/// leaves every later step one wave at its worst: a discovery hop is a batch
/// read and its single-author retry, a KeyPackage batch is one read, and the
/// single-author read that decides a member is one more. Atomic resolution has
/// no cut-offs.
const PARTIAL_KEY_PACKAGE_BATCH_CUT_OFF: Duration =
    MEMBER_RESOLUTION_DEADLINE.saturating_sub(MEMBER_RESOLUTION_READ_WORST);
const PARTIAL_OUTBOX_HOP_CUT_OFF: Duration =
    PARTIAL_KEY_PACKAGE_BATCH_CUT_OFF.saturating_sub(MEMBER_RESOLUTION_READ_WORST);
const PARTIAL_FIRST_HOP_CUT_OFF: Duration =
    PARTIAL_OUTBOX_HOP_CUT_OFF.saturating_sub(MEMBER_RESOLUTION_READ_WORST.saturating_mul(2));
const RELAY_LIST_EVENTS_PER_AUTHOR: usize = 4;
/// Most relays one read asks of an account's published list: two ordinary
/// routes sharing one settling deadline (mdk#3907).
const LISTED_RELAY_LIMIT: usize = MAX_LISTED_DIRECTORY_READ_ENDPOINTS;
const MEMBER_PREWARM_CACHE_LIMIT: usize = 256;
pub const MEMBER_PREWARM_CACHE_TTL: Duration = Duration::from_secs(5 * 60);

#[derive(Clone)]
struct MemberKeyPackagePrewarmEntry {
    relay_lists: AccountRelayListStatus,
    inserted_at: Instant,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn composition_prewarm_cache_is_bounded_and_expires_entries() {
        let mut cache = MemberKeyPackagePrewarmCache::default();
        for index in 0..=MEMBER_PREWARM_CACHE_LIMIT {
            cache.insert(format!("{index:064x}"), AccountRelayListStatus::empty());
        }
        assert_eq!(cache.entries.len(), MEMBER_PREWARM_CACHE_LIMIT);
        assert!(cache.get(&format!("{:064x}", 0)).is_none());

        let newest = format!("{:064x}", MEMBER_PREWARM_CACHE_LIMIT);
        cache.entries.get_mut(&newest).unwrap().inserted_at =
            Instant::now() - MEMBER_PREWARM_CACHE_TTL - Duration::from_secs(1);
        assert!(cache.get(&newest).is_none());
        assert!(!cache.order.contains(&newest));
    }

    /// A read queued behind one that answers at the cut-off never starts,
    /// however the stream is polled once the cut-off has passed.
    #[tokio::test(start_paused = true)]
    async fn no_read_starts_after_its_cut_off() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let cut_off = tokio::time::Instant::now() + Duration::from_secs(1);
        let started = Arc::new(AtomicUsize::new(0));
        let reads = (0..2).map(|_| {
            let started = Arc::clone(&started);
            started_before(Some(cut_off), async move {
                started.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep_until(cut_off).await;
            })
        });
        let mut reads = stream::iter(reads).buffer_unordered(1);

        assert_eq!(reads.next().await, Some(Some(())));
        assert_eq!(reads.next().await, Some(None));
        assert_eq!(started.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn partial_errors_keep_internal() {
        use cgka_traits::error::EngineError;

        assert_eq!(
            recipient_resolution_status(&DirectoryError::TransportClosed),
            None
        );
        let incompatible =
            DirectoryError::KeyPackageRequirements(EngineError::InvalidKeyPackageCapabilities {
                member: cgka_traits::MemberId::new(vec![1; 32]),
            });
        assert_eq!(
            recipient_resolution_status(&incompatible),
            Some(MemberResolutionStatus::IncompatibleKeyPackage)
        );
        for error in [
            EngineError::Backend("key package provider failed".into()),
            EngineError::Other("unexpected admission failure".into()),
        ] {
            assert_eq!(
                recipient_resolution_status(&DirectoryError::KeyPackageRequirements(error)),
                None
            );
        }
        assert_eq!(
            recipient_resolution_status(&DirectoryError::MissingKeyPackage {
                account: "01".repeat(32),
                reason: MissingKeyPackageReason::ObsoleteOnly,
            }),
            Some(MemberResolutionStatus::ObsoleteKeyPackage)
        );
    }

    /// One relay listed under two spellings is one relay asked: the
    /// transport reads twins once, so a read every relay answered must not
    /// count a relay as unanswered.
    #[test]
    fn a_relay_listed_twice_is_asked_once() {
        let endpoint = |url: &str| TransportEndpoint(url.to_owned());
        let outcome = DirectoryFetchOutcome {
            records: Vec::new(),
            complete: true,
            complete_endpoints: vec![endpoint("wss://relay.example")],
            stalled_endpoints: Vec::new(),
        };
        assert_eq!(
            MemberKeyPackageReadCoverage::of_read(
                &[
                    endpoint("wss://relay.example"),
                    endpoint("wss://relay.example/")
                ],
                &outcome,
            ),
            MemberKeyPackageReadCoverage {
                complete_reads: 1,
                incomplete_reads: 0,
                relays_asked: 1,
                relays_answered: 1,
            }
        );
    }

    fn founding_candidate_with_proofs(
        ciphersuite: u16,
        device: &str,
        fresh: bool,
        created_at: u64,
        slot: &str,
        carries_v2: bool,
        carries_v3: bool,
    ) -> FoundingCandidate {
        let fetched = FetchedKeyPackage {
            key_package: KeyPackage::new(vec![ciphersuite as u8; 4])
                .with_protocol_profile(ProtocolProfile::Current),
            key_package_ref_hex: format!("{slot}-{ciphersuite}"),
            key_package_event_id: format!("evt-{slot}-{ciphersuite}"),
            account_id_hex: "aa".repeat(32),
            key_package_id: slot.to_owned(),
            created_at,
            relay_lists: AccountRelayListStatus::empty(),
            source_relays: vec!["wss://relay.example".to_owned()],
        };
        FoundingCandidate {
            fetched,
            ciphersuite,
            carries_v2,
            carries_v3,
            logical_device_key: device.to_owned(),
            fresh,
        }
    }

    fn founding_candidate(
        ciphersuite: u16,
        device: &str,
        fresh: bool,
        created_at: u64,
        slot: &str,
    ) -> FoundingCandidate {
        founding_candidate_with_proofs(ciphersuite, device, fresh, created_at, slot, true, false)
    }

    #[test]
    fn choose_founding_ciphersuite_prefers_highest_common_suite_and_preserves_devices() {
        const PQ_128: u16 = 0x0020;
        const PQ_192: u16 = 0x0021;
        let preferred = [PQ_192, PQ_128, DEFAULT_CIPHERSUITE_ID];

        // Solo / empty accounts: top creator preference.
        assert_eq!(choose_founding_ciphersuite(&preferred, &[]), PQ_192);

        // Both Bob and Carol have fresh PQ_128, Bob also has PQ_192: pick PQ_128.
        let bob = vec![
            founding_candidate(PQ_192, "p:b1", true, 100, "b1-192"),
            founding_candidate(PQ_128, "p:b1", true, 100, "b1-128"),
            founding_candidate(DEFAULT_CIPHERSUITE_ID, "p:b1", true, 100, "b1"),
        ];
        let carol = vec![
            founding_candidate(PQ_128, "p:c1", true, 100, "c1-128"),
            founding_candidate(DEFAULT_CIPHERSUITE_ID, "p:c1", true, 100, "c1"),
        ];
        assert_eq!(
            choose_founding_ciphersuite(&preferred, &[&bob, &carol]),
            PQ_128
        );

        // Multi-device Bob has PQ_128 on device 1 and 0x0001-only on device 2:
        // must fall back to 0x0001 rather than dropping device 2.
        let bob_multi = vec![
            founding_candidate(PQ_128, "p:b1", true, 100, "b1-128"),
            founding_candidate(DEFAULT_CIPHERSUITE_ID, "p:b1", true, 100, "b1"),
            founding_candidate(DEFAULT_CIPHERSUITE_ID, "p:b2", true, 90, "b2"),
        ];
        assert_eq!(
            choose_founding_ciphersuite(&preferred, &[&bob_multi]),
            DEFAULT_CIPHERSUITE_ID
        );
        let chosen = select_packages_for_chosen_suite(bob_multi, DEFAULT_CIPHERSUITE_ID);
        assert_eq!(chosen.len(), 2);

        // Fresh 0x0001 + stale PQ_128 on Bob -> selects 0x0001 (freshness parity).
        let bob_fresh_classical_stale_pq = vec![
            founding_candidate(DEFAULT_CIPHERSUITE_ID, "p:b1", true, 100, "b1"),
            founding_candidate(PQ_128, "p:b1", false, 10, "b1-128"),
        ];
        assert_eq!(
            choose_founding_ciphersuite(&preferred, &[&bob_fresh_classical_stale_pq]),
            DEFAULT_CIPHERSUITE_ID
        );

        // Bob has fresh PQ_128 + stale 0x0001, Carol has fresh 0x0001 only ->
        // Pass 2 falls back to 0x0001 and keeps Bob's stale 0x0001 candidate.
        let erin_classical_only = vec![founding_candidate(
            DEFAULT_CIPHERSUITE_ID,
            "p:e1",
            true,
            100,
            "e1",
        )];
        let bob_fresh_pq_stale_classical = vec![
            founding_candidate(PQ_128, "p:b1", true, 100, "b1-128"),
            founding_candidate(DEFAULT_CIPHERSUITE_ID, "p:b1", false, 10, "b1"),
        ];
        assert_eq!(
            choose_founding_ciphersuite(
                &preferred,
                &[&bob_fresh_pq_stale_classical, &erin_classical_only],
            ),
            DEFAULT_CIPHERSUITE_ID
        );
        let bob_selected =
            select_packages_for_chosen_suite(bob_fresh_pq_stale_classical, DEFAULT_CIPHERSUITE_ID);
        assert_eq!(bob_selected.len(), 1);
        assert_eq!(bob_selected[0].key_package_id, "b1");

        // Stale-only PQ_128 + stale-only 0x0001 -> selects PQ_128.
        let bob_all_stale = vec![
            founding_candidate(PQ_128, "p:b1", false, 10, "b1-128"),
            founding_candidate(DEFAULT_CIPHERSUITE_ID, "p:b1", false, 10, "b1"),
        ];
        assert_eq!(
            choose_founding_ciphersuite(&preferred, &[&bob_all_stale]),
            PQ_128
        );

        // Mixed-freshness multi-device across separate accounts (Pass 2):
        // Bob d1 has stale PQ_128 + fresh 0x0001 and d2 has fresh 0x0001-only,
        // while Carol c1 has fresh PQ_128 + stale 0x0001. Selects 0x0001 so
        // Bob d1+d2 and Carol c1 are all preserved rather than dropping Bob d2.
        let bob_mixed = vec![
            founding_candidate(PQ_128, "p:b1", false, 10, "b1-128"),
            founding_candidate(DEFAULT_CIPHERSUITE_ID, "p:b1", true, 100, "b1"),
            founding_candidate(DEFAULT_CIPHERSUITE_ID, "p:b2", true, 90, "b2"),
        ];
        let carol_fresh_pq_stale_classical = vec![
            founding_candidate(PQ_128, "p:c1", true, 100, "c1-128"),
            founding_candidate(DEFAULT_CIPHERSUITE_ID, "p:c1", false, 10, "c1"),
        ];
        assert_eq!(
            choose_founding_ciphersuite(&preferred, &[&bob_mixed, &carol_fresh_pq_stale_classical],),
            DEFAULT_CIPHERSUITE_ID
        );
        assert_eq!(
            select_packages_for_chosen_suite(bob_mixed, DEFAULT_CIPHERSUITE_ID).len(),
            2
        );
        assert_eq!(
            select_packages_for_chosen_suite(
                carol_fresh_pq_stale_classical,
                DEFAULT_CIPHERSUITE_ID,
            )
            .len(),
            1
        );

        // Same-account mixed-freshness regression (codex Finding 1):
        // Bob d1 has fresh PQ_128 + stale 0x0001, d2 has fresh 0x0001-only,
        // and d3 has only a stale 0x0001 package. Pass 2 picks 0x0001 and must
        // keep BOTH d1 (stale 0x0001) and d2 (fresh 0x0001), while still
        // excluding stale-only d3 because fresh devices exist for Bob.
        let bob_same_acct_mixed = vec![
            founding_candidate(PQ_128, "p:b1", true, 110, "b1-128"),
            founding_candidate(DEFAULT_CIPHERSUITE_ID, "p:b2", true, 100, "b2"),
            founding_candidate(DEFAULT_CIPHERSUITE_ID, "p:b1", false, 20, "b1"),
            founding_candidate(DEFAULT_CIPHERSUITE_ID, "p:b3", false, 10, "b3"),
        ];
        assert_eq!(
            choose_founding_ciphersuite(&preferred, &[&bob_same_acct_mixed]),
            DEFAULT_CIPHERSUITE_ID
        );
        let kept_same_acct: Vec<String> =
            select_packages_for_chosen_suite(bob_same_acct_mixed, DEFAULT_CIPHERSUITE_ID)
                .into_iter()
                .map(|pkg| pkg.key_package_id)
                .collect();
        assert_eq!(kept_same_acct, vec!["b2", "b1"]);

        // Same-account disjoint-device regression (codex Finding 2):
        // Bob d1 has PQ_128-only and d2 has 0x0001-only. No suite covers both
        // devices; final selection for the fallback suite must return empty
        // rather than silently omitting one of Bob's reachable devices.
        let bob_disjoint_devices = vec![
            founding_candidate(PQ_128, "p:b1", true, 100, "b1-128"),
            founding_candidate(DEFAULT_CIPHERSUITE_ID, "p:b2", true, 90, "b2"),
        ];
        let disjoint_chosen = choose_founding_ciphersuite(&preferred, &[&bob_disjoint_devices]);
        assert!(
            select_packages_for_chosen_suite(bob_disjoint_devices, disjoint_chosen).is_empty(),
            "must refuse partial same-account coverage instead of silently omitting a device"
        );

        // Multi-account disjoint suites (PQ-only vs 0x0001-only) -> fallback picks 0x0001;
        // Erin succeeds under 0x0001 while Dave yields empty (IncompatibleKeyPackage).
        let dave_pq_only = vec![founding_candidate(PQ_128, "p:d1", true, 100, "d1-128")];
        assert_eq!(
            choose_founding_ciphersuite(&preferred, &[&dave_pq_only, &erin_classical_only]),
            DEFAULT_CIPHERSUITE_ID
        );
        assert!(select_packages_for_chosen_suite(dave_pq_only, DEFAULT_CIPHERSUITE_ID).is_empty());
        assert_eq!(
            select_packages_for_chosen_suite(erin_classical_only, DEFAULT_CIPHERSUITE_ID).len(),
            1
        );
    }

    #[test]
    fn choose_founding_suite_and_proof_selects_coherent_v3_or_v2_sets() {
        const PQ_128: u16 = 0x0020;
        let preferred_multi = [PQ_128, DEFAULT_CIPHERSUITE_ID];
        let preferred_single = [DEFAULT_CIPHERSUITE_ID];

        let proof_candidate = |suite, device: &str, created_at, slot: &str, v2, v3| {
            founding_candidate_with_proofs(suite, device, true, created_at, slot, v2, v3)
        };
        // Single-suite `[0x0001]`: Dual + V2-only falls back to coherent V2 across both.
        let bob_dual = vec![proof_candidate(
            DEFAULT_CIPHERSUITE_ID,
            "p:b1",
            100,
            "b1-dual",
            true,
            true,
        )];
        let carol_v2_only = vec![proof_candidate(
            DEFAULT_CIPHERSUITE_ID,
            "p:c1",
            100,
            "c1-v2",
            true,
            false,
        )];
        assert_eq!(
            choose_founding_suite_and_proof(&preferred_single, &[&bob_dual, &carol_v2_only], true),
            (DEFAULT_CIPHERSUITE_ID, FoundingProofPreference::V2)
        );
        // When both advertise Dual, prefer V3 cleanly.
        let carol_dual = vec![proof_candidate(
            DEFAULT_CIPHERSUITE_ID,
            "p:c1",
            100,
            "c1-dual",
            true,
            true,
        )];
        assert_eq!(
            choose_founding_suite_and_proof(&preferred_single, &[&bob_dual, &carol_dual], true),
            (DEFAULT_CIPHERSUITE_ID, FoundingProofPreference::V3)
        );

        // Multi-suite `[0x0020, 0x0001]`: both have PQ_128 Dual -> `(0x0020, V3)`;
        // if PQ_128 is Dual on Bob + V2-only on Carol -> still `(0x0020, V2)` before
        // downgrading ciphersuite; if Carol only has V3-only on 0x0020 and Bob has V2-only
        // on 0x0020 + Dual on 0x0001 -> finds coherent `(0x0001, ...)` or covers most accounts.
        let bob_multi_dual = vec![
            proof_candidate(PQ_128, "p:b1", 100, "b1-128", true, true),
            proof_candidate(DEFAULT_CIPHERSUITE_ID, "p:b1", 100, "b1-01", true, true),
        ];
        let carol_pq_dual_v2 = vec![proof_candidate(
            PQ_128,
            "p:c1",
            100,
            "c1-128-v2",
            true,
            false,
        )];
        assert_eq!(
            choose_founding_suite_and_proof(
                &preferred_multi,
                &[&bob_multi_dual, &carol_pq_dual_v2],
                true,
            ),
            (PQ_128, FoundingProofPreference::V2)
        );

        // Single device publishing distinct V3-only and V2-only slots on same suite:
        // coherent selection picks the matching slot for `V3` vs `V2`.
        let split_slots = vec![
            proof_candidate(DEFAULT_CIPHERSUITE_ID, "p:d1", 100, "d1-v3", false, true),
            proof_candidate(DEFAULT_CIPHERSUITE_ID, "p:d1", 90, "d1-v2", true, false),
        ];
        let chosen_v2 = select_packages_for_chosen_suite_and_proof(
            split_slots.clone(),
            DEFAULT_CIPHERSUITE_ID,
            FoundingProofPreference::V2,
        );
        assert_eq!(chosen_v2.len(), 1);
        assert_eq!(chosen_v2[0].key_package_id, "d1-v2");
        let chosen_v3 = select_packages_for_chosen_suite_and_proof(
            split_slots,
            DEFAULT_CIPHERSUITE_ID,
            FoundingProofPreference::V3,
        );
        assert_eq!(chosen_v3.len(), 1);
        assert_eq!(chosen_v3[0].key_package_id, "d1-v3");

        // Disjoint V3-only vs V2-only accounts never select both under one proof set:
        // fallback prefers the coherent proof covering more accounts (or V3 on 1-vs-1).
        let erin_v3_only = vec![proof_candidate(
            DEFAULT_CIPHERSUITE_ID,
            "p:e1",
            100,
            "e1-v3",
            false,
            true,
        )];
        let frank_v2_only = vec![proof_candidate(
            DEFAULT_CIPHERSUITE_ID,
            "p:f1",
            100,
            "f1-v2",
            true,
            false,
        )];
        let grace_v2_only = vec![proof_candidate(
            DEFAULT_CIPHERSUITE_ID,
            "p:g1",
            100,
            "g1-v2",
            true,
            false,
        )];
        let (suite_2v1, pref_2v1) = choose_founding_suite_and_proof(
            &preferred_single,
            &[&erin_v3_only, &frank_v2_only, &grace_v2_only],
            true,
        );
        assert_eq!(
            (suite_2v1, pref_2v1),
            (DEFAULT_CIPHERSUITE_ID, FoundingProofPreference::V2)
        );
        assert!(
            select_packages_for_chosen_suite_and_proof(erin_v3_only, suite_2v1, pref_2v1)
                .is_empty(),
            "V3-only account must be filtered out when V2 coherent subset is chosen"
        );
        assert_eq!(
            select_packages_for_chosen_suite_and_proof(frank_v2_only, suite_2v1, pref_2v1).len(),
            1
        );
    }

    fn make_relay_list_record(
        keys: &nostr_sdk::prelude::Keys,
        relay: &str,
        inbox: &str,
    ) -> transport_nostr::DirectoryRelayEventRecord {
        use nostr_sdk::prelude::{EventBuilder, FinalizeEvent, Kind, Tag};

        let event = EventBuilder::new(Kind::from(KIND_MARMOT_INBOX_RELAY_LIST as u16), "")
            .tags([Tag::custom("relay", [inbox])])
            .finalize(keys)
            .unwrap();
        transport_nostr::DirectoryRelayEventRecord {
            endpoints: vec![TransportEndpoint(relay.to_owned())],
            event: transport_nostr_peeler::NostrTransportEvent::from_nostr_event(&event).unwrap(),
        }
    }

    fn empty_target(account_id_hex: String) -> MemberTarget {
        MemberTarget {
            account_id_hex,
            relay_lists: AccountRelayListStatus::empty(),
            cached_relay_lists: AccountRelayListStatus::empty(),
            relay_records: Vec::new(),
            completed_relay_records: Vec::new(),
            tied_relays: Vec::new(),
            indexer_supplemented_write_relays: false,
            relay_list_coverage: RelayListCoverage::Unconfirmed,
        }
    }

    #[tokio::test]
    async fn resolve_relay_list_hop_skips_stalled_endpoints_on_single_author_fallback() {
        use nostr_sdk::prelude::Keys;
        use std::sync::{Arc, Mutex};

        let alice = Keys::generate();
        let bob = Keys::generate();
        let healthy = TransportEndpoint("wss://healthy.example".into());
        let stalled = TransportEndpoint("wss://stalled.example".into());
        let closed = TransportEndpoint("wss://closed.example".into());
        let alice_rec =
            make_relay_list_record(&alice, healthy.as_str(), "wss://alice-inbox.example");
        let bob_rec = make_relay_list_record(&bob, closed.as_str(), "wss://bob-inbox.example");

        // Case 1: healthy completed the batch and the only incomplete relay stalled -> skip fallback entirely.
        let calls_case1 = Arc::new(Mutex::new(Vec::<(Vec<TransportEndpoint>, usize)>::new()));
        let mut targets1 = vec![
            empty_target(alice.public_key().to_hex()),
            empty_target(bob.public_key().to_hex()),
        ];
        let progress1 = resolve_relay_list_hop_with(
            || crate::published_records::DirectoryFreshness::at(u64::MAX, Duration::ZERO),
            &mut targets1,
            vec![(
                vec![healthy.clone(), stalled.clone()],
                vec![0, 1],
                ListedRelayRead::Settling,
            )],
            None,
            &HashSet::new(),
            {
                let calls = calls_case1.clone();
                let healthy = healthy.clone();
                let stalled = stalled.clone();
                let alice_rec = alice_rec.clone();
                move |_read, endpoints, queries| {
                    let calls = calls.clone();
                    let healthy = healthy.clone();
                    let stalled = stalled.clone();
                    let alice_rec = alice_rec.clone();
                    async move {
                        let author_count = queries.first().map_or(0, |q| q.authors.len());
                        calls.lock().unwrap().push((endpoints, author_count));
                        Ok(DirectoryFetchOutcome {
                            records: vec![alice_rec],
                            complete: false,
                            complete_endpoints: vec![healthy],
                            stalled_endpoints: vec![stalled],
                        })
                    }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(
            calls_case1.lock().unwrap().len(),
            1,
            "batch with only stalled incomplete relays must not trigger per-member fallback"
        );
        assert!(progress1.completed.is_empty());
        assert_eq!(progress1.cleared.len(), 2);
        assert_eq!(
            targets1[1].relay_lists.bootstrap_relays,
            vec![healthy.0.clone(), stalled.0.clone()]
        );

        // Case 2: healthy completed, closed rejected batch, stalled timed out -> fallback retries
        // only non-stalled relays (healthy + closed), never re-dials stalled, and stays incomplete.
        let calls_case2 = Arc::new(Mutex::new(
            Vec::<(Vec<TransportEndpoint>, Vec<String>)>::new(),
        ));
        let mut targets2 = vec![
            empty_target(alice.public_key().to_hex()),
            empty_target(bob.public_key().to_hex()),
        ];
        let progress2 = resolve_relay_list_hop_with(
            || crate::published_records::DirectoryFreshness::at(u64::MAX, Duration::ZERO),
            &mut targets2,
            vec![(
                vec![healthy.clone(), closed.clone(), stalled.clone()],
                vec![0, 1],
                ListedRelayRead::Settling,
            )],
            None,
            &HashSet::new(),
            {
                let calls = calls_case2.clone();
                let healthy = healthy.clone();
                let closed = closed.clone();
                let stalled = stalled.clone();
                let alice_rec = alice_rec.clone();
                let bob_rec = bob_rec.clone();
                move |_read, endpoints, queries| {
                    let calls = calls.clone();
                    let healthy = healthy.clone();
                    let closed = closed.clone();
                    let stalled = stalled.clone();
                    let alice_rec = alice_rec.clone();
                    let bob_rec = bob_rec.clone();
                    async move {
                        let authors = queries
                            .first()
                            .map(|q| q.authors.clone())
                            .unwrap_or_default();
                        calls
                            .lock()
                            .unwrap()
                            .push((endpoints.clone(), authors.clone()));
                        if authors.len() > 1 {
                            Ok(DirectoryFetchOutcome {
                                records: vec![alice_rec],
                                complete: false,
                                complete_endpoints: vec![healthy],
                                stalled_endpoints: vec![stalled],
                            })
                        } else {
                            let recs = if authors[0] == bob_rec.event.pubkey {
                                vec![bob_rec]
                            } else {
                                Vec::new()
                            };
                            Ok(DirectoryFetchOutcome {
                                records: recs,
                                complete: true,
                                complete_endpoints: vec![healthy, closed],
                                stalled_endpoints: Vec::new(),
                            })
                        }
                    }
                }
            },
        )
        .await
        .unwrap();
        let calls2 = calls_case2.lock().unwrap();
        assert_eq!(calls2.len(), 3, "1 batch + 2 single-author fallbacks");
        for (retry_endpoints, authors) in calls2.iter().skip(1) {
            assert_eq!(authors.len(), 1);
            assert!(
                !retry_endpoints
                    .iter()
                    .any(|ep| transport_nostr::same_relay(ep.as_str(), stalled.as_str())),
                "stalled endpoint must be excluded from single-author fallback: {retry_endpoints:?}"
            );
        }
        assert!(
            progress2.completed.is_empty(),
            "skipping a stalled endpoint must prevent marking hop complete"
        );
        assert!(
            targets2[1]
                .relay_lists
                .inbox
                .relays
                .iter()
                .any(|r| r == "wss://bob-inbox.example"),
            "single-author fallback on non-stalled relay must still deliver Bob's inbox"
        );
    }

    #[tokio::test]
    async fn resolve_relay_list_hop_retains_single_author_fallback_for_non_stalled_incomplete_relays()
     {
        use nostr_sdk::prelude::Keys;
        use std::sync::{Arc, Mutex};

        let alice = Keys::generate();
        let bob = Keys::generate();
        let healthy = TransportEndpoint("wss://healthy.example".into());
        let closed = TransportEndpoint("wss://closed.example".into());
        let bob_rec = make_relay_list_record(&bob, closed.as_str(), "wss://bob-inbox.example");

        let calls = Arc::new(Mutex::new(Vec::<(Vec<TransportEndpoint>, usize)>::new()));
        let mut targets = vec![
            empty_target(alice.public_key().to_hex()),
            empty_target(bob.public_key().to_hex()),
        ];
        let progress = resolve_relay_list_hop_with(
            || crate::published_records::DirectoryFreshness::at(u64::MAX, Duration::ZERO),
            &mut targets,
            vec![(
                vec![healthy.clone(), closed.clone()],
                vec![0, 1],
                ListedRelayRead::Complete,
            )],
            None,
            &HashSet::new(),
            {
                let calls = calls.clone();
                let healthy = healthy.clone();
                let closed = closed.clone();
                let bob_rec = bob_rec.clone();
                move |_read, endpoints, queries| {
                    let calls = calls.clone();
                    let healthy = healthy.clone();
                    let closed = closed.clone();
                    let bob_rec = bob_rec.clone();
                    async move {
                        let authors = queries
                            .first()
                            .map(|q| q.authors.clone())
                            .unwrap_or_default();
                        calls
                            .lock()
                            .unwrap()
                            .push((endpoints.clone(), authors.len()));
                        if authors.len() > 1 {
                            Ok(DirectoryFetchOutcome {
                                records: Vec::new(),
                                complete: false,
                                complete_endpoints: vec![healthy],
                                stalled_endpoints: Vec::new(),
                            })
                        } else {
                            let recs = if authors[0] == bob_rec.event.pubkey {
                                vec![bob_rec]
                            } else {
                                Vec::new()
                            };
                            Ok(DirectoryFetchOutcome {
                                records: recs,
                                complete: true,
                                complete_endpoints: vec![healthy, closed],
                                stalled_endpoints: Vec::new(),
                            })
                        }
                    }
                }
            },
        )
        .await
        .unwrap();

        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 3, "1 batch + 2 single-author fallbacks");
        assert_eq!(progress.completed.len(), 2);
        assert!(
            targets[1]
                .relay_lists
                .inbox
                .relays
                .iter()
                .any(|r| r == "wss://bob-inbox.example")
        );
    }

    #[tokio::test]
    async fn relay_list_batch_retries_stay_within_the_original_read_prefix() {
        use std::sync::Mutex;

        let endpoints = (0..40)
            .map(|index| TransportEndpoint(format!("wss://outbox-{index}.example")))
            .collect::<Vec<_>>();
        for (stalled, closed) in [(None, None), (Some(0), None), (Some(0), Some(1))] {
            let calls = Mutex::new(Vec::new());
            let mut targets = vec![empty_target("alice".into()), empty_target("bob".into())];
            let progress = resolve_relay_list_hop_with(
                || crate::published_records::DirectoryFreshness::at(u64::MAX, Duration::ZERO),
                &mut targets,
                vec![(endpoints.clone(), vec![0, 1], ListedRelayRead::Settling)],
                None,
                &HashSet::new(),
                |_, asked, queries| {
                    let batch = queries[0].authors.len() == 2;
                    let outcome = if batch {
                        DirectoryFetchOutcome {
                            complete_endpoints: asked[..32]
                                .iter()
                                .enumerate()
                                .filter(|(index, _)| {
                                    Some(*index) != stalled && Some(*index) != closed
                                })
                                .map(|(_, endpoint)| endpoint.clone())
                                .collect(),
                            stalled_endpoints: stalled
                                .map(|index| asked[index].clone())
                                .into_iter()
                                .collect(),
                            ..Default::default()
                        }
                    } else {
                        DirectoryFetchOutcome {
                            complete: true,
                            complete_endpoints: asked.clone(),
                            ..Default::default()
                        }
                    };
                    calls.lock().unwrap().push(asked);
                    future::ready(Ok(outcome))
                },
            )
            .await
            .unwrap();
            assert_eq!(progress.cleared.len(), 2);
            assert!(progress.completed.is_empty());
            let calls = calls.into_inner().unwrap();
            if closed.is_some() {
                assert_eq!(calls.len(), 3);
                for retry in &calls[1..] {
                    assert_eq!(retry, &endpoints[1..32]);
                }
            } else {
                assert_eq!(calls.len(), 1);
            }
        }
    }
}

#[derive(Default)]
pub struct MemberKeyPackagePrewarmCache {
    entries: HashMap<String, MemberKeyPackagePrewarmEntry>,
    order: VecDeque<String>,
}

impl MemberKeyPackagePrewarmCache {
    /// When `account_id_hex`'s entry was cached.
    #[cfg(any(test, feature = "test-support"))]
    pub fn inserted_at(&self, account_id_hex: &str) -> Option<Instant> {
        self.entries
            .get(account_id_hex)
            .map(|entry| entry.inserted_at)
    }

    /// Backdate `account_id_hex`'s entry, to test expiry and reuse.
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_inserted_at(&mut self, account_id_hex: &str, inserted_at: Instant) {
        if let Some(entry) = self.entries.get_mut(account_id_hex) {
            entry.inserted_at = inserted_at;
        }
    }

    pub fn get(&mut self, account_id_hex: &str) -> Option<AccountRelayListStatus> {
        self.remove_expired();
        self.entries
            .get(account_id_hex)
            .map(|entry| entry.relay_lists.clone())
    }

    /// Insert freshly discovered routes, never a package-refresh result.
    fn insert(&mut self, account_id_hex: String, relay_lists: AccountRelayListStatus) {
        self.remove_expired();
        self.order.retain(|existing| existing != &account_id_hex);
        self.order.push_back(account_id_hex.clone());
        self.entries.insert(
            account_id_hex,
            MemberKeyPackagePrewarmEntry {
                relay_lists,
                inserted_at: Instant::now(),
            },
        );
        while self.entries.len() > MEMBER_PREWARM_CACHE_LIMIT {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
    }

    fn remove_expired(&mut self) {
        let now = Instant::now();
        self.entries.retain(|_, entry| {
            now.saturating_duration_since(entry.inserted_at) <= MEMBER_PREWARM_CACHE_TTL
        });
        self.order
            .retain(|account_id| self.entries.contains_key(account_id));
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberResolutionPurpose {
    Commit,
    CommitFresh,
    Prewarm,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberResolutionStatus {
    /// Fresh, compatible devices and a safe inbox route are available.
    /// This does not mean the account joined or received a Welcome.
    Selected,
    MissingKeyPackage,
    ObsoleteKeyPackage,
    InvalidKeyPackage,
    IncompatibleKeyPackage,
    MissingInboxRoute,
    Incomplete,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MemberResolutionOutcome {
    pub account_id_hex: String,
    pub status: MemberResolutionStatus,
    /// Number of eligible devices, zero for every unavailable status.
    pub selected_device_count: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberResolutionPolicy {
    Atomic,
    #[default]
    Partial,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemberKeyPackagePrewarmSummary {
    /// Number of member references supplied by the host.
    pub requested_members: u64,
    /// Canonical account ids after aliases and duplicates are collapsed.
    pub unique_members: u64,
    /// Retained for API compatibility; always zero because packages must be
    /// fetched from relays. Discovery routes may still be reused.
    pub reused_members: u64,
    /// Packages that required relay resolution during this call.
    pub network_resolved_members: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemberKeyPackageResolutionStats {
    pub(crate) requested_members: usize,
    pub unique_members: usize,
    /// How completely relays answered the reads behind the selected accounts.
    pub key_package_reads: MemberKeyPackageReadCoverage,
}

/// How completely relays answered the KeyPackage reads that selected
/// accounts. Each selected account counts its deciding read of its own
/// relays, with a tied relay list's outboxes when that read admits them: its
/// single-author batch, or its single-author fallback read, not the
/// discovery relays recovery may add. Selection uses what an incomplete
/// read returned (D12), so a device whose only package sat on a relay that
/// did not answer is left out; these counts show how often a selection was
/// made from such a read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemberKeyPackageReadCoverage {
    /// Selected accounts whose read heard every relay it asked to the end of
    /// its stored events.
    pub complete_reads: usize,
    /// Selected accounts whose read did not.
    pub incomplete_reads: usize,
    /// Relays those reads asked.
    pub relays_asked: usize,
    /// Relays among them whose own read finished.
    pub relays_answered: usize,
}

impl MemberKeyPackageReadCoverage {
    fn of_read(asked: &[TransportEndpoint], outcome: &DirectoryFetchOutcome) -> Self {
        // Relays, not spellings: the transport reads a relay listed twice
        // once, and names the endpoints it completed in its own spelling.
        let relays = |endpoints: &[TransportEndpoint]| {
            endpoints
                .iter()
                .map(|endpoint| transport_nostr::canonical_relay(endpoint.as_str()))
                .collect::<BTreeSet<_>>()
        };
        let asked = relays(asked);
        Self {
            complete_reads: usize::from(outcome.complete),
            incomplete_reads: usize::from(!outcome.complete),
            relays_asked: asked.len(),
            relays_answered: relays(&outcome.complete_endpoints)
                .intersection(&asked)
                .count(),
        }
    }

    fn add(&mut self, other: Self) {
        self.complete_reads += other.complete_reads;
        self.incomplete_reads += other.incomplete_reads;
        self.relays_asked += other.relays_asked;
        self.relays_answered += other.relays_answered;
    }
}

struct MemberSelection {
    packages: Vec<FetchedKeyPackage>,
    coverage: MemberKeyPackageReadCoverage,
}

#[derive(Clone, Copy)]
enum LookupMode<'r> {
    Standard {
        requirements: Option<&'r KeyPackageRequirements>,
    },
    Founding {
        requirements: &'r KeyPackageRequirements,
        allowed_ciphersuites: &'r [u16],
    },
}

impl<'r> LookupMode<'r> {
    fn requirements(self) -> Option<&'r KeyPackageRequirements> {
        match self {
            Self::Standard { requirements } => requirements,
            Self::Founding { requirements, .. } => Some(requirements),
        }
    }

    fn allowed_ciphersuites(self) -> Option<&'r [u16]> {
        match self {
            Self::Standard { .. } => None,
            Self::Founding {
                allowed_ciphersuites,
                ..
            } => Some(allowed_ciphersuites),
        }
    }
}

enum LookupPayload {
    Packages(Vec<FetchedKeyPackage>),
    Founding(Vec<FoundingCandidate>),
}

impl LookupPayload {
    fn is_empty(&self) -> bool {
        match self {
            Self::Packages(packages) => packages.is_empty(),
            Self::Founding(candidates) => candidates.is_empty(),
        }
    }
}

struct LookupSelection {
    payload: LookupPayload,
    coverage: MemberKeyPackageReadCoverage,
}

impl LookupSelection {
    fn into_standard(self) -> MemberSelection {
        let LookupPayload::Packages(packages) = self.payload else {
            unreachable!("standard lookup always returns packages");
        };
        MemberSelection {
            packages,
            coverage: self.coverage,
        }
    }
}

impl From<MemberKeyPackageResolutionStats> for MemberKeyPackagePrewarmSummary {
    fn from(stats: MemberKeyPackageResolutionStats) -> Self {
        Self {
            requested_members: stats.requested_members as u64,
            unique_members: stats.unique_members as u64,
            reused_members: 0,
            network_resolved_members: stats.unique_members as u64,
        }
    }
}

#[derive(Clone)]
struct MemberTarget {
    account_id_hex: String,
    relay_lists: AccountRelayListStatus,
    cached_relay_lists: AccountRelayListStatus,
    relay_records: Vec<transport_nostr::DirectoryRelayEventRecord>,
    /// The relay-list records replies that completed returned. Only these
    /// confirm the list a verdict rests on; the rest are route hints.
    completed_relay_records: Vec<transport_nostr::DirectoryRelayEventRecord>,
    /// Outboxes of a served relay list that ties the remembered one on its
    /// timestamp but names other relays. KeyPackage reads include them.
    tied_relays: Vec<String>,
    /// True when discovery indexers supplied write relays for a member whose
    /// directory/outbox lookup had none, so KeyPackage reads still include the
    /// directory relays alongside the indexer-supplied outboxes.
    indexer_supplemented_write_relays: bool,
    relay_list_coverage: RelayListCoverage,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RelayListCoverage {
    Unconfirmed,
    Incomplete,
    Confirmed,
}

/// How a read of published relays waits for them.
#[derive(Clone, Copy)]
pub(crate) enum ListedRelayRead {
    /// Stop a grace after one relay answered with records: the relays are
    /// expected to hold the same lists.
    Settling,
    /// The discovery hop already served a usable inbox. Give additional
    /// outboxes a grace period to return newer lists.
    Brief,
    /// Wait for every relay. Discovery indexers do not copy each other, so
    /// one indexer's NIP-65 list says nothing about another's inbox list.
    Complete,
}

impl From<ListedRelayRead> for DirectoryReadWait {
    fn from(read: ListedRelayRead) -> Self {
        match read {
            ListedRelayRead::Settling => Self::AfterRecords,
            ListedRelayRead::Brief => Self::Brief,
            ListedRelayRead::Complete => Self::Complete,
        }
    }
}

#[derive(Default)]
struct RelayListResolution {
    errors: Vec<(usize, DirectoryError)>,
    /// Members a cut-off stopped before their discovery finished. Their relay
    /// lists may be a discovery-only snapshot.
    unfinished: HashSet<usize>,
}

/// What one metadata hop settled.
#[derive(Default)]
struct HopProgress {
    /// Members whose result arrived before the hop's cut-off.
    cleared: HashSet<usize>,
    /// Cleared members whose read was complete and not from the future.
    completed: HashSet<usize>,
}

/// Under [`MemberResolutionPolicy::Partial`], when each step that waits for
/// the whole set stops waiting.
#[derive(Clone, Copy)]
struct PartialCutOffs {
    first_hop: tokio::time::Instant,
    outbox_hop: tokio::time::Instant,
    key_package_batches: tokio::time::Instant,
}

impl PartialCutOffs {
    fn after(started: tokio::time::Instant) -> Self {
        Self {
            first_hop: started + PARTIAL_FIRST_HOP_CUT_OFF,
            outbox_hop: started + PARTIAL_OUTBOX_HOP_CUT_OFF,
            key_package_batches: started + PARTIAL_KEY_PACKAGE_BATCH_CUT_OFF,
        }
    }
}

/// Time budget and partial-resolution cut-offs derived once from a
/// [`MemberResolutionPolicy`] for a member KeyPackage lookup.
#[derive(Clone, Copy)]
struct MemberResolutionBudget {
    deadline: tokio::time::Instant,
    cut_offs: Option<PartialCutOffs>,
    policy: MemberResolutionPolicy,
}

impl MemberResolutionBudget {
    fn new(started: tokio::time::Instant, policy: MemberResolutionPolicy) -> Self {
        Self {
            deadline: started + MEMBER_RESOLUTION_DEADLINE,
            cut_offs: (policy == MemberResolutionPolicy::Partial)
                .then(|| PartialCutOffs::after(started)),
            policy,
        }
    }
}

/// The stream's next item, or `None` once it ends or `cut_off` passes. An
/// item already waiting at the cut-off is still taken: its read had started
/// before the cut-off, and no read starts after it ([`started_before`]).
async fn next_before<S: Stream + Unpin>(
    stream: &mut S,
    cut_off: Option<tokio::time::Instant>,
) -> Option<S::Item> {
    match cut_off {
        Some(cut_off) => tokio::time::timeout_at(cut_off, stream.next())
            .await
            .ok()
            .flatten(),
        None => stream.next().await,
    }
}

/// `read`'s result, or `None` without starting it once `cut_off` has passed.
/// Every read of a step with a cut-off goes through this, so a read queued in
/// a buffered stream never starts late, however late the stream is polled.
async fn started_before<T>(
    cut_off: Option<tokio::time::Instant>,
    read: impl Future<Output = T>,
) -> Option<T> {
    if cut_off.is_some_and(|cut_off| tokio::time::Instant::now() >= cut_off) {
        return None;
    }
    Some(read.await)
}

pub struct ResolvedMemberKeyPackages {
    /// Each account's selected KeyPackages, best first, accounts in input
    /// order. An account with several devices contributes several.
    pub key_packages: Vec<KeyPackage>,
    pub stats: MemberKeyPackageResolutionStats,
    /// One result per canonical account, in first-input order.
    pub member_outcomes: Vec<MemberResolutionOutcome>,
}

pub struct ResolvedFoundingMemberKeyPackages {
    /// Selected ciphersuite id covering every selected logical device of
    /// every resolved invitee account (falling back cleanly toward `0x0001`).
    pub ciphersuite: u16,
    /// Each account's selected KeyPackages matching `ciphersuite`, best first,
    /// accounts in input order.
    pub key_packages: Vec<KeyPackage>,
    pub stats: MemberKeyPackageResolutionStats,
    /// One result per canonical account, in first-input order.
    pub member_outcomes: Vec<MemberResolutionOutcome>,
}

pub(super) fn listed_relays_to_read(endpoints: &[TransportEndpoint]) -> &[TransportEndpoint] {
    &endpoints[..endpoints.len().min(LISTED_RELAY_LIMIT)]
}

impl<R: DirectoryResources + DirectoryObserver> Directory<R> {
    /// Resolve fresh packages against the operation's admission requirements.
    /// Partial resolution keeps eligible accounts and reports recipient-local
    /// failures, including when no account is eligible. Invalid requests and
    /// resource, storage or internal failures still fail the whole operation.
    /// Atomic resolution returns the first unresolved account's error instead.
    pub async fn resolve_compatible_member_key_packages(
        &self,
        member_refs: Vec<String>,
        requirements: &cgka_engine::key_package::KeyPackageRequirements,
        purpose: MemberResolutionPurpose,
        policy: MemberResolutionPolicy,
    ) -> Result<ResolvedMemberKeyPackages, DirectoryError> {
        self.resolve_members_with_policy(member_refs, purpose, Some(requirements), policy)
            .await
    }

    /// Resolve founding group invitees across `preferred_ciphersuites`
    /// (`foundation/key-packages.md#selection-and-lifecycle` step 3) in one
    /// set lookup and select the highest-preference suite covering every
    /// selected logical device across all resolved accounts.
    pub async fn resolve_founding_member_key_packages(
        &self,
        member_refs: Vec<String>,
        requirements: &KeyPackageRequirements,
        preferred_ciphersuites: &[u16],
        purpose: MemberResolutionPurpose,
        policy: MemberResolutionPolicy,
    ) -> Result<ResolvedFoundingMemberKeyPackages, DirectoryError> {
        let mut preferred = Vec::with_capacity(preferred_ciphersuites.len().max(1));
        for &suite_id in preferred_ciphersuites {
            if !preferred.contains(&suite_id) {
                preferred.push(suite_id);
            }
        }
        if preferred.is_empty() {
            preferred.push(u16::from(requirements.ciphersuite()));
        }
        if member_refs.is_empty() {
            return Ok(ResolvedFoundingMemberKeyPackages {
                ciphersuite: preferred[0],
                key_packages: Vec::new(),
                stats: MemberKeyPackageResolutionStats::default(),
                member_outcomes: Vec::new(),
            });
        }
        if preferred.len() == 1
            && preferred[0] == u16::from(requirements.ciphersuite())
            && !needs_coherent_proof_selection(requirements)
        {
            let resolved = self
                .resolve_compatible_member_key_packages(member_refs, requirements, purpose, policy)
                .await?;
            return Ok(ResolvedFoundingMemberKeyPackages {
                ciphersuite: preferred[0],
                key_packages: resolved.key_packages,
                stats: resolved.stats,
                member_outcomes: resolved.member_outcomes,
            });
        }

        self.with_member_resolution(policy, |budget| {
            self.resolve_founding_member_key_packages_inner(
                &member_refs,
                purpose,
                requirements,
                &preferred,
                budget,
            )
        })
        .await
    }

    /// Prewarm group composition without reserving or consuming any package.
    /// Success reports relay/metadata readiness only; final Create/Invite
    /// re-fetches packages and enforces the engine's membership policy.
    ///
    /// The roster must also resolve a safe Marmot inbox route for every member;
    /// missing routes return [`DirectoryError::MissingMemberInboxRoute`]. Successfully
    /// discovered routes remain cached even when another member fails readiness.
    /// A malformed current slot publication suppresses older packages here too;
    /// return an error rather than report readiness from superseded material.
    /// Every call fetches packages for a fresh readiness signal; hosts should
    /// debounce composition changes. A later prewarm reuses the discovered
    /// routes. Create and invite take them only as hints: they still discover
    /// routes and fetch KeyPackages again, because routes may have moved and
    /// prewarmed material may have been consumed in the meantime.
    pub async fn prewarm_group_member_key_packages(
        &self,
        member_refs: &[&str],
    ) -> Result<MemberKeyPackagePrewarmSummary, DirectoryError> {
        let member_refs = member_refs
            .iter()
            .map(|member_ref| (*member_ref).to_owned())
            .collect::<Vec<_>>();
        self.resolve_member_key_packages_for_purpose(
            member_refs,
            MemberResolutionPurpose::Prewarm,
            None,
        )
        .await
        .map(|resolved| resolved.stats.into())
    }

    pub(crate) async fn resolve_member_key_packages_for_purpose(
        &self,
        member_refs: Vec<String>,
        purpose: MemberResolutionPurpose,
        requirements: Option<&cgka_engine::key_package::KeyPackageRequirements>,
    ) -> Result<ResolvedMemberKeyPackages, DirectoryError> {
        self.resolve_members_with_policy(
            member_refs,
            purpose,
            requirements,
            MemberResolutionPolicy::Atomic,
        )
        .await
    }

    async fn resolve_members_with_policy(
        &self,
        member_refs: Vec<String>,
        purpose: MemberResolutionPurpose,
        requirements: Option<&cgka_engine::key_package::KeyPackageRequirements>,
        policy: MemberResolutionPolicy,
    ) -> Result<ResolvedMemberKeyPackages, DirectoryError> {
        self.with_member_resolution(policy, |budget| {
            self.resolve_member_key_packages_inner(&member_refs, purpose, requirements, budget)
        })
        .await
    }

    async fn with_member_resolution<T, F>(
        &self,
        policy: MemberResolutionPolicy,
        lookup: impl FnOnce(MemberResolutionBudget) -> F,
    ) -> Result<T, DirectoryError>
    where
        F: Future<Output = Result<T, DirectoryError>>,
    {
        let observation =
            self.resources
                .begin(ObservedFamily::KeyPackage, "lookup", ObservedUnit::Action);
        let budget = MemberResolutionBudget::new(tokio::time::Instant::now(), policy);
        let result = self.relay_plane.with_member_lookup(lookup(budget)).await;
        if let Some(observation) = observation {
            observation.finish(match &result {
                Ok(_) => "usable",
                Err(DirectoryError::MissingKeyPackage { .. }) => "absent",
                Err(DirectoryError::InvalidKeyPackageEvent(_)) => "invalid",
                Err(_) => "unavailable",
            });
        }
        result
    }

    fn directory_lookup_observation(&self) -> Option<R::Observation> {
        self.resources
            .begin(
                ObservedFamily::Directory,
                "key_package",
                ObservedUnit::Attempt,
            )
            .map(DirectoryObservation::counts_only)
    }

    /// Both network stages share `budget.deadline`. A member whose lookup had not
    /// finished when it passed reports `DirectoryLookupIncomplete`; members
    /// already decided keep their outcome. Under Partial, each step that
    /// waits for the whole set also stops at its cut-off, and the members it
    /// had not cleared report `DirectoryLookupIncomplete`.
    async fn resolve_member_key_packages_inner(
        &self,
        member_refs: &[String],
        purpose: MemberResolutionPurpose,
        requirements: Option<&cgka_engine::key_package::KeyPackageRequirements>,
        budget: MemberResolutionBudget,
    ) -> Result<ResolvedMemberKeyPackages, DirectoryError> {
        let directory_observation = self.directory_lookup_observation();
        let (mut targets, relay_list_unresolved) =
            self.prepare_member_targets(member_refs, purpose)?;
        let (lookup_outcomes, relay_lists_unfinished) = self
            .resolve_network_key_packages(
                &mut targets,
                &relay_list_unresolved,
                LookupMode::Standard { requirements },
                purpose,
                budget,
            )
            .await?;
        let mut outcomes: Vec<Option<Result<MemberSelection, DirectoryError>>> = lookup_outcomes
            .into_iter()
            .map(|entry| entry.map(|result| result.map(LookupSelection::into_standard)))
            .collect();

        for (index, (target, outcome)) in targets.iter().zip(&mut outcomes).enumerate() {
            if let Some(Ok(selected)) = outcome
                && let Err(error) =
                    self.validate_selection(&mut selected.packages, |package| package)
            {
                *outcome = Some(Err(error));
            }
            if purpose != MemberResolutionPurpose::Prewarm {
                self.project_selection(target, outcome, index, relay_lists_unfinished.as_ref())?;
            }
        }

        record_directory_resolution_samples(directory_observation.as_ref(), &outcomes);
        for (target, outcome) in targets.iter().zip(&mut outcomes) {
            let Some(result) = outcome.take() else {
                continue;
            };
            let result = downgrade_unconfirmed_incompatibility(target, result);
            *outcome = Some(result.and_then(|selected| {
                if selected.packages.is_empty() {
                    return Err(DirectoryError::MissingKeyPackage {
                        account: target.account_id_hex.clone(),
                        reason: MissingKeyPackageReason::NotFound,
                    });
                }
                self.verify_target_safe_inbox_route(target)?;
                Ok(selected)
            }));
        }
        if purpose == MemberResolutionPurpose::Prewarm {
            self.update_prewarm_cache_from_outcomes(&targets, &outcomes);
        }

        finalize_resolved_outcomes(targets, outcomes, member_refs.len(), budget.policy)
    }

    async fn resolve_founding_member_key_packages_inner(
        &self,
        member_refs: &[String],
        purpose: MemberResolutionPurpose,
        requirements: &KeyPackageRequirements,
        preferred: &[u16],
        budget: MemberResolutionBudget,
    ) -> Result<ResolvedFoundingMemberKeyPackages, DirectoryError> {
        let directory_observation = self.directory_lookup_observation();
        let (mut targets, relay_list_unresolved) =
            self.prepare_member_targets(member_refs, purpose)?;
        let (mut lookup_outcomes, relay_lists_unfinished) = self
            .resolve_network_key_packages(
                &mut targets,
                &relay_list_unresolved,
                LookupMode::Founding {
                    requirements,
                    allowed_ciphersuites: preferred,
                },
                purpose,
                budget,
            )
            .await?;

        for (target, outcome) in targets.iter().zip(&mut lookup_outcomes) {
            let Some(result) = outcome.take() else {
                continue;
            };
            let result = downgrade_unconfirmed_incompatibility(target, result);
            *outcome = Some(result.and_then(|mut selection| {
                let LookupPayload::Founding(ref mut candidates) = selection.payload else {
                    unreachable!("founding lookup always returns founding candidates");
                };
                self.validate_selection(candidates, |candidate| &candidate.fetched)?;
                if candidates.is_empty() {
                    return Err(DirectoryError::MissingKeyPackage {
                        account: target.account_id_hex.clone(),
                        reason: MissingKeyPackageReason::NotFound,
                    });
                }
                if purpose != MemberResolutionPurpose::Prewarm {
                    // Open cache handles after the network waits. The projection
                    // fence also removes invalidated devices from the result.
                    self.filter_allowed_founding_candidates(&target.account_id_hex, candidates)?;
                    if candidates.is_empty() {
                        return Err(DirectoryError::DirectoryLookupIncomplete(
                            target.account_id_hex.clone(),
                        ));
                    }
                }
                self.verify_target_safe_inbox_route(target)?;
                Ok(selection)
            }));
        }

        let require_coherent_proof = needs_coherent_proof_selection(requirements);
        let (selected_ciphersuite, selected_proof) = {
            let surviving: Vec<&[FoundingCandidate]> = lookup_outcomes
                .iter()
                .filter_map(|outcome| match outcome {
                    Some(Ok(LookupSelection {
                        payload: LookupPayload::Founding(candidates),
                        ..
                    })) if !candidates.is_empty() => Some(candidates.as_slice()),
                    _ => None,
                })
                .collect();
            choose_founding_suite_and_proof(preferred, &surviving, require_coherent_proof)
        };

        let mut outcomes: Vec<Option<Result<MemberSelection, DirectoryError>>> = lookup_outcomes
            .into_iter()
            .zip(targets.iter())
            .map(|(entry, target)| {
                entry.map(|result| {
                    result.and_then(|selection| {
                        let LookupPayload::Founding(candidates) = selection.payload else {
                            unreachable!("founding lookup always returns founding candidates");
                        };
                        let packages = select_packages_for_chosen_suite_and_proof(
                            candidates,
                            selected_ciphersuite,
                            selected_proof,
                        );
                        if packages.is_empty() {
                            return downgrade_unconfirmed_incompatibility(
                                target,
                                Err(DirectoryError::KeyPackageRequirements(
                                    cgka_traits::error::EngineError::Other(
                                        "KeyPackage does not match target group profile or ciphersuite"
                                            .into(),
                                    ),
                                )),
                            );
                        }
                        Ok(MemberSelection {
                            packages,
                            coverage: selection.coverage,
                        })
                    })
                })
            })
            .collect();

        if purpose != MemberResolutionPurpose::Prewarm {
            for (index, (target, outcome)) in targets.iter().zip(&mut outcomes).enumerate() {
                self.project_selection(target, outcome, index, relay_lists_unfinished.as_ref())?;
            }
        }

        record_directory_resolution_samples(directory_observation.as_ref(), &outcomes);
        if purpose == MemberResolutionPurpose::Prewarm {
            self.update_prewarm_cache_from_outcomes(&targets, &outcomes);
        }

        let resolved =
            finalize_resolved_outcomes(targets, outcomes, member_refs.len(), budget.policy)?;
        Ok(ResolvedFoundingMemberKeyPackages {
            ciphersuite: selected_ciphersuite,
            key_packages: resolved.key_packages,
            stats: resolved.stats,
            member_outcomes: resolved.member_outcomes,
        })
    }

    fn prepare_member_targets(
        &self,
        member_refs: &[String],
        purpose: MemberResolutionPurpose,
    ) -> Result<(Vec<MemberTarget>, Vec<usize>), DirectoryError> {
        let mut seen = HashSet::new();
        let mut targets = Vec::new();
        let local_accounts = if member_refs.is_empty() {
            HashMap::new()
        } else {
            self.resources
                .local_accounts()?
                .into_iter()
                .map(|account| (account.label, account.account_id_hex))
                .collect::<HashMap<_, _>>()
        };
        for member_ref in member_refs {
            let account_id_hex = match local_accounts.get(member_ref) {
                Some(account_id_hex) => account_id_hex.clone(),
                None => PublicKey::parse(member_ref)
                    .map_err(|_| DirectoryError::InvalidPublicKey)?
                    .to_hex(),
            };
            if !seen.insert(account_id_hex.clone()) {
                continue;
            }
            let relay_lists = self
                .directory_entry(&account_id_hex)?
                .map(|entry| entry.relay_lists)
                .unwrap_or_else(AccountRelayListStatus::empty);
            targets.push(MemberTarget {
                account_id_hex,
                relay_lists: relay_lists.clone(),
                cached_relay_lists: relay_lists,
                relay_records: Vec::new(),
                completed_relay_records: Vec::new(),
                tied_relays: Vec::new(),
                indexer_supplemented_write_relays: false,
                relay_list_coverage: RelayListCoverage::Unconfirmed,
            });
        }

        // Even a valid, unexpired cached package may have been consumed on
        // another device. Every purpose, including composition prewarm, must
        // fetch current relay publications. A commit takes prewarmed routes
        // only as hints and still discovers; only prewarm skips discovery.
        let mut reused_prewarmed_routes = HashSet::new();
        for (index, target) in targets.iter_mut().enumerate() {
            // Recovery deliberately refreshes routes as well as packages.
            if purpose == MemberResolutionPurpose::CommitFresh {
                continue;
            }
            let prefetched = self
                .state
                .member_key_package_prewarm_cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .get(&target.account_id_hex);
            if let Some(relay_lists) = prefetched {
                target.relay_lists =
                    merge_relay_list_status(target.relay_lists.clone(), relay_lists);
                target.cached_relay_lists = target.relay_lists.clone();
                if !target.relay_lists.nip65.relays.is_empty()
                    && self.has_safe_inbox(target, "member prewarm inbox readiness")
                    && purpose == MemberResolutionPurpose::Prewarm
                {
                    reused_prewarmed_routes.insert(index);
                }
            }
        }

        // Durable projections have unknown observation age and need a bounded
        // refresh. Process-local prewarm entries have an enforced TTL and were
        // already resolved through the outbox path during composition.
        let relay_list_unresolved = (0..targets.len())
            .filter(|index| !reused_prewarmed_routes.contains(index))
            .collect::<Vec<_>>();
        Ok((targets, relay_list_unresolved))
    }

    async fn resolve_network_key_packages(
        &self,
        targets: &mut [MemberTarget],
        relay_list_unresolved: &[usize],
        mode: LookupMode<'_>,
        purpose: MemberResolutionPurpose,
        budget: MemberResolutionBudget,
    ) -> Result<
        (
            Vec<Option<Result<LookupSelection, DirectoryError>>>,
            Option<HashSet<usize>>,
        ),
        DirectoryError,
    > {
        let MemberResolutionBudget {
            deadline, cut_offs, ..
        } = budget;
        let mut outcomes: Vec<Option<Result<LookupSelection, DirectoryError>>> =
            (0..targets.len()).map(|_| None).collect();
        let (relay_lists_unfinished, finished) = match tokio::time::timeout_at(
            deadline,
            self.resolve_missing_relay_lists(targets, relay_list_unresolved, cut_offs),
        )
        .await
        {
            Ok(resolution) => {
                let RelayListResolution { errors, unfinished } = resolution?;
                for (index, error) in errors {
                    outcomes[index] = Some(Err(error));
                }
                let key_package_unresolved = (0..targets.len())
                    .filter(|index| outcomes[*index].is_none())
                    .collect::<Vec<_>>();
                let finished = match tokio::time::timeout_at(
                    deadline,
                    self.resolve_missing_key_packages(
                        targets,
                        &key_package_unresolved,
                        &mut outcomes,
                        purpose,
                        mode,
                        cut_offs.map(|cut_offs| cut_offs.key_package_batches),
                    ),
                )
                .await
                {
                    Ok(result) => {
                        result?;
                        true
                    }
                    Err(_) => false,
                };
                (Some(unfinished), finished)
            }
            Err(_) => (None, false),
        };
        if !finished {
            for (target, outcome) in targets.iter().zip(&mut outcomes) {
                outcome.get_or_insert_with(|| {
                    Err(DirectoryError::DirectoryLookupIncomplete(
                        target.account_id_hex.clone(),
                    ))
                });
            }
        }
        Ok((outcomes, relay_lists_unfinished))
    }

    fn project_selection(
        &self,
        target: &MemberTarget,
        outcome: &mut Option<Result<MemberSelection, DirectoryError>>,
        index: usize,
        relay_lists_unfinished: Option<&HashSet<usize>>,
    ) -> Result<(), DirectoryError> {
        if let Some(Ok(selected)) = outcome
            && !selected.packages.is_empty()
        {
            // Open cache handles after the network waits. The projection
            // fence also removes invalidated devices from the result.
            match self.project_member_key_packages(
                &target.account_id_hex,
                &target.relay_lists,
                &mut selected.packages,
            ) {
                Ok(()) => {
                    if selected.packages.is_empty() {
                        *outcome = Some(Err(DirectoryError::DirectoryLookupIncomplete(
                            target.account_id_hex.clone(),
                        )));
                    }
                    return Ok(());
                }
                Err(error) => *outcome = Some(Err(error)),
            }
        }

        // A cancelled relay-list stage can hold a discovery-only snapshot.
        if relay_lists_unfinished.is_none_or(|unfinished| unfinished.contains(&index)) {
            return Ok(());
        }
        if !target.relay_lists.nip65.relays.is_empty()
            || !target.relay_lists.inbox.relays.is_empty()
            || target.relay_lists.nip65.created_at > 0
            || target.relay_lists.inbox.created_at > 0
        {
            self.remember_directory_relay_lists(&target.account_id_hex, &target.relay_lists)?;
        }
        Ok(())
    }

    /// Whether `target`'s inbox list names a relay safe to deliver to.
    fn has_safe_inbox(&self, target: &MemberTarget, context: &str) -> bool {
        !self
            .safe_discovered_relays(&target.relay_lists.inbox.relays, context)
            .is_empty()
    }

    fn verify_target_safe_inbox_route(&self, target: &MemberTarget) -> Result<(), DirectoryError> {
        let safe_inbox = self.safe_discovered_relays(
            &target.relay_lists.inbox.relays,
            "member invite inbox readiness",
        );
        if safe_inbox.is_empty() {
            return Err(DirectoryError::MissingMemberInboxRoute(
                target.account_id_hex.clone(),
            ));
        }
        self.relay_plane
            .sanitize_relay_endpoints(safe_inbox, "member invite inbox admission")
            .map(|_| ())
            .map_err(|_| DirectoryError::DirectoryLookupIncomplete(target.account_id_hex.clone()))
    }

    fn update_prewarm_cache_from_outcomes(
        &self,
        targets: &[MemberTarget],
        outcomes: &[Option<Result<MemberSelection, DirectoryError>>],
    ) {
        let mut cache = self
            .state
            .member_key_package_prewarm_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (index, target) in targets.iter().enumerate() {
            // Only completed discovery renews the route deadline.
            // A usable package can arrive after an incomplete metadata
            // hop retained an older durable inbox/outbox projection.
            if target.relay_list_coverage == RelayListCoverage::Confirmed
                && matches!(outcomes[index], Some(Ok(_)))
            {
                cache.insert(target.account_id_hex.clone(), target.relay_lists.clone());
            }
        }
    }

    /// A member's listed KeyPackage routes, or `defaults` when the list names
    /// none, then any tied relays.
    fn member_key_package_routes(
        &self,
        target: &MemberTarget,
        defaults: &[TransportEndpoint],
    ) -> Vec<TransportEndpoint> {
        let context = "member KeyPackage batch fetch";
        let safe = |relays: &[String]| self.safe_discovered_relays(relays, context);
        let mut primary = safe(&target.relay_lists.nip65.relays);
        if primary.is_empty() {
            primary = defaults.to_vec();
        } else if target.indexer_supplemented_write_relays {
            primary.extend(defaults.iter().cloned());
        }
        // A list can name one relay twice, spelled the same or with an
        // optional root slash, and a tied list can repeat the listed relays.
        // Each relay is read once and counts once toward the limit.
        let mut named = BTreeSet::new();
        primary
            .into_iter()
            .chain(safe(&target.tied_relays))
            .filter(|endpoint| {
                RelayUrl::parse(endpoint.as_str()).is_ok_and(|relay| named.insert(relay))
            })
            .collect()
    }

    /// Journals what a read returned for an account, then fences selection
    /// with every replacement and deletion the journal now knows, including
    /// evidence other lookups recorded while this one was on the network.
    async fn key_package_journal_fence(
        &self,
        account_id_hex: &str,
        records: &[transport_nostr::DirectoryRelayEventRecord],
    ) -> Result<KeyPackageJournalFence, DirectoryError> {
        Ok(KeyPackageJournalFence::new(
            self.journal_and_read_key_package_evidence(account_id_hex, records)
                .await?,
        ))
    }

    /// Recheck lifetime after the other members' network waits. Keep valid
    /// devices in selection order even if some of their peers expired.
    fn validate_selection<T>(
        &self,
        packages: &mut Vec<T>,
        fetched: impl Fn(&T) -> &FetchedKeyPackage,
    ) -> Result<(), DirectoryError> {
        let mut first_error = None;
        packages.retain(|entry| {
            let fetched = fetched(entry);
            match self.check_member_package(&fetched.account_id_hex, &fetched.key_package) {
                Ok(()) => true,
                Err(error) => {
                    first_error.get_or_insert(error);
                    false
                }
            }
        });
        match first_error {
            Some(error) if packages.is_empty() => Err(error),
            _ => Ok(()),
        }
    }

    fn check_member_package(
        &self,
        account_id_hex: &str,
        key_package: &KeyPackage,
    ) -> Result<(), DirectoryError> {
        let observation =
            self.resources
                .begin(ObservedFamily::KeyPackage, "lookup", ObservedUnit::Attempt);
        let (result, outcome) = validate_current_package(account_id_hex, key_package);
        if let Some(observation) = observation {
            observation.count(outcome, ObservedUnit::Attempt, 1);
            observation.discard();
        }
        result
    }

    /// Read `endpoints` in one bounded directory request of up to
    /// [`LISTED_RELAY_LIMIT`] relays so every asked relay shares one settling
    /// deadline and optional `cut_off`. The read is complete only when every
    /// relay in `endpoints` was asked and completed.
    pub(crate) async fn fetch_listed_relays(
        &self,
        read: ListedRelayRead,
        endpoints: Vec<TransportEndpoint>,
        queries: Vec<DirectoryEventQuery>,
        cut_off: Option<tokio::time::Instant>,
    ) -> Result<DirectoryFetchOutcome, String> {
        let asked = listed_relays_to_read(&endpoints);
        let mut outcome = self
            .relay_plane
            .fetch_listed_directory_events(asked.to_vec(), queries, read.into(), cut_off)
            .await?;
        if asked.len() < endpoints.len() {
            outcome.complete = false;
        }
        Ok(outcome)
    }

    /// Run one metadata hop with identical batching, partial-record retention,
    /// and bounded per-author fallback on both discovery and advertised relays.
    /// Completion belongs to this hop only; callers reconcile hops separately.
    /// Each member's result is kept as it arrives, and at `cut_off` the hop
    /// stops waiting for the rest.
    async fn resolve_relay_list_hop(
        &self,
        targets: &mut [MemberTarget],
        groups: Vec<(Vec<TransportEndpoint>, Vec<usize>, ListedRelayRead)>,
        cut_off: Option<tokio::time::Instant>,
        write_only: &HashSet<usize>,
    ) -> Result<HopProgress, DirectoryError> {
        let directory = self.clone();
        resolve_relay_list_hop_with(
            || self.directory_freshness(),
            targets,
            groups,
            cut_off,
            write_only,
            move |read, endpoints, queries| {
                let directory = directory.clone();
                async move {
                    directory
                        .fetch_listed_relays(read, endpoints, queries, cut_off)
                        .await
                }
            },
        )
        .await
    }

    /// Read `members`' relay lists on the deployment's discovery indexers,
    /// less the directory relays the first hop read. A member whose lists
    /// they change is no longer confirmed: its lists came from beyond the
    /// sources that confirm them.
    async fn supplement_relay_lists_from_indexers(
        &self,
        targets: &mut [MemberTarget],
        members: Vec<usize>,
        first_hop_relays: &BTreeSet<RelayUrl>,
        cut_off: Option<tokio::time::Instant>,
    ) {
        if members.is_empty() {
            return;
        }
        let mut named = BTreeSet::new();
        let indexers = self
            .relay_plane
            .retain_safe_discovered_endpoints(
                self.config.discovery_indexers.clone(),
                "member relay list indexer discovery",
            )
            .into_iter()
            .filter(|endpoint| {
                RelayUrl::parse(endpoint.as_str())
                    .is_ok_and(|relay| !first_hop_relays.contains(&relay) && named.insert(relay))
            })
            .collect::<Vec<_>>();
        let Ok(indexers) = self
            .relay_plane
            .sanitize_relay_endpoints(indexers, "member relay list indexer admission")
        else {
            return;
        };
        if indexers.is_empty() {
            return;
        }
        let before = members
            .iter()
            .map(|index| {
                let lists = &targets[*index].relay_lists;
                let had_no_safe_write_relays = self
                    .safe_discovered_relays(
                        &lists.nip65.relays,
                        "member KeyPackage relay discovery",
                    )
                    .is_empty();
                (
                    lists.nip65.clone(),
                    lists.inbox.clone(),
                    had_no_safe_write_relays,
                )
            })
            .collect::<Vec<_>>();
        // Members who already have a usable inbox only need NIP-65 write
        // relays from the indexers: a partial or stalled indexer read must
        // never replace a known-safe inbox list (mdk#4921).
        let write_only = members
            .iter()
            .copied()
            .filter(|&index| self.has_safe_inbox(&targets[index], "member invite inbox discovery"))
            .collect::<HashSet<_>>();
        let read = self
            .resolve_relay_list_hop(
                targets,
                vec![(indexers, members.clone(), ListedRelayRead::Complete)],
                cut_off,
                &write_only,
            )
            .await;
        if read.is_err() {
            return;
        }
        for (index, (nip65, inbox, had_no_safe_write_relays)) in members.into_iter().zip(before) {
            let has_safe_write_relays = !self
                .safe_discovered_relays(
                    &targets[index].relay_lists.nip65.relays,
                    "member KeyPackage relay discovery",
                )
                .is_empty();
            if had_no_safe_write_relays && has_safe_write_relays {
                targets[index].indexer_supplemented_write_relays = true;
            }
            let lists = &targets[index].relay_lists;
            if targets[index].relay_list_coverage == RelayListCoverage::Confirmed
                && (lists.nip65 != nip65 || lists.inbox != inbox)
            {
                targets[index].relay_list_coverage = RelayListCoverage::Unconfirmed;
            }
        }
    }

    async fn resolve_missing_relay_lists(
        &self,
        targets: &mut [MemberTarget],
        unresolved: &[usize],
        cut_offs: Option<PartialCutOffs>,
    ) -> Result<RelayListResolution, DirectoryError> {
        let needs_discovery = unresolved.to_vec();
        if needs_discovery.is_empty() {
            return Ok(RelayListResolution::default());
        }
        let endpoints = self.directory_source_relays(&[]);
        if endpoints.is_empty() {
            return Ok(RelayListResolution::default());
        }
        // Configured directory relays keep the ordinary 16-endpoint route cap;
        // only published relay lists use the 32-endpoint listed-read limit.
        let endpoints = self
            .relay_plane
            .sanitize_relay_endpoints(endpoints, "member relay list discovery")
            .map_err(DirectoryError::RelayDirectory)?;
        let first_hop = self
            .resolve_relay_list_hop(
                targets,
                vec![(
                    endpoints.clone(),
                    needs_discovery.clone(),
                    ListedRelayRead::Settling,
                )],
                cut_offs.map(|cut_offs| cut_offs.first_hop),
                &HashSet::new(),
            )
            .await?;
        let completed_discovery = first_hop.completed;
        // Only Partial resolution has cut-offs, so only it leaves members
        // unfinished. They go no further.
        let mut unfinished = needs_discovery
            .iter()
            .copied()
            .filter(|index| !first_hop.cleared.contains(index))
            .collect::<HashSet<_>>();
        let incomplete_discovery = needs_discovery
            .iter()
            .copied()
            .filter(|index| !completed_discovery.contains(index))
            .collect::<HashSet<_>>();

        // Relays are compared as relays here: a list may spell one with an
        // optional root slash the read's routes lack, or name it twice.
        let first_hop_relays = endpoint_identities(&endpoints);
        // The safe outboxes a relay list names, each once, less the directory
        // relays a complete first hop already read.
        let outboxes = |index: usize, relays: &[String]| {
            let mut named = BTreeSet::new();
            let mut outboxes = self
                .safe_discovered_relays(relays, "member inbox outbox discovery")
                .into_iter()
                .filter(|endpoint| {
                    RelayUrl::parse(endpoint.as_str()).is_ok_and(|relay| {
                        (!completed_discovery.contains(&index)
                            || !first_hop_relays.contains(&relay))
                            && named.insert(relay)
                    })
                })
                .collect::<Vec<_>>();
            sort_shared_route(&mut outboxes);
            outboxes
        };
        // Group the same safe outbox sets before querying. This remains pure:
        // only commit-purpose resolution persists the observed metadata.
        let mut by_outboxes = BTreeMap::<Vec<TransportEndpoint>, Vec<usize>>::new();
        for index in needs_discovery.iter().copied() {
            if unfinished.contains(&index) {
                continue;
            }
            let outbox_endpoints = outboxes(index, &targets[index].relay_lists.nip65.relays);
            if !outbox_endpoints.is_empty() {
                by_outboxes.entry(outbox_endpoints).or_default().push(index);
            }
        }
        let read_outboxes = by_outboxes
            .iter()
            .flat_map(|(read, indices)| {
                let read = endpoint_identities(read);
                indices.iter().map(move |index| (*index, read.clone()))
            })
            .collect::<HashMap<_, _>>();
        let mut outbox_groups = Vec::with_capacity(by_outboxes.len());
        for (mut endpoints, indices) in by_outboxes {
            // Every member here asked each directory relay in the first hop.
            // Asking one again repeats a read it answered or stalled on: a
            // stall would hold the hop to its read deadline with no other
            // relay to settle on, and a member whose discovery stalled stays
            // unconfirmed either way (mdk#1813). The groups keep their author
            // sets: a relay may truncate a merged batch.
            endpoints.retain(|endpoint| {
                !RelayUrl::parse(endpoint.as_str())
                    .is_ok_and(|relay| first_hop_relays.contains(&relay))
            });
            if endpoints.is_empty() {
                continue;
            }
            // Cached inboxes are hints. Only shorten a hop when this lookup
            // has already seen the usable inbox list for every member in it.
            let read = if indices.iter().all(|index| {
                let target = &targets[*index];
                let inbox = &target.relay_lists.inbox;
                completed_discovery.contains(index)
                    && target.completed_relay_records.iter().any(|record| {
                        record.event.kind == KIND_MARMOT_INBOX_RELAY_LIST
                            && record.event.created_at == inbox.created_at
                            && relay_list_state_from_event(&record.event)
                                .as_ref()
                                .is_some_and(|parsed| parsed.same_declarations(inbox))
                    })
                    && self.has_safe_inbox(target, "member inbox outbox discovery")
            }) {
                ListedRelayRead::Brief
            } else {
                ListedRelayRead::Settling
            };
            outbox_groups.push((endpoints, indices, read));
        }
        let attempted_outbox = outbox_groups
            .iter()
            .flat_map(|(_, indices, _)| indices)
            .copied()
            .collect::<HashSet<_>>();
        let outbox_hop = self
            .resolve_relay_list_hop(
                targets,
                outbox_groups,
                cut_offs.map(|cut_offs| cut_offs.outbox_hop),
                &HashSet::new(),
            )
            .await?;
        unfinished.extend(
            attempted_outbox
                .iter()
                .copied()
                .filter(|index| !outbox_hop.cleared.contains(index)),
        );
        let completed_outbox = outbox_hop.completed;
        // A list counts only when a completed reply in this lookup served it,
        // so a lookup no reply gave a list confirms none. Lists published in
        // the same second tie: the remembered list keeps its routes and the
        // cache cannot tell which tied list is current, so every tied list's
        // outboxes are read too but a tie decides nothing.
        let freshness = self.directory_freshness();
        for &index in &needs_discovery {
            let target = &mut targets[index];
            let listed_at = target.relay_lists.nip65.created_at;
            let listed = relay_identities(&target.relay_lists.nip65.relays);
            let account = target.account_id_hex.as_str();
            let same_second = |records: &[transport_nostr::DirectoryRelayEventRecord]| {
                records
                    .iter()
                    .filter(|record| {
                        record.event.pubkey == account
                            && record.event.kind == KIND_NIP65_RELAY_LIST
                            && freshness.accepts(record)
                    })
                    .filter_map(|record| relay_list_state_from_event(&record.event))
                    .filter(|state| state.created_at == listed_at)
                    .map(|state| state.relays)
                    .collect::<Vec<_>>()
            };
            let served = same_second(&target.completed_relay_records)
                .iter()
                .any(|relays| relay_identities(relays) == listed);
            // A conflicting list with no write relays adds no routes, but it
            // is still a tie.
            let conflicting = same_second(&target.relay_records)
                .into_iter()
                .filter(|relays| relay_identities(relays) != listed)
                .collect::<Vec<_>>();
            let tied = !conflicting.is_empty();
            if tied {
                target.tied_relays = conflicting.into_iter().flatten().collect();
            }

            // A list found on an outbox can name another outbox after the
            // relay-list queries have already been sent.
            let unqueried_outbox = outboxes(index, &target.relay_lists.nip65.relays)
                .iter()
                .any(|outbox| {
                    !read_outboxes
                        .get(&index)
                        .zip(RelayUrl::parse(outbox.as_str()).ok())
                        .is_some_and(|(read, outbox)| read.contains(&outbox))
                });
            target.relay_list_coverage = if unqueried_outbox
                || incomplete_discovery.contains(&index)
                || (attempted_outbox.contains(&index) && !completed_outbox.contains(&index))
            {
                // An unread list could name a different KeyPackage relay. A
                // completed search of the known routes cannot prove absence.
                RelayListCoverage::Incomplete
            } else if served && !tied {
                RelayListCoverage::Confirmed
            } else {
                RelayListCoverage::Unconfirmed
            };
        }
        // The deployment's discovery indexers can hold relay lists the
        // directory relays and outboxes lack (mdk#4201). A member without a
        // safe inbox cannot be invited, and one without a write relay has its
        // KeyPackage sought only on the directory relays. Indexers only add
        // routes: a member they give a safe inbox is admitted, and a read
        // that fails or is cut off changes no verdict.
        let supplement = needs_discovery
            .iter()
            .copied()
            .filter(|index| {
                let target = &targets[*index];
                !unfinished.contains(index)
                    && (!self.has_safe_inbox(target, "member invite inbox discovery")
                        || self
                            .safe_discovered_relays(
                                &target.relay_lists.nip65.relays,
                                "member KeyPackage relay discovery",
                            )
                            .is_empty())
            })
            .collect::<Vec<_>>();
        self.supplement_relay_lists_from_indexers(
            targets,
            supplement,
            &first_hop_relays,
            cut_offs.map(|cut_offs| cut_offs.outbox_hop),
        )
        .await;
        let errors = needs_discovery
            .into_iter()
            .filter(|index| {
                if unfinished.contains(index) {
                    return true;
                }
                !self.has_safe_inbox(&targets[*index], "member invite inbox completion")
                    && (incomplete_discovery.contains(index)
                        || (attempted_outbox.contains(index) && !completed_outbox.contains(index)))
            })
            // The known list may be a stale cache or partial snapshot, so a
            // retry can still find usable relays; claim no verdict. Completed
            // lookups report MissingMemberInboxRoute.
            .map(|index| {
                let account = targets[index].account_id_hex.clone();
                (index, DirectoryError::DirectoryLookupIncomplete(account))
            })
            .collect();
        Ok(RelayListResolution { errors, unfinished })
    }

    async fn resolve_missing_key_packages(
        &self,
        targets: &[MemberTarget],
        unresolved: &[usize],
        outcomes: &mut [Option<Result<LookupSelection, DirectoryError>>],
        purpose: MemberResolutionPurpose,
        mode: LookupMode<'_>,
        batch_cut_off: Option<tokio::time::Instant>,
    ) -> Result<(), DirectoryError> {
        let defaults = self.directory_source_relays(&[]);
        let defaults = if defaults.is_empty() {
            defaults
        } else {
            self.relay_plane
                .sanitize_relay_endpoints(defaults, "member KeyPackage default discovery")
                .map_err(DirectoryError::RelayDirectory)?
        };
        let mut by_endpoints = BTreeMap::<Vec<TransportEndpoint>, Vec<usize>>::new();
        for index in unresolved.iter().copied() {
            let mut endpoints = self.member_key_package_routes(&targets[index], &defaults);
            sort_shared_route(&mut endpoints);
            if endpoints.is_empty() {
                outcomes[index] = Some(Err(DirectoryError::MissingRelayLists(vec![
                    crate::MissingRelayListKind::Nip65,
                ])));
            } else {
                by_endpoints.entry(endpoints).or_default().push(index);
            }
        }

        let request_specs = by_endpoints
            .into_iter()
            .flat_map(|(endpoints, indices)| {
                indices
                    .chunks(MEMBER_RESOLUTION_AUTHORS_PER_QUERY)
                    .map(|chunk| (endpoints.clone(), chunk.to_vec()))
                    .collect::<Vec<_>>()
            })
            .map(|(endpoints, indices)| {
                let authors = indices
                    .iter()
                    .map(|index| targets[*index].account_id_hex.clone())
                    .collect::<Vec<_>>();
                (indices, endpoints, key_package_queries(authors))
            })
            .collect::<Vec<_>>();
        let directory = self.clone();
        let requests = request_specs
            .into_iter()
            .map(move |(indices, endpoints, queries)| {
                let directory = directory.clone();
                started_before(batch_cut_off, async move {
                    let asked = endpoints.clone();
                    let result = directory
                        .fetch_listed_relays(
                            ListedRelayRead::Settling,
                            endpoints.clone(),
                            queries,
                            batch_cut_off,
                        )
                        .await
                        .map(|outcome| {
                            let coverage = MemberKeyPackageReadCoverage::of_read(
                                listed_relays_to_read(&asked),
                                &outcome,
                            );
                            (outcome.records, coverage)
                        })
                        .map_err(DirectoryError::RelayDirectory);
                    (indices, endpoints, result)
                })
            });
        // Record each outcome as it arrives: when the shared deadline cancels
        // this stage, members already decided keep their outcome. A batch
        // that would start after the cut-off does not start.
        let mut batches = stream::iter(requests)
            .buffer_unordered(MEMBER_RESOLUTION_RELAY_CONCURRENCY)
            .filter_map(future::ready);

        // Members whose batch read could not decide them, with its routes and
        // what it saw.
        let mut fallback_records = BTreeMap::new();
        while let Some((indices, endpoints, result)) =
            next_before(&mut batches, batch_cut_off).await
        {
            let (records, coverage) = result?;
            let needs_single_author =
                indices.len() > 1 && purpose != MemberResolutionPurpose::Prewarm;
            let mut records_by_author = BTreeMap::<_, Vec<_>>::new();
            for record in records {
                records_by_author
                    .entry(record.event.pubkey.clone())
                    .or_default()
                    .push(record);
            }
            // A bounded batch cannot prove per-member coverage. Commit all
            // its replacement and deletion evidence before any follow-up read.
            if needs_single_author {
                self.journal_key_package_reply(indices.iter().filter_map(|&index| {
                    let account_id = targets[index].account_id_hex.as_str();
                    records_by_author
                        .get(account_id)
                        .map(|records| (account_id, records.as_slice()))
                }))
                .await?;
                for index in indices {
                    let records = records_by_author
                        .remove(&targets[index].account_id_hex)
                        .unwrap_or_default();
                    fallback_records.insert(index, (endpoints.clone(), records));
                }
                continue;
            }
            for index in indices {
                let account_id = &targets[index].account_id_hex;
                let account_records = records_by_author.remove(account_id).unwrap_or_default();
                let fence = self
                    .key_package_journal_fence(account_id, &account_records)
                    .await?;
                let selected = match mode {
                    LookupMode::Standard { requirements } => select_fenced_key_packages(
                        account_id,
                        &account_records,
                        self.directory_freshness(),
                        requirements,
                        Some(fence.over(&account_records)),
                    )
                    .map(|selection| LookupPayload::Packages(selection.value)),
                    LookupMode::Founding {
                        requirements,
                        allowed_ciphersuites,
                    } => select_fenced_founding_candidates(
                        account_id,
                        &account_records,
                        self.directory_freshness(),
                        Some(requirements),
                        allowed_ciphersuites,
                        Some(fence.over(&account_records)),
                    )
                    .map(|selection| LookupPayload::Founding(selection.candidates)),
                };
                // Batch results prove no coverage; every absence or rejection
                // is decided by the per-member recovery below. A single-author
                // batch that selects is used as is (D12).
                match selected {
                    Ok(payload)
                        if !payload.is_empty()
                            && !key_package_read_page_full(account_id, &account_records) =>
                    {
                        outcomes[index] = Some(Ok(LookupSelection { payload, coverage }));
                    }
                    // A miss or full page needs recovery, even for prewarm.
                    // Keep the observed records so a refetch cannot erase them.
                    _ => {
                        fallback_records.insert(index, (endpoints.clone(), account_records));
                    }
                }
            }
        }

        drop(batches);
        // Every member asked for has an outcome or a fallback once its batch
        // answers, so a member with neither is in a batch the Partial cut-off
        // left unanswered.
        for &index in unresolved {
            if outcomes[index].is_none() && !fallback_records.contains_key(&index) {
                outcomes[index] = Some(Err(DirectoryError::DirectoryLookupIncomplete(
                    targets[index].account_id_hex.clone(),
                )));
            }
        }

        // The single-author read uses the routes the batch admitted.
        let fallback_specs = fallback_records
            .into_iter()
            .map(|(index, (endpoints, observed_records))| {
                let account = targets[index].account_id_hex.clone();
                (index, account, endpoints, observed_records)
            })
            .collect::<Vec<_>>();
        let directory = self.clone();
        let requirements = mode.requirements();
        let allowed_ciphersuites = mode.allowed_ciphersuites();
        let work =
            fallback_specs
                .into_iter()
                .map(move |(index, account, endpoints, observed_records)| {
                    let directory = directory.clone();
                    async move {
                        let queries = key_package_queries(vec![account.clone()]);
                        let result = async {
                            let fetched = directory
                                .fetch_listed_relays(
                                    ListedRelayRead::Settling,
                                    endpoints.clone(),
                                    queries,
                                    None,
                                )
                                .await
                                .map_err(DirectoryError::RelayDirectory)?;
                            let asked = listed_relays_to_read(&endpoints);
                            let coverage = MemberKeyPackageReadCoverage::of_read(asked, &fetched);
                            // The batch already journaled what it observed.
                            let fence = directory
                                .key_package_journal_fence(&account, &fetched.records)
                                .await?;
                            let mut records = directory
                                .recover_key_package_records(
                                    super::key_package_recovery::KeyPackageRecoveryRequest {
                                        account: &account,
                                        searched: asked,
                                        observed: fetched.records,
                                        // This lookup must not discard a valid
                                        // package the batch observed. Never
                                        // load a previously cached package here.
                                        hints: observed_records,
                                        primary_complete: fetched.complete,
                                        discovery: &directory.directory_source_relays(&[]),
                                        requirements,
                                        allowed_ciphersuites,
                                        fence: Some(&fence),
                                        cached_target: None,
                                        wanted: MAX_KEY_PACKAGES_PER_ACCOUNT,
                                    },
                                )
                                .await?;
                            // Recovery journaled everything it read. Reread the
                            // journal before admitting what it found.
                            let fence = directory.key_package_journal_fence(&account, &[]).await?;
                            let payload = match mode {
                                LookupMode::Standard { .. } => {
                                    LookupPayload::Packages(records.select(&account, Some(&fence))?)
                                }
                                LookupMode::Founding { .. } => LookupPayload::Founding(
                                    records.select_founding_candidates(&account, Some(&fence))?,
                                ),
                            };
                            Ok((payload, coverage))
                        }
                        .await;
                        (index, result)
                    }
                });
        let mut fallback_results =
            stream::iter(work).buffer_unordered(MEMBER_RESOLUTION_FALLBACK_CONCURRENCY);
        while let Some((index, result)) = fallback_results.next().await {
            // Decided as each member's result is stored, so a deadline that
            // cancels the remaining members cannot lose it.
            let absent = match &result {
                Err(DirectoryError::MissingKeyPackage { .. }) => true,
                Ok((payload, _)) => payload.is_empty(),
                Err(_) => false,
            };
            outcomes[index] = Some(
                if absent && targets[index].relay_list_coverage == RelayListCoverage::Incomplete {
                    Err(DirectoryError::DirectoryLookupIncomplete(
                        targets[index].account_id_hex.clone(),
                    ))
                } else {
                    result.map(|(payload, coverage)| LookupSelection { payload, coverage })
                },
            );
        }
        Ok(())
    }
}

/// Downgrade a profile or ciphersuite incompatibility verdict to an incomplete
/// lookup until the account's relay list has been confirmed.
fn downgrade_unconfirmed_incompatibility<T>(
    target: &MemberTarget,
    result: Result<T, DirectoryError>,
) -> Result<T, DirectoryError> {
    // An incompatibility verdict needs a confirmed relay list as well as
    // complete KeyPackage reads.
    match result {
        Err(DirectoryError::KeyPackageRequirements(error))
            if target.relay_list_coverage != RelayListCoverage::Confirmed
                && key_package_requirements_are_incompatible(&error) =>
        {
            Err(DirectoryError::DirectoryLookupIncomplete(
                target.account_id_hex.clone(),
            ))
        }
        other => other,
    }
}

fn record_directory_resolution_samples<O: DirectoryObservation, T>(
    directory_observation: Option<&O>,
    outcomes: &[Option<Result<T, DirectoryError>>],
) {
    let Some(observation) = directory_observation else {
        return;
    };
    for outcome in outcomes {
        let outcome = match outcome {
            Some(Ok(_)) => "success",
            Some(Err(DirectoryError::MissingKeyPackage { .. })) | None => "empty",
            Some(Err(_)) => "failure",
        };
        observation.directory_sample(outcome, "network", 1);
    }
}

fn finalize_resolved_outcomes(
    targets: Vec<MemberTarget>,
    outcomes: Vec<Option<Result<MemberSelection, DirectoryError>>>,
    requested_members: usize,
    policy: MemberResolutionPolicy,
) -> Result<ResolvedMemberKeyPackages, DirectoryError> {
    let unique_members = targets.len();
    let mut key_packages = Vec::with_capacity(unique_members);
    let mut member_outcomes = Vec::with_capacity(unique_members);
    let mut key_package_reads = MemberKeyPackageReadCoverage::default();
    for (target, outcome) in targets.into_iter().zip(outcomes) {
        let outcome = outcome.unwrap_or_else(|| {
            Err(DirectoryError::MissingKeyPackage {
                account: target.account_id_hex.clone(),
                reason: MissingKeyPackageReason::NotFound,
            })
        });
        let (status, selected_device_count) = match outcome {
            Ok(selected) => {
                let device_count = selected.packages.len() as u32;
                key_packages.extend(
                    selected
                        .packages
                        .into_iter()
                        .map(|fetched| fetched.key_package),
                );
                key_package_reads.add(selected.coverage);
                (MemberResolutionStatus::Selected, device_count)
            }
            Err(error) => {
                let status = match policy {
                    MemberResolutionPolicy::Atomic => return Err(error),
                    MemberResolutionPolicy::Partial => recipient_resolution_status(&error),
                };
                let Some(status) = status else {
                    return Err(error);
                };
                (status, 0)
            }
        };
        member_outcomes.push(MemberResolutionOutcome {
            account_id_hex: target.account_id_hex,
            status,
            selected_device_count,
        });
    }
    Ok(ResolvedMemberKeyPackages {
        key_packages,
        member_outcomes,
        stats: MemberKeyPackageResolutionStats {
            requested_members,
            unique_members,
            key_package_reads,
        },
    })
}

fn founding_account_device_targets(candidates: &[FoundingCandidate]) -> (BTreeSet<&str>, bool) {
    let has_fresh = candidates.iter().any(|candidate| candidate.fresh);
    let device_cap = if has_fresh {
        MAX_KEY_PACKAGES_PER_ACCOUNT
    } else {
        1
    };
    let mut selected_devices = BTreeSet::new();
    for candidate in candidates {
        if has_fresh && !candidate.fresh {
            continue;
        }
        selected_devices.insert(candidate.logical_device_key.as_str());
        if selected_devices.len() >= device_cap {
            break;
        }
    }
    (selected_devices, has_fresh)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FoundingProofPreference {
    Any,
    V3,
    V2,
}

fn needs_coherent_proof_selection(requirements: &KeyPackageRequirements) -> bool {
    requirements.protocol_profile() == ProtocolProfile::Current
        && !requirements
            .required_app_components()
            .contains(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID)
        && !requirements
            .required_app_components()
            .contains(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
}

fn candidate_matches_proof(candidate: &FoundingCandidate, proof: FoundingProofPreference) -> bool {
    match proof {
        FoundingProofPreference::Any => true,
        FoundingProofPreference::V3 => candidate.carries_v3,
        FoundingProofPreference::V2 => candidate.carries_v2,
    }
}

fn choose_founding_suite_and_proof(
    preferred_ciphersuites: &[u16],
    accounts: &[&[FoundingCandidate]],
    require_coherent_proof: bool,
) -> (u16, FoundingProofPreference) {
    let proof_order: &[FoundingProofPreference] = if require_coherent_proof {
        &[FoundingProofPreference::V3, FoundingProofPreference::V2]
    } else {
        &[FoundingProofPreference::Any]
    };
    if accounts.is_empty() {
        return (preferred_ciphersuites[0], proof_order[0]);
    }
    let account_targets: Vec<(BTreeSet<&str>, bool)> = accounts
        .iter()
        .map(|candidates| founding_account_device_targets(candidates))
        .collect();

    let covers = |candidates: &[FoundingCandidate],
                  devices: &BTreeSet<&str>,
                  suite,
                  proof,
                  fresh_only: bool| {
        devices.iter().all(|&device| {
            candidates.iter().any(|candidate| {
                candidate.ciphersuite == suite
                    && candidate_matches_proof(candidate, proof)
                    && candidate.logical_device_key == device
                    && (!fresh_only || candidate.fresh)
            })
        })
    };
    // Pass 1: highest-preference (ciphersuite, proof_set) covering EVERY selected
    // logical device with freshness parity (`!*has_fresh || candidate.fresh`) across all accounts.
    // Pass 2: highest-preference (ciphersuite, proof_set) covering EVERY selected
    // logical device across all accounts, allowing valid (stale) packages when an
    // account's fresh package was in another suite or proof set.
    for require_fresh in [true, false] {
        for &suite in preferred_ciphersuites {
            for &proof in proof_order {
                if accounts.iter().zip(&account_targets).all(
                    |(candidates, (devices, has_fresh))| {
                        covers(
                            candidates,
                            devices,
                            suite,
                            proof,
                            require_fresh && *has_fresh,
                        )
                    },
                ) {
                    return (suite, proof);
                }
            }
        }
    }

    // Fallback (no single (suite, proof) covers every selected logical device across all
    // surviving accounts): default toward `0x0001` so compliant classical peers
    // stay reachable while partial/atomic handlers surface incompatibility. When
    // coherent proof selection is active, pick the `(suite, proof)` covering the
    // largest coherent subset (ties broken by V3 > V2 and default-suite preference).
    if require_coherent_proof {
        let mut fallback_suites = Vec::with_capacity(preferred_ciphersuites.len());
        if preferred_ciphersuites.contains(&DEFAULT_CIPHERSUITE_ID) {
            fallback_suites.push(DEFAULT_CIPHERSUITE_ID);
        }
        for &suite_id in preferred_ciphersuites {
            if !fallback_suites.contains(&suite_id) {
                fallback_suites.push(suite_id);
            }
        }
        let mut best: Option<(usize, u16, FoundingProofPreference)> = None;
        for suite_id in fallback_suites {
            for &proof in proof_order {
                let covered_accounts = accounts
                    .iter()
                    .zip(&account_targets)
                    .filter(|(candidates, (devices, _))| {
                        !devices.is_empty() && covers(candidates, devices, suite_id, proof, false)
                    })
                    .count();
                if best.is_none_or(|(best_count, _, _)| covered_accounts > best_count) {
                    best = Some((covered_accounts, suite_id, proof));
                }
            }
        }
        if let Some((_, suite_id, proof)) = best {
            return (suite_id, proof);
        }
    }

    let fallback_suite = if preferred_ciphersuites.contains(&DEFAULT_CIPHERSUITE_ID) {
        DEFAULT_CIPHERSUITE_ID
    } else {
        preferred_ciphersuites[0]
    };
    (fallback_suite, proof_order[0])
}

#[cfg(test)]
fn choose_founding_ciphersuite(
    preferred_ciphersuites: &[u16],
    accounts: &[&[FoundingCandidate]],
) -> u16 {
    choose_founding_suite_and_proof(preferred_ciphersuites, accounts, false).0
}

#[cfg(test)]
fn select_packages_for_chosen_suite(
    candidates: Vec<FoundingCandidate>,
    selected_ciphersuite: u16,
) -> Vec<FetchedKeyPackage> {
    select_packages_for_chosen_suite_and_proof(
        candidates,
        selected_ciphersuite,
        FoundingProofPreference::Any,
    )
}

fn select_packages_for_chosen_suite_and_proof(
    candidates: Vec<FoundingCandidate>,
    selected_ciphersuite: u16,
    proof_pref: FoundingProofPreference,
) -> Vec<FetchedKeyPackage> {
    let target_devices: BTreeSet<String> = founding_account_device_targets(&candidates)
        .0
        .into_iter()
        .map(str::to_owned)
        .collect();
    if target_devices.is_empty() {
        return Vec::new();
    }
    let mut devices = BTreeSet::new();
    let mut selected = Vec::new();
    for candidate in candidates {
        if candidate.ciphersuite != selected_ciphersuite
            || !candidate_matches_proof(&candidate, proof_pref)
            || !target_devices.contains(candidate.logical_device_key.as_str())
        {
            continue;
        }
        if devices.insert(candidate.logical_device_key) {
            selected.push(candidate.fetched);
        }
    }
    if devices.len() < target_devices.len() {
        return Vec::new();
    }
    selected
}

/// The relays a list names, compared as relays: an optional trailing slash
/// does not make two lists differ.
fn relay_identities(relays: &[String]) -> BTreeSet<RelayUrl> {
    relays
        .iter()
        .filter_map(|relay| RelayUrl::parse(relay).ok())
        .collect()
}

fn relay_list_hop_queries(
    members: &[(usize, String)],
    write_only: &HashSet<usize>,
) -> Vec<DirectoryEventQuery> {
    [KIND_NIP65_RELAY_LIST, KIND_MARMOT_INBOX_RELAY_LIST]
        .into_iter()
        .filter_map(|kind| {
            let authors = members
                .iter()
                .filter(|(index, _)| kind == KIND_NIP65_RELAY_LIST || !write_only.contains(index))
                .map(|(_, account_id)| account_id.clone())
                .collect::<Vec<_>>();
            let limit = authors.len() * RELAY_LIST_EVENTS_PER_AUTHOR;
            (limit > 0).then(|| DirectoryEventQuery::new(kind, authors, limit))
        })
        .collect()
}

async fn resolve_relay_list_hop_with<F, Fut>(
    freshness: impl Fn() -> crate::published_records::DirectoryFreshness,
    targets: &mut [MemberTarget],
    groups: Vec<(Vec<TransportEndpoint>, Vec<usize>, ListedRelayRead)>,
    cut_off: Option<tokio::time::Instant>,
    write_only: &HashSet<usize>,
    fetch: F,
) -> Result<HopProgress, DirectoryError>
where
    F: Fn(ListedRelayRead, Vec<TransportEndpoint>, Vec<DirectoryEventQuery>) -> Fut + Clone,
    Fut: Future<Output = Result<DirectoryFetchOutcome, String>>,
{
    let specs = groups
        .into_iter()
        .flat_map(|(endpoints, indices, read)| {
            indices
                .chunks(MEMBER_RESOLUTION_AUTHORS_PER_QUERY)
                .map(|chunk| {
                    let members = chunk
                        .iter()
                        .map(|index| (*index, targets[*index].account_id_hex.clone()))
                        .collect::<Vec<_>>();
                    (endpoints.clone(), members, read)
                })
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    // One item per reply: a batch that answered, or one member's
    // single-author retry. A read that would start after the cut-off does
    // not start, and its members are left uncleared.
    let work_write_only = std::sync::Arc::new(write_only.clone());
    let work = specs.into_iter().map(move |(endpoints, members, read)| {
        let fetch = fetch.clone();
        let write_only = std::sync::Arc::clone(&work_write_only);
        Box::pin(
            stream::once(started_before(cut_off, {
                let fetch = fetch.clone();
                let queries = relay_list_hop_queries(&members, &write_only);
                async move {
                    // An incomplete batch is read again member by member;
                    // a truncated batch never establishes a member's coverage.
                    let outcome = fetch(read, endpoints.clone(), queries)
                        .await
                        .map_err(DirectoryError::RelayDirectory);
                    (endpoints, members, outcome)
                }
            }))
            .filter_map(future::ready)
            .flat_map(move |(endpoints, members, outcome)| {
                let write_only = std::sync::Arc::clone(&write_only);
                let outcome = match outcome {
                    Ok(outcome) => outcome,
                    Err(error) => return stream::iter(vec![Err(error)]).left_stream(),
                };
                if members.len() == 1 || outcome.complete {
                    let reply = members
                        .into_iter()
                        .map(|(index, _)| (index, endpoints.clone(), outcome.clone(), Vec::new()))
                        .collect::<Vec<_>>();
                    return stream::iter(vec![Ok(reply)]).left_stream();
                }
                let stalled: HashSet<String> = outcome
                    .stalled_endpoints
                    .iter()
                    .map(|endpoint| transport_nostr::canonical_relay(endpoint.as_str()))
                    .collect();
                let complete: HashSet<String> = outcome
                    .complete_endpoints
                    .iter()
                    .map(|endpoint| transport_nostr::canonical_relay(endpoint.as_str()))
                    .collect();
                let asked = listed_relays_to_read(&endpoints);
                let unread_tail = asked.len() < endpoints.len();
                let fallback_endpoints: Vec<TransportEndpoint> = asked
                    .iter()
                    .filter(|endpoint| {
                        !stalled.contains(&transport_nostr::canonical_relay(endpoint.as_str()))
                    })
                    .cloned()
                    .collect();
                let skipped_stalled = fallback_endpoints.len() < asked.len();
                let has_non_stalled_incomplete = fallback_endpoints.iter().any(|endpoint| {
                    !complete.contains(&transport_nostr::canonical_relay(endpoint.as_str()))
                });
                if (skipped_stalled || unread_tail) && !has_non_stalled_incomplete {
                    let reply = members
                        .into_iter()
                        .map(|(index, _)| (index, endpoints.clone(), outcome.clone(), Vec::new()))
                        .collect::<Vec<_>>();
                    return stream::iter(vec![Ok(reply)]).left_stream();
                }
                // CLOSED and other incomplete outcomes need the same
                // fallback as a rejected batch. Skip endpoints that already
                // stalled in this hop's batch read so fallback does not pay
                // settle-grace timeouts again per member. The batch's records
                // stay route hints beside the single-author retry's reply.
                let fetch = fetch.clone();
                stream::iter(members.into_iter().map(move |(index, account_id)| {
                    let fetch = fetch.clone();
                    let endpoints = endpoints.clone();
                    let fallback_endpoints = fallback_endpoints.clone();
                    let hints = outcome
                        .records
                        .iter()
                        .filter(|record| record.event.pubkey == account_id)
                        .cloned()
                        .collect::<Vec<_>>();
                    let queries = relay_list_hop_queries(&[(index, account_id)], &write_only);
                    started_before(cut_off, async move {
                        let mut retry = fetch(read, fallback_endpoints, queries)
                            .await
                            .map_err(DirectoryError::RelayDirectory)?;
                        if skipped_stalled || unread_tail {
                            retry.complete = false;
                        }
                        Ok::<_, DirectoryError>(vec![(index, endpoints, retry, hints)])
                    })
                }))
                .buffer_unordered(MEMBER_RESOLUTION_FALLBACK_CONCURRENCY)
                .filter_map(future::ready)
                .right_stream()
            }),
        )
    });
    let mut results = stream::iter(work).flatten_unordered(MEMBER_RESOLUTION_RELAY_CONCURRENCY);
    // Keep each reply as it arrives, and judge them all when the hop ends,
    // as Atomic always has: a relay list's freshness is read then.
    let mut received = Vec::new();
    while let Some(reply) = next_before(&mut results, cut_off).await {
        received.extend(reply?);
    }
    drop(results);
    let mut progress = HopProgress::default();
    for (index, endpoints, outcome, hints) in received {
        let target = &mut targets[index];
        let keep_record = |record: &transport_nostr::DirectoryRelayEventRecord| {
            record.event.pubkey == target.account_id_hex
                && !(write_only.contains(&index)
                    && record.event.kind == KIND_MARMOT_INBOX_RELAY_LIST)
        };
        let records = outcome
            .records
            .into_iter()
            .filter(keep_record)
            .collect::<Vec<_>>();
        let hints = hints.into_iter().filter(keep_record);
        if outcome.complete {
            target
                .completed_relay_records
                .extend(records.iter().cloned());
        }
        target
            .relay_records
            .extend(hints.into_iter().chain(records));
        let fresh = fresh_relay_list_status_from_records(
            &target.account_id_hex,
            target.relay_records.clone(),
            freshness(),
        );
        let mut status = fresh.value;
        if status.bootstrap_relays.is_empty() {
            status.bootstrap_relays = endpoints.into_iter().map(|endpoint| endpoint.0).collect();
        }
        target.relay_lists = merge_relay_list_status(target.cached_relay_lists.clone(), status);
        progress.cleared.insert(index);
        if fresh.rejected_future {
            continue;
        }
        if outcome.complete {
            progress.completed.insert(index);
        }
    }
    Ok(progress)
}

/// Sort a member's relays so members with the same relays share a read. Past
/// [`LISTED_RELAY_LIMIT`] the order stays, because it decides which are read:
/// first those listed first, and listed relays before tied ones.
fn sort_shared_route(endpoints: &mut [TransportEndpoint]) {
    if endpoints.len() <= LISTED_RELAY_LIMIT {
        endpoints.sort();
    }
}

/// The relays `endpoints` name.
fn endpoint_identities(endpoints: &[TransportEndpoint]) -> BTreeSet<RelayUrl> {
    endpoints
        .iter()
        .filter_map(|endpoint| RelayUrl::parse(endpoint.as_str()).ok())
        .collect()
}

/// Whether a recipient's KeyPackage failed a group compatibility requirement.
pub fn key_package_requirements_are_incompatible(error: &cgka_traits::error::EngineError) -> bool {
    use cgka_traits::error::EngineError;

    match error {
        EngineError::MissingRequiredCapabilities { .. }
        | EngineError::InvalidKeyPackageCapabilities { .. } => true,
        EngineError::Other(message) => {
            message == "KeyPackage does not match target group profile or ciphersuite"
        }
        _ => false,
    }
}

fn recipient_resolution_status(error: &DirectoryError) -> Option<MemberResolutionStatus> {
    use MemberResolutionStatus as Status;
    use cgka_traits::error::EngineError;

    match error {
        DirectoryError::MissingKeyPackage {
            reason: MissingKeyPackageReason::NotFound,
            ..
        } => Some(Status::MissingKeyPackage),
        DirectoryError::MissingKeyPackage {
            reason: MissingKeyPackageReason::ObsoleteOnly,
            ..
        } => Some(Status::ObsoleteKeyPackage),
        DirectoryError::InvalidKeyPackageEvent(_) => Some(Status::InvalidKeyPackage),
        DirectoryError::MissingMemberInboxRoute(_) => Some(Status::MissingInboxRoute),
        DirectoryError::DirectoryLookupIncomplete(_) | DirectoryError::MissingRelayLists(_) => {
            Some(Status::Incomplete)
        }
        DirectoryError::KeyPackageRequirements(error)
            if key_package_requirements_are_incompatible(error) =>
        {
            Some(Status::IncompatibleKeyPackage)
        }
        DirectoryError::KeyPackageRequirements(
            EngineError::InvalidKeyPackageLifetime { .. }
            | EngineError::InvalidAccountIdentityProof(_)
            | EngineError::Serialize(_),
        ) => Some(Status::InvalidKeyPackage),
        _ => None,
    }
}

// The closed outcome accompanies the result without storing mutable flags in a closure.
fn validate_current_package(
    account_id_hex: &str,
    key_package: &KeyPackage,
) -> (Result<(), DirectoryError>, &'static str) {
    let metadata = match key_package_metadata(key_package) {
        Ok(metadata) => metadata,
        Err(error) => {
            return (
                Err(DirectoryError::InvalidKeyPackageEvent(error.to_string())),
                "invalid",
            );
        }
    };
    if metadata.protocol_profile != ProtocolProfile::Current
        || metadata.credential_identity_hex != account_id_hex
    {
        return (
            Err(DirectoryError::InvalidKeyPackageEvent(
                "member KeyPackage identity or profile is invalid".to_owned(),
            )),
            "invalid",
        );
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if now < metadata.not_before || now > metadata.not_after {
        return (
            Err(DirectoryError::InvalidKeyPackageEvent(
                "member KeyPackage is outside its current lifetime".to_owned(),
            )),
            if now > metadata.not_after {
                "expired"
            } else {
                "unavailable"
            },
        );
    }
    (Ok(()), "usable")
}
