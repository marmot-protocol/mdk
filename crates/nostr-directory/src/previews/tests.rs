use nostr::nips::nip19::{Nip19Coordinate, Nip19Event, ToBech32};
use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, RelayUrl, Tag, Timestamp};

use super::*;
use crate::reference::MAX_REFERENCE_BYTES;

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../marmot-app/tests/support/identity_reference_vectors.rs"
));

fn signed(keys: &Keys, kind: u16, created_at: u64, content: &str, tags: Vec<Tag>) -> Event {
    EventBuilder::new(Kind::from(kind), content)
        .tags(tags)
        .custom_created_at(Timestamp::from_secs(created_at))
        .finalize(keys)
        .unwrap()
}

fn tag(values: &[&str]) -> Tag {
    Tag::parse(values.iter().copied()).unwrap()
}

fn coordinate(keys: &Keys, kind: u16, identifier: &str) -> Coordinate {
    Coordinate::new(Kind::from(kind), keys.public_key()).identifier(identifier)
}

fn naddr(coordinate: &Coordinate) -> String {
    Nip19Coordinate::new(coordinate.clone(), std::iter::empty::<RelayUrl>())
        .to_bech32()
        .unwrap()
}

fn shown_row(event: &Event, deleted_through: Option<u64>) -> Row {
    Row {
        event: Some(Box::new(event.clone())),
        deleted_through,
    }
}

fn deleted_row(through: u64) -> Row {
    Row {
        event: None,
        deleted_through: Some(through),
    }
}

fn shown(event: &Event, deleted_through: Option<u64>) -> Admitted {
    Admitted::Row(shown_row(event, deleted_through))
}

fn deleted(through: u64) -> Admitted {
    Admitted::Row(deleted_row(through))
}

#[test]
fn references_parse_to_canonical_targets() {
    let keys = Keys::generate();
    let note = signed(&keys, 1, 10, "hi", Vec::new());
    let id = note.id;
    let relay = RelayUrl::parse("wss://hint.example").unwrap();
    let nevent = Nip19Event::new(id)
        .author(keys.public_key())
        .relays([relay.clone()])
        .to_bech32()
        .unwrap();

    for raw in [
        id.to_hex(),
        id.to_hex().to_uppercase(),
        id.to_bech32().unwrap(),
        format!("nostr:{}", id.to_bech32().unwrap()),
        nevent.clone(),
    ] {
        let parsed = parse_reference(&raw).unwrap();
        assert_eq!(parsed.target, Target::EventId(id), "{raw}");
        assert_eq!(parsed.target.cache_key(), format!("event:{}", id.to_hex()));
    }
    let parsed = parse_reference(&nevent).unwrap();
    assert_eq!(
        parsed.relay_hints,
        vec![TransportEndpoint(relay.to_string())]
    );

    let article = coordinate(&keys, 30023, "entry");
    let parsed = parse_reference(&naddr(&article)).unwrap();
    assert_eq!(parsed.target, Target::Coordinate(article.clone()));
    assert_eq!(
        parsed.target.cache_key(),
        format!("coordinate:30023:{}:entry", keys.public_key().to_hex())
    );
    assert!(parse_reference(&naddr(&coordinate(&keys, 0, ""))).is_some());
    assert!(parse_reference(&naddr(&coordinate(&keys, 10002, ""))).is_some());

    for raw in [
        String::new(),
        "not a reference".to_owned(),
        keys.public_key().to_bech32().unwrap(),
        // Kind 41 is not replaceable by coordinate, and a kind-1 naddr has no
        // single current version.
        naddr(&coordinate(&keys, 41, "")),
        naddr(&coordinate(&keys, 1, "")),
        // A replaceable kind with a `d` identifier names no event.
        naddr(&coordinate(&keys, 0, "entry")),
        "a".repeat(MAX_REFERENCE_BYTES + 1),
    ] {
        assert!(parse_reference(&raw).is_none(), "{raw}");
    }
}

#[test]
fn author_hints_do_not_change_event_identity() {
    let keys = Keys::generate();
    let claimed = Keys::generate();
    let note = signed(&keys, 1, 10, "hi", Vec::new());

    // Bare IDs and `note1` carry no author.
    for raw in [note.id.to_hex(), note.id.to_bech32().unwrap()] {
        let decoded = decode_reference(&raw, ReferenceContext::Event).unwrap();
        assert!(decoded.relay_hints.is_empty());
        assert_eq!(decoded.author_hint, None, "{raw}");
        let parsed = parse_reference(&raw).unwrap();
        assert_eq!(parsed.routing_author(), None);
        assert!(parsed.relay_hints.is_empty());
        assert_eq!(parsed.target, Target::EventId(note.id));
    }
    let nevent = Nip19Event::new(note.id)
        .author(claimed.public_key())
        .to_bech32()
        .unwrap();
    let decoded = decode_reference(&nevent, ReferenceContext::Event).unwrap();
    assert_eq!(decoded.author_hint, Some(claimed.public_key()));
    let parsed = parse_reference(&nevent).unwrap();
    assert_eq!(parsed.routing_author(), decoded.author_hint);
    assert_eq!(parsed.target, Target::EventId(note.id));
    assert_eq!(
        parsed.target.cache_key(),
        format!("event:{}", note.id.to_hex())
    );
    // The author hint never admits the claimed author's own events.
    let claimed_event = signed(&claimed, 1, 10, "hi", Vec::new());
    assert!(!parsed.target.matches(&claimed_event));
    assert!(parsed.target.matches(&note));
    let article = coordinate(&keys, 30023, "entry");
    let parsed = parse_reference(&naddr(&article)).unwrap();
    assert_eq!(parsed.routing_author(), Some(keys.public_key()));
    assert_eq!(parsed.target, Target::Coordinate(article));
}

#[test]
fn read_buffers_hold_every_relay_answering_every_filter() {
    let relays = |count: usize| {
        (0..count)
            .map(|index| TransportEndpoint(format!("wss://relay{index}.example")))
            .collect::<Vec<_>>()
    };
    let id = Keys::generate();
    let note = signed(&id, 1, 10, "hi", Vec::new());
    let filters = Target::EventId(note.id).filters(None);
    let per_relay = 1 + EVENT_DELETION_QUERY_LIMIT;
    // The supplementary query's largest fan-out: eight relays.
    assert_eq!(read_capacity(&relays(8), &filters), 8 * per_relay);
    assert_eq!(read_capacity(&relays(1), &filters), per_relay);
    assert_eq!(read_capacity(&[], &filters), per_relay);
    let unlimited = [Filter::new().kind(Kind::TextNote)];
    assert_eq!(
        read_capacity(&relays(2), &unlimited),
        2 * MAX_FETCHED_EVENTS
    );
}

#[test]
fn merged_reads_keep_each_event_once_and_completeness_of_all() {
    let keys = Keys::generate();
    let a = signed(&keys, 1, 10, "a", Vec::new());
    let b = signed(&keys, 1, 11, "b", Vec::new());
    let mut merged = Fetched::new(vec![a.clone()], true);
    merged.merge(Fetched::new(vec![a.clone(), b.clone()], true));
    assert_eq!(merged.events, vec![a.clone(), b.clone()]);
    assert!(merged.complete);
    merged.merge(Fetched::new(Vec::new(), false));
    assert!(!merged.complete);
    merged.merge(Fetched::new(Vec::new(), true));
    assert!(!merged.complete, "one partial read keeps the merge partial");
}

#[test]
fn event_id_admission_requires_exact_match_and_author_deletion() {
    let keys = Keys::generate();
    let note = signed(&keys, 1, 10, "note", Vec::new());
    let other = signed(&keys, 1, 11, "other", Vec::new());
    let target = Target::EventId(note.id);
    let e = tag(&["e", &note.id.to_hex()]);
    let deletion = signed(&keys, 5, 20, "", vec![e.clone()]);
    let forged = signed(&Keys::generate(), 5, 20, "", vec![e]);

    assert_eq!(admit(&target, None, &[]), Admitted::Nothing);
    assert_eq!(
        admit(&target, None, std::slice::from_ref(&other)),
        Admitted::Nothing
    );
    assert_eq!(
        admit(&target, None, &[other, note.clone()]),
        shown(&note, None)
    );
    assert_eq!(
        admit(&target, None, &[note.clone(), forged.clone()]),
        shown(&note, None),
        "a deletion by anyone but the author is ignored"
    );
    let cached = shown_row(&note, None);
    assert_eq!(
        admit(&target, Some(&cached), std::slice::from_ref(&deletion)),
        deleted(20),
        "the cached event supplies the author when relays no longer serve it"
    );
    assert_eq!(
        admit(&target, None, std::slice::from_ref(&deletion)),
        Admitted::Nothing,
        "an unattributable deletion stores nothing"
    );
    let marker = deleted_row(20);
    assert_eq!(
        admit(&target, Some(&marker), &[note]),
        Admitted::Row(marker),
        "a relay that kept the event cannot restore it"
    );
}

fn queries(filters: &[Filter]) -> Vec<serde_json::Value> {
    filters
        .iter()
        .map(|filter| serde_json::to_value(filter).unwrap())
        .collect()
}

#[test]
fn follow_up_deletion_queries_cover_what_the_first_query_could_not() {
    let keys = Keys::generate();
    let author = keys.public_key();
    let deletions = || Filter::new().kind(Kind::EventDeletion).author(author);

    // An event-ID answer that came back full without the author's deletion.
    let note = signed(&keys, 1, 10, "note", Vec::new());
    let target = Target::EventId(note.id);
    let e = || vec![tag(&["e", &note.id.to_hex()])];
    let spam = (0..EVENT_DELETION_QUERY_LIMIT)
        .map(|index| signed(&Keys::generate(), 5, 20 + index as u64, "", e()))
        .collect::<Vec<_>>();
    let mut fetched = spam.clone();
    fetched.push(note.clone());
    let author_e = vec![deletions().event(note.id).limit(4)];
    assert_eq!(
        queries(&follow_up_deletions(&target, None, &fetched)),
        queries(&author_e)
    );
    assert_eq!(
        queries(&follow_up_deletions(&target, Some(&note), &spam)),
        queries(&author_e)
    );
    let mut answered = fetched.clone();
    answered.push(signed(&keys, 5, 50, "", e()));
    assert!(follow_up_deletions(&target, None, &answered).is_empty());
    assert!(follow_up_deletions(&target, None, &[note.clone(), spam[0].clone()]).is_empty());
    assert!(follow_up_deletions(&target, None, &spam).is_empty());

    // An article linked by ID: ask for its coordinate's deletions once.
    let article = signed(&keys, 30023, 10, "v1", vec![tag(&["d", "entry"])]);
    let entry = coordinate(&keys, 30023, "entry");
    let target = Target::EventId(article.id);
    assert_eq!(
        queries(&follow_up_deletions(
            &target,
            None,
            std::slice::from_ref(&article)
        )),
        queries(&[deletions().coordinate(&entry).limit(4)])
    );
    assert!(
        follow_up_deletions(&target, Some(&article), std::slice::from_ref(&article)).is_empty()
    );

    // `naddr` versions this refresh found, other than the cached one.
    let v2 = signed(&keys, 30023, 20, "v2", vec![tag(&["d", "entry"])]);
    let target = Target::Coordinate(entry);
    assert_eq!(
        queries(&follow_up_deletions(
            &target,
            Some(&article),
            &[article.clone(), v2.clone()]
        )),
        queries(&[deletions().events([v2.id]).limit(8)])
    );
    assert!(
        follow_up_deletions(&target, Some(&article), std::slice::from_ref(&article)).is_empty()
    );
}

#[test]
fn deletions_apply_in_either_tag_form() {
    let keys = Keys::generate();
    let d = || vec![tag(&["d", "entry"])];
    let article = coordinate(&keys, 30023, "entry");
    let a = tag(&["a", &article.to_string()]);
    let v1 = signed(&keys, 30023, 10, "v1", d());
    let v2 = signed(&keys, 30023, 20, "v2", d());

    // A `note`/`nevent` link to an article version honours an `a` deletion
    // dated at or after that version, and only those.
    let a_deletion = signed(&keys, 5, 15, "", vec![a]);
    assert_eq!(
        admit(
            &Target::EventId(v1.id),
            None,
            &[v1.clone(), a_deletion.clone()]
        ),
        deleted(15)
    );
    assert_eq!(
        admit(&Target::EventId(v2.id), None, &[v2.clone(), a_deletion]),
        shown(&v2, None)
    );

    // An `naddr` link honours an `e` deletion of a version: that version goes,
    // and the previous one becomes current.
    let target = Target::Coordinate(article);
    let e_deletion = signed(&keys, 5, 30, "", vec![tag(&["e", &v2.id.to_hex()])]);
    assert_eq!(
        admit(&target, None, &[v1.clone(), v2.clone(), e_deletion.clone()]),
        shown(&v1, None)
    );
    // With no other version in hand, the key goes back to unknown.
    assert_eq!(
        admit(
            &target,
            Some(&shown_row(&v2, None)),
            std::slice::from_ref(&e_deletion)
        ),
        Admitted::Cleared
    );
    assert_eq!(
        admit(&target, None, std::slice::from_ref(&e_deletion)),
        Admitted::Nothing
    );
}

#[test]
fn coordinate_admission_keeps_newest_version_and_deletion_bound() {
    let keys = Keys::generate();
    let article = coordinate(&keys, 30023, "entry");
    let target = Target::Coordinate(article.clone());
    let d = || vec![tag(&["d", "entry"])];
    let v1 = signed(&keys, 30023, 10, "v1", d());
    let v2 = signed(&keys, 30023, 20, "v2", d());
    let v2_twin = signed(&keys, 30023, 20, "v2 twin", d());
    let other_d = signed(&keys, 30023, 30, "other", vec![tag(&["d", "other"])]);
    let other_author = signed(&Keys::generate(), 30023, 30, "x", d());
    let a = tag(&["a", &article.to_string()]);
    let deletion = signed(&keys, 5, 25, "", vec![a.clone()]);
    let forged = signed(&Keys::generate(), 5, 40, "", vec![a]);

    assert_eq!(
        admit(
            &target,
            None,
            &[v1.clone(), v2.clone(), other_d, other_author]
        ),
        shown(&v2, None)
    );
    let lower = if v2.id < v2_twin.id { &v2 } else { &v2_twin };
    assert_eq!(
        admit(&target, None, &[v2.clone(), v2_twin.clone()]),
        shown(lower, None),
        "equal timestamps keep the lower ID"
    );
    let cached = shown_row(&v2, None);
    assert_eq!(
        admit(&target, Some(&cached), std::slice::from_ref(&v1)),
        Admitted::Row(cached.clone()),
        "an older version never replaces a newer cached one"
    );
    assert_eq!(
        admit(&target, Some(&cached), &[v2.clone(), forged.clone()]),
        Admitted::Row(cached.clone())
    );
    assert_eq!(
        admit(&target, None, &[forged]),
        Admitted::Nothing,
        "another key's `a` deletion sets no bound"
    );
    assert_eq!(
        admit(&target, Some(&cached), std::slice::from_ref(&deletion)),
        deleted(25)
    );
    assert_eq!(
        admit(&target, None, std::slice::from_ref(&deletion)),
        deleted(25),
        "an `a` deletion bounds the coordinate with no version in hand"
    );

    // A newer version is shown again, and the row keeps the bound, so a stale
    // relay serving only old versions can never bring them back.
    let v3 = signed(&keys, 30023, 30, "v3", d());
    let row = shown_row(&v3, Some(25));
    assert_eq!(
        admit(
            &target,
            Some(&deleted_row(25)),
            &[v1.clone(), v2.clone(), v3.clone()]
        ),
        Admitted::Row(row.clone())
    );
    assert_eq!(admit(&target, Some(&row), &[v1, v2]), Admitted::Row(row));
}

#[test]
fn refresh_rules_follow_target_kind_and_completeness() {
    let keys = Keys::generate();
    let note = signed(&keys, 1, 10, "note", Vec::new());
    let event = Target::EventId(note.id);
    let article = Target::Coordinate(coordinate(&keys, 30023, "entry"));
    let stored = |row: Row, complete| Stored {
        row,
        complete,
        fetched_at: 1_000,
        share_reference: Some(String::new()),
    };
    let fresh = 1_000 + 30 * 60 - 1;
    let stale = 1_000 + 30 * 60;
    assert!(needs_refresh(&event, None, 1_000));
    let complete = stored(shown_row(&note, None), true);
    assert!(!needs_refresh(&event, Some(&complete), u64::MAX));
    let legacy = Stored {
        share_reference: None,
        ..complete.clone()
    };
    assert!(!needs_refresh(&event, Some(&legacy), fresh));
    assert!(needs_refresh(&event, Some(&legacy), stale));
    let partial = stored(shown_row(&note, None), false);
    assert!(!needs_refresh(&event, Some(&partial), fresh));
    assert!(needs_refresh(&event, Some(&partial), stale));
    let marker = stored(deleted_row(5), false);
    assert!(!needs_refresh(&event, Some(&marker), u64::MAX));
    assert!(!needs_refresh(&article, Some(&complete), fresh));
    assert!(needs_refresh(&article, Some(&complete), stale));
}

fn previews_table() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(include_str!("../cache/v2.sql")).unwrap();
    conn.execute_batch(include_str!("../cache/v5.sql")).unwrap();
    conn
}

fn fetched_at(conn: &Connection, key: &str) -> (u64, bool) {
    let stored = read_row(conn, key).unwrap().unwrap();
    (stored.fetched_at, stored.complete)
}

#[test]
fn incomplete_fetches_never_confirm_a_row() {
    let keys = Keys::generate();
    let conn = previews_table();
    let note = signed(&keys, 1, 10, "note", Vec::new());
    let key = "event:note";
    let target = Target::EventId(note.id);
    let partial = Fetched::new(vec![note.clone()], false);
    let complete = Fetched::new(vec![note], true);

    persist_refresh(&conn, key, &target, &partial, 100).unwrap();
    assert_eq!(fetched_at(&conn, key), (100, false));
    persist_refresh(&conn, key, &target, &partial, 200).unwrap();
    assert_eq!(fetched_at(&conn, key), (100, false), "not re-dated");
    persist_refresh(&conn, key, &target, &complete, 300).unwrap();
    assert_eq!(fetched_at(&conn, key), (300, true));
    persist_refresh(&conn, key, &target, &Fetched::new(Vec::new(), true), 400).unwrap();
    assert_eq!(fetched_at(&conn, key), (400, true));
}

fn fetched(event: Event, sources: Vec<TransportEndpoint>, complete: bool) -> Fetched {
    PublicEventFetch {
        sources: HashMap::from([(event.id, sources)]),
        events: vec![event],
        complete,
    }
    .into()
}

#[test]
fn share_reference_follows_the_admitted_stream_version() {
    let keys = Keys::generate();
    let conn = previews_table();
    let old_relay = TransportEndpoint("wss://old.example".into());
    let source = TransportEndpoint("wss://source.example".into());
    let another_source = TransportEndpoint("wss://mirror.example".into());
    let announced = "wss://stream.example/streams";
    let target = Target::Coordinate(coordinate(&keys, 30311, "live"));
    let key = target.cache_key();
    let old = signed(&keys, 30311, 10, "old", vec![tag(&["d", "live"])]);
    let current = signed(
        &keys,
        30311,
        20,
        "current",
        vec![
            tag(&["d", "live"]),
            tag(&[
                "relays",
                "wss://relay.local/",
                "wss://private.example/?key=value",
                announced,
                "wss://source.example/",
            ]),
        ],
    );
    let mut fetch = fetched(old, vec![old_relay], true);
    let bad_source = TransportEndpoint("wss://127.0.0.1".into());
    let private_path = TransportEndpoint("wss://private.example/capability".into());
    let exact = Target::EventId(current.id);
    assert_eq!(
        encode_share_reference(&exact, &current, std::slice::from_ref(&private_path)),
        None
    );
    let exact_copy =
        encode_share_reference(&exact, &current, std::slice::from_ref(&source)).unwrap();
    let exact_copy = parse_reference(&exact_copy).unwrap();
    assert_eq!(exact_copy.target, exact);
    assert_eq!(exact_copy.author_hint, Some(current.pubkey));
    assert_eq!(exact_copy.relay_hints, vec![source.clone()]);
    fetch.merge(fetched(
        current.clone(),
        vec![
            bad_source,
            private_path,
            source.clone(),
            another_source.clone(),
        ],
        true,
    ));
    persist_refresh(&conn, &key, &target, &fetch, 100).unwrap();
    assert_eq!(fetched_at(&conn, &key), (100, true));
    let PublicEventPreview::Present {
        share_reference: Some(link),
        ..
    } = read_preview(&conn, &key).unwrap().unwrap()
    else {
        panic!("expected a cached share reference");
    };
    let copy = parse_reference(&link).unwrap();
    assert_eq!(copy.target, target);
    assert_eq!(
        copy.relay_hints,
        vec![TransportEndpoint(announced.into()), source]
    );

    let partial = fetched(current, vec![another_source], false);
    persist_refresh(&conn, &key, &target, &partial, 150).unwrap();
    assert_eq!(fetched_at(&conn, &key), (100, true));
    assert_eq!(
        read_row(&conn, &key)
            .unwrap()
            .unwrap()
            .share_reference
            .as_deref(),
        Some(link.as_str())
    );

    let empty = Fetched::new(Vec::new(), true);
    persist_refresh(&conn, &key, &target, &empty, 200).unwrap();
    assert!(matches!(
        read_preview(&conn, &key).unwrap(),
        Some(PublicEventPreview::Present { share_reference: Some(cached), .. }) if cached == link
    ));
}

#[test]
fn sharing_omits_local_only_relay_hostnames() {
    for relay in [
        "wss://relay.local/",
        "wss://relay",
        "wss://Relay.Local./",
        "wss://relay.localhost./",
        "wss://relay.internal",
        "wss://home.arpa",
        "wss://relay.home.arpa.",
    ] {
        assert_eq!(shareable_relay(relay, false), None, "{relay}");
        assert_eq!(shareable_relay(relay, true), None, "{relay}");
    }
    assert!(shareable_relay("wss://relay.local.example", false).is_some());
}

#[test]
fn legacy_event_settles_after_a_complete_fetch_and_can_still_gain_public_hints() {
    let conn = previews_table();
    let note = signed(&Keys::generate(), 1, 10, "note", Vec::new());
    let target = Target::EventId(note.id);
    let key = target.cache_key();
    write_row(&conn, &key, &shown_row(&note, None), None, true, 100).unwrap();
    // A row from before hint retention refetches once stale.
    let stored = read_row(&conn, &key).unwrap().unwrap();
    assert!(needs_refresh(&target, Some(&stored), 100 + REFRESH_SECONDS));

    // Every relay answered and none returned the event: settle, don't refetch forever.
    let empty = Fetched::new(Vec::new(), true);
    persist_refresh(&conn, &key, &target, &empty, 2_000).unwrap();
    let stored = read_row(&conn, &key).unwrap().unwrap();
    assert_eq!(stored.share_reference.as_deref(), Some(""));
    assert!(!needs_refresh(&target, Some(&stored), u64::MAX));
    assert!(matches!(
        read_preview(&conn, &key).unwrap(),
        Some(PublicEventPreview::Present {
            share_reference: None,
            ..
        })
    ));

    let private = TransportEndpoint("wss://private.example/capability".into());
    let partial = fetched(note.clone(), vec![private], false);
    persist_refresh(&conn, &key, &target, &partial, 3_900).unwrap();
    let stored = read_row(&conn, &key).unwrap().unwrap();
    assert_eq!(stored.share_reference.as_deref(), Some(""));

    let source = TransportEndpoint("wss://source.example".into());
    let fetch = fetched(note, vec![source.clone()], false);
    persist_refresh(&conn, &key, &target, &fetch, 4_000).unwrap();
    let stored = read_row(&conn, &key).unwrap().unwrap();
    assert_eq!(stored.fetched_at, 2_000);
    assert!(!needs_refresh(&target, Some(&stored), u64::MAX));
    let share = parse_reference(&stored.share_reference.unwrap()).unwrap();
    assert_eq!(share.target, target);
    assert_eq!(share.relay_hints, vec![source]);
}

fn preview_count(conn: &Connection) -> i64 {
    conn.query_row("SELECT count(*) FROM public_event_previews", [], |row| {
        row.get(0)
    })
    .unwrap()
}

#[tokio::test]
async fn rows_round_trip_and_trim_least_recently_used() {
    let keys = Keys::generate();
    let directory = crate::cache::fixture::in_memory();
    let cache = &directory.resources.cache;
    let conn = cache.lock().unwrap();
    let note = signed(&keys, 1, 10, "note", Vec::new());
    write_row(&conn, "event:a", &shown_row(&note, None), None, true, 100).unwrap();
    let stored = read_row(&conn, "event:a").unwrap().unwrap();
    assert_eq!(stored.row, shown_row(&note, None));
    assert_eq!((stored.fetched_at, stored.complete), (100, true));
    assert!(matches!(
        read_preview(&conn, "event:a").unwrap(),
        Some(PublicEventPreview::Present {
            fetched_at: 100,
            ..
        })
    ));
    write_row(&conn, "event:a", &deleted_row(20), None, true, 50).unwrap();
    assert_eq!(
        read_row(&conn, "event:a").unwrap().unwrap().row,
        deleted_row(20)
    );
    assert_eq!(
        read_preview(&conn, "event:a").unwrap(),
        Some(PublicEventPreview::Deleted)
    );
    assert!(read_row(&conn, "event:missing").unwrap().is_none());

    // Rows with a deletion time go last, whatever their age: `event:a` was
    // touched first, yet survives a full budget of newer plain rows.
    let insert = |conn: &Connection, key: &str, event: &Event, now| {
        write_row(conn, key, &shown_row(event, None), None, true, now).unwrap();
        trim(conn, "event:none").unwrap();
    };
    for index in 0..MAX_ENTRIES {
        insert(&conn, &format!("event:{index:04}"), &note, 300);
    }
    assert_eq!(preview_count(&conn), MAX_ENTRIES);
    assert!(read_row(&conn, "event:a").unwrap().is_some());
    assert!(read_row(&conn, "event:0000").unwrap().is_none());

    let key = format!("event:{}", note.id.to_hex());
    write_row(&conn, &key, &shown_row(&note, None), None, true, 200).unwrap();
    trim(&conn, &key).unwrap();
    drop(conn);
    let read = directory
        .cached_public_event_previews(&directory.resources.account, &[note.id.to_hex()])
        .unwrap();
    assert!(matches!(
        read[0].preview,
        PublicEventPreview::Present {
            fetched_at: 200,
            ..
        }
    ));
    let conn = cache.lock().unwrap();
    write_row(&conn, "event:z", &shown_row(&note, None), None, true, 250).unwrap();
    trim(&conn, "event:z").unwrap();
    write_row(&conn, "event:new", &shown_row(&note, None), None, true, 350).unwrap();
    trim(&conn, "event:new").unwrap();
    assert_eq!(preview_count(&conn), MAX_ENTRIES);
    assert_eq!(
        read_row(&conn, &key).unwrap().unwrap().row,
        shown_row(&note, None)
    );
    assert!(read_row(&conn, "event:z").unwrap().is_none());

    // The byte budget evicts too.
    let large = signed(&keys, 1, 10, &"x".repeat(200 * 1024), Vec::new());
    for index in 0..100 {
        insert(&conn, &format!("event:large{index}"), &large, 400);
    }
    let total: i64 = conn
        .query_row("SELECT sum(bytes) FROM public_event_previews", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert!(total <= MAX_TOTAL_BYTES);
    assert!(read_row(&conn, "event:large99").unwrap().is_some());
    assert!(read_row(&conn, "event:a").unwrap().is_some());
}

#[test]
fn a_cache_full_of_deletion_markers_still_admits_new_previews() {
    let keys = Keys::generate();
    let conn = previews_table();
    for index in 0..MAX_ENTRIES {
        write_row(
            &conn,
            &format!("event:{index:04}"),
            &deleted_row(5),
            None,
            true,
            100,
        )
        .unwrap();
    }
    let note = signed(&keys, 1, 10, "note", Vec::new());
    let key = format!("event:{}", note.id.to_hex());
    persist_refresh(
        &conn,
        &key,
        &Target::EventId(note.id),
        &Fetched::new(vec![note], true),
        200,
    )
    .unwrap();
    assert!(matches!(
        read_preview(&conn, &key).unwrap(),
        Some(PublicEventPreview::Present { .. })
    ));
    assert!(read_row(&conn, "event:0000").unwrap().is_none());
    assert_eq!(preview_count(&conn), MAX_ENTRIES);
}

#[test]
fn shared_identity_corpus_matches_preview_baseline() {
    for case in cases() {
        let actual = parse_reference(&case.reference).map(|parsed| parsed.target.cache_key());
        assert_eq!(
            actual.as_deref(),
            case.previews_target,
            "case {}",
            case.name
        );
    }
}

/// The cached relay-list read takes the cache's SQLite lock. While another
/// operation holds that lock, the read must wait on a blocking thread, not
/// park the runtime: on a single-threaded runtime, other tasks keep running
/// until the lock is released, and the read then returns the cached relays.
#[tokio::test(flavor = "current_thread")]
async fn cached_author_relay_reads_do_not_park_the_runtime() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, mpsc};
    use std::time::Duration;

    let temp = tempfile::tempdir().unwrap();
    let key = storage_sqlite::SqlCipherKey::raw([0x31; 32]);
    let cache = crate::DirectoryCache::open(temp.path().join("directory.sqlite3"), &key).unwrap();
    let directory = crate::cache::fixture::directory(cache.clone());
    let author = Keys::generate().public_key();
    let mut lists = crate::AccountRelayListStatus::empty();
    lists.nip65.created_at = 1_000;
    lists.nip65.relays = vec!["wss://write.example".into()];
    lists.nip65.write_relays = lists.nip65.relays.clone();
    lists.refresh();
    directory
        .remember_directory_relay_lists(&author.to_hex(), &lists)
        .unwrap();

    // Another operation holds the cache lock until told to release it, or
    // for at most five seconds, so a regression fails instead of hanging.
    let released = Arc::new(AtomicBool::new(false));
    let (locked_tx, locked_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let holder = std::thread::spawn({
        let released = released.clone();
        move || {
            let guard = cache.lock().unwrap();
            locked_tx.send(()).unwrap();
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
            released.store(true, Ordering::SeqCst);
            drop(guard);
        }
    });
    locked_rx.recv().unwrap();

    let read = tokio::spawn({
        let directory = directory.clone();
        async move {
            directory
                .public_event_author_relays(Some(author), &[])
                .await
        }
    });
    // Spawned after the read, so on this one thread it runs only once the
    // read has yielded.
    let progressed = tokio::spawn({
        let released = released.clone();
        async move { !released.load(Ordering::SeqCst) }
    });
    assert!(
        progressed.await.unwrap(),
        "the runtime stalled until the cache lock was released"
    );
    release_tx.send(()).unwrap();
    let (relays, complete) = read.await.unwrap();
    holder.join().unwrap();
    assert_eq!(
        relays,
        vec![TransportEndpoint("wss://write.example".to_owned())]
    );
    assert!(complete);
}

#[test]
fn cached_public_event_previews_batches_reads_and_skips_warm_touch_writes() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::sync::{Arc, Mutex};

    let keys = Keys::generate();
    let directory = crate::cache::fixture::in_memory();
    let cache = &directory.resources.cache;
    let account = &directory.resources.account;

    // Seed 12 stale cached rows: 10 Present (half with share_reference), 2 Deleted.
    let mut notes = Vec::new();
    {
        let conn = cache.lock().unwrap();
        for index in 0..12 {
            let note = signed(
                &keys,
                1,
                10 + index as u64,
                &format!("note-{index}"),
                Vec::new(),
            );
            let key = format!("event:{}", note.id.to_hex());
            if index < 10 {
                let share = (index % 2 == 0).then(|| format!("nostr:nevent1share{index}"));
                write_row(
                    &conn,
                    &key,
                    &shown_row(&note, None),
                    share.as_deref(),
                    true,
                    100,
                )
                .unwrap();
            } else {
                write_row(&conn, &key, &deleted_row(50), None, true, 100).unwrap();
            }
            notes.push(note);
        }
    }

    let missing_note = signed(&keys, 1, 99, "missing", Vec::new());
    // 16 references: 12 seeded + 2 duplicates + 1 missing + 1 unsupported.
    let mut references: Vec<String> = notes.iter().map(|note| note.id.to_hex()).collect();
    references.push(notes[0].id.to_hex());
    references.push(notes[10].id.to_hex());
    references.push(missing_note.id.to_hex());
    references.push("not-a-nostr-ref".to_owned());
    assert_eq!(references.len(), MAX_PUBLIC_EVENT_REFERENCES);

    let trace_call = |refs: &[String]| {
        let statements = Arc::new(Mutex::new(Vec::<String>::new()));
        {
            let mut conn = cache.lock().unwrap();
            let statements = statements.clone();
            conn.trace_v2(
                TraceEventCodes::SQLITE_TRACE_STMT,
                Some(move |event: TraceEvent<'_>| {
                    if let TraceEvent::Stmt(_, sql) = event {
                        statements.lock().unwrap().push(sql.to_owned());
                    }
                }),
            )
            .unwrap();
        }
        let reads = directory
            .cached_public_event_previews(account, refs)
            .unwrap();
        {
            let mut conn = cache.lock().unwrap();
            conn.trace_v2(TraceEventCodes::empty(), None::<fn(TraceEvent<'_>)>)
                .unwrap();
        }
        let logged = statements.lock().unwrap().clone();
        (reads, logged)
    };

    // First read: all 12 rows are stale (touched_at = 100), so it runs 1 SELECT + 1 UPDATE.
    let (first_reads, first_sql) = trace_call(&references);
    assert_eq!(first_reads.len(), references.len());
    for (index, read) in first_reads[..10].iter().enumerate() {
        let expected_share = (index % 2 == 0).then(|| format!("nostr:nevent1share{index}"));
        match &read.preview {
            PublicEventPreview::Present {
                event_json,
                fetched_at,
                share_reference,
            } => {
                assert_eq!(event_json, &notes[index].as_json());
                assert_eq!(*fetched_at, 100);
                assert_eq!(share_reference, &expected_share);
            }
            other => panic!("expected Present at {index}, got {other:?}"),
        }
    }
    assert_eq!(first_reads[10].preview, PublicEventPreview::Deleted);
    assert_eq!(first_reads[11].preview, PublicEventPreview::Deleted);
    assert_eq!(first_reads[12].preview, first_reads[0].preview);
    assert_eq!(first_reads[13].preview, PublicEventPreview::Deleted);
    assert_eq!(first_reads[14].preview, PublicEventPreview::Missing);
    assert_eq!(first_reads[15].preview, PublicEventPreview::Unsupported);

    // Every seeded row must have had its touched_at bumped past 100.
    {
        let conn = cache.lock().unwrap();
        let stale_remaining: i64 = conn
            .query_row(
                "SELECT count(*) FROM public_event_previews WHERE touched_at <= 100",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(stale_remaining, 0);
    }

    // Second read immediately after: all 12 rows are warm, so it must run only 1 SELECT and 0 UPDATEs.
    let (second_reads, second_sql) = trace_call(&references);
    assert_eq!(second_reads, first_reads);

    // Single-reference warm read must also run only 1 SELECT and 0 UPDATEs.
    let single_ref = vec![notes[0].id.to_hex()];
    let (single_reads, single_sql) = trace_call(&single_ref);
    assert_eq!(single_reads[0], first_reads[0]);

    assert!(
        first_sql.len() <= 2,
        "stale 16-ref batch should run <= 2 SQL statements (1 SELECT + 1 UPDATE), ran {}:\n{}",
        first_sql.len(),
        first_sql.join("\n")
    );
    assert_eq!(
        second_sql.len(),
        1,
        "warm 16-ref batch should run 1 SELECT and 0 UPDATEs, ran {}:\n{}",
        second_sql.len(),
        second_sql.join("\n")
    );
    assert_eq!(
        single_sql.len(),
        1,
        "warm 1-ref read should run 1 SELECT and 0 UPDATEs, ran {}:\n{}",
        single_sql.len(),
        single_sql.join("\n")
    );

    // Mixed stale + warm batch: only the stale row's touched_at is updated (2 statements total).
    let stale_key = format!("event:{}", notes[0].id.to_hex());
    let warm_key = format!("event:{}", notes[1].id.to_hex());
    let warm_touched_before: i64 = {
        let conn = cache.lock().unwrap();
        conn.execute(
            "UPDATE public_event_previews SET touched_at = 100 WHERE cache_key = ?1",
            [&stale_key],
        )
        .unwrap();
        conn.query_row(
            "SELECT touched_at FROM public_event_previews WHERE cache_key = ?1",
            [&warm_key],
            |row| row.get(0),
        )
        .unwrap()
    };
    let mixed_refs = vec![notes[0].id.to_hex(), notes[1].id.to_hex()];
    let (_, mixed_sql) = trace_call(&mixed_refs);
    assert_eq!(
        mixed_sql.len(),
        2,
        "mixed stale+warm batch should run 1 SELECT + 1 UPDATE, ran {}:\n{}",
        mixed_sql.len(),
        mixed_sql.join("\n")
    );
    {
        let conn = cache.lock().unwrap();
        let (stale_after, warm_after): (i64, i64) = (
            conn.query_row(
                "SELECT touched_at FROM public_event_previews WHERE cache_key = ?1",
                [&stale_key],
                |row| row.get(0),
            )
            .unwrap(),
            conn.query_row(
                "SELECT touched_at FROM public_event_previews WHERE cache_key = ?1",
                [&warm_key],
                |row| row.get(0),
            )
            .unwrap(),
        );
        assert!(stale_after > 100);
        assert_eq!(warm_after, warm_touched_before);

        // Verify both batch SQL statements use the primary-key index, never a table scan.
        for (label, explain_sql) in [
            (
                "batch_select",
                format!("EXPLAIN QUERY PLAN {CACHED_PREVIEWS_BATCH_SELECT_SQL}"),
            ),
            (
                "batch_touch",
                format!("EXPLAIN QUERY PLAN {CACHED_PREVIEWS_BATCH_TOUCH_SQL}"),
            ),
        ] {
            let mut stmt = conn.prepare(&explain_sql).unwrap();
            let details = if label == "batch_select" {
                stmt.query_map([r#"["event:a"]"#], |row| row.get::<_, String>(3))
                    .unwrap()
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap()
            } else {
                stmt.query_map(params![r#"["event:a"]"#, 200_i64, 150_i64], |row| {
                    row.get::<_, String>(3)
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
            }
            .join("\n");
            assert!(
                details.contains("USING INDEX") && !details.contains("SCAN public_event_previews"),
                "{label} must seek public_event_previews primary key index, got:\n{details}"
            );
        }
    }
}
