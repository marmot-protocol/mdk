use marmot_forensics::v5::*;
use serde_json::{Value, json};
use std::sync::LazyLock;

fn fixtures() -> &'static [Value] {
    static FIXTURES: LazyLock<Vec<Value>> =
        LazyLock::new(|| serde_json::from_str(include_str!("fixtures/v5/valid.json")).unwrap());
    &FIXTURES
}

fn fixture(name: &str) -> Value {
    fixtures().iter().find(|f| f["name"] == name).unwrap()["record"].clone()
}

fn validator() -> &'static jsonschema::Validator {
    static VALIDATOR: LazyLock<jsonschema::Validator> = LazyLock::new(|| {
        jsonschema::validator_for(&serde_json::from_str(JSON_SCHEMA).unwrap()).unwrap()
    });
    &VALIDATOR
}

fn decode(v: &Value) -> Result<Record, ContractError> {
    Record::from_json(&serde_json::to_vec(v).unwrap())
}

fn assert_accepted(body: &Value) {
    assert!(validator().is_valid(body), "schema rejected {body}");
    assert!(decode(body).is_ok(), "Rust rejected {body}");
}

fn assert_rejected(body: &Value) {
    assert!(!validator().is_valid(body), "schema accepted {body}");
    assert!(decode(body).is_err(), "Rust accepted {body}");
}

fn assert_round_trip(body: &Value) {
    assert!(validator().is_valid(body));
    let encoded = decode(body).unwrap().to_json().unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&encoded).unwrap(), *body);
}

fn assert_semantic_errors(row: &Value, changes: impl IntoIterator<Item = (&'static str, Value)>) {
    for (field, value) in changes {
        let mut invalid = row.clone();
        invalid["event"][field] = value;
        assert!(validator().is_valid(&invalid));
        assert!(decode(&invalid).is_err());
    }
}

fn historical_eose_row() -> Value {
    let mut row = fixture("recording_started");
    row["event"] = json!({
        "type": "subscription_eose_repaired",
        "receiver": "account",
        "trigger": "notification_lag",
        "lags": 1,
        "awaiting_relays": 5,
        "complete_relays": 1,
        "reissued_relays": 2,
        "reissued_earlier_relays": 1,
        "failed_relays": 1,
        "follow_up_scheduled": true,
        "dropped_before": 0
    });
    row
}

#[test]
fn historical_eose_round_trips() {
    let row = historical_eose_row();
    assert_round_trip(&row);
    assert_semantic_errors(&row, [("lags", json!(0)), ("failed_relays", json!(2))]);
}

fn native_reassessment_row() -> Value {
    let mut row = fixture("recording_started");
    row["event"] = json!({
        "type": "recovery_obligation_reassessed",
        "attempt_serial": 4,
        "cause": "subscription_replay",
        "obligation_ref": "0000000000000000000000000000000000000000000000000000000000000000",
        "obligation_revision": 2,
        "verdict": "satisfied",
        "next_attempt": "not_needed",
        "progress": "progressed",
        "scopes_total": 1,
        "scopes_certified": 0,
        "park_after_quiet_passes": 3
    });
    row
}

#[test]
fn native_replay_cause_round_trips_without_history_certification() {
    for (verdict, next_attempt, progress) in [
        ("satisfied", "not_needed", "progressed"),
        ("deferred", "paced_retry", "unserved"),
        ("retired", "not_needed", "quiet"),
    ] {
        let mut row = native_reassessment_row();
        row["event"]["verdict"] = json!(verdict);
        row["event"]["next_attempt"] = json!(next_attempt);
        row["event"]["progress"] = json!(progress);
        assert_round_trip(&row);
    }
    assert_semantic_errors(
        &native_reassessment_row(),
        [
            ("scopes_certified", json!(1)),
            ("verdict", json!("closed_below_window")),
            ("progress", json!("window_certified")),
        ],
    );
    // Existing history predicates retain their historical v5 interpretation.
    let mut history = native_reassessment_row();
    history["event"]["cause"] = json!("incremental_history");
    history["event"]["scopes_certified"] = json!(1);
    assert_accepted(&history);
}

fn unproven_history_notice_row() -> Value {
    let mut row = fixture("recording_started");
    row["event"] = json!({
        "type": "recovery_need_changed",
        "cause": "unproven_history",
        "change": "notice_shown",
        "obligation_ref": "0000000000000000000000000000000000000000000000000000000000000000",
        "obligation_revision": 3
    });
    row
}

#[test]
fn unproven_history_notices_round_trip_without_a_charge_or_goal() {
    for change in ["notice_shown", "notice_dismissed"] {
        let mut row = unproven_history_notice_row();
        row["event"]["change"] = json!(change);
        assert_round_trip(&row);
    }
    assert_semantic_errors(
        &unproven_history_notice_row(),
        [("charged", json!(4)), ("bound", json!("unbounded"))],
    );
}

#[test]
fn all_contract_fixtures_round_trip_through_rust_and_schema() {
    let schema = validator();
    let mut kinds = std::collections::BTreeSet::new();
    for f in fixtures() {
        let body = &f["record"];
        assert!(
            schema.is_valid(body),
            "schema rejected {}: {:?}",
            f["name"],
            schema.iter_errors(body).collect::<Vec<_>>()
        );
        let record = decode(body).unwrap_or_else(|e| panic!("{}: {e}", f["name"]));
        let encoded = record.to_json().unwrap();
        assert!(encoded.len() <= MAX_BODY_BYTES);
        assert_eq!(serde_json::from_slice::<Value>(&encoded).unwrap(), *body);
        assert_eq!(Record::from_json(&encoded).unwrap(), record);
        kinds.insert(body["event"]["type"].as_str().unwrap());
    }
    let schema: Value = serde_json::from_str(JSON_SCHEMA).unwrap();
    let catalog = schema["$defs"]["Event"]["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| !r["$ref"].as_str().unwrap().contains("OperationalEvent_"))
        .map(|r| {
            let name = r["$ref"].as_str().unwrap().rsplit('/').next().unwrap();
            schema["$defs"][name]["properties"]["type"]["const"]
                .as_str()
                .unwrap()
        })
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(kinds, catalog);
    assert_eq!(kinds.len(), 18);
}

#[test]
fn noncanonical_enum_shapes_are_rejected_by_rust_and_schema() {
    let schema = validator();
    let mut basis_kinds = std::collections::BTreeSet::new();
    for f in fixtures() {
        let Some(kind) = f["record"].pointer("/event/basis/kind") else {
            continue;
        };
        let kind = kind
            .as_str()
            .unwrap_or_else(|| panic!("{} has a non-string basis fixture", f["name"]));
        basis_kinds.insert(kind);
        for index in 0..=2 {
            let mut body = f["record"].clone();
            *body.pointer_mut("/event/basis/kind").unwrap() = json!(index);
            assert!(
                !schema.is_valid(&body),
                "schema accepted numeric basis tag {index} in {}",
                f["name"]
            );
            let error = decode(&body).expect_err("Rust accepted numeric basis tag");
            assert_eq!(error.to_string(), "invalid v5 record shape or scalar");
        }
    }
    assert_eq!(
        basis_kinds,
        std::collections::BTreeSet::from(["founding", "commit", "unavailable"])
    );

    for (name, path, alias) in [
        ("prepared_founding", "/event/type", json!(0)),
        ("prepared_founding", "/event/mode", json!({"founding":null})),
        (
            "prepared_founding",
            "/event/construction",
            json!({"constructed":null}),
        ),
        (
            "selection_failed",
            "/event/failure_stage",
            json!({"selection":null}),
        ),
        (
            "prepared_founding",
            "/producer/build_profile",
            json!({"debug":null}),
        ),
        (
            "prepared_founding",
            "/producer/platform",
            json!({"macos":null}),
        ),
        (
            "publish_finished",
            "/event/results/0/status",
            json!({"acknowledged":null}),
        ),
    ] {
        let mut body = fixture(name);
        *body.pointer_mut(path).unwrap() = alias;
        assert!(!schema.is_valid(&body), "schema accepted {name} {path}");
        let error = decode(&body).expect_err("Rust accepted enum alias");
        assert_eq!(error.to_string(), "invalid v5 record shape or scalar");
    }
}

#[test]
fn equivalent_json_representations_remain_valid() {
    let schema = validator();
    let record = fixture("prepared_founding");
    let canonical = serde_json::to_string(&record).unwrap();
    let escaped = canonical.replacen("\"founding\"", "\"fou\\u006eding\"", 1);
    assert_ne!(escaped, canonical);
    let fields = record.as_object().unwrap();
    let reversed_keys = format!(
        "{{{}}}",
        fields
            .iter()
            .rev()
            .map(|(key, value)| format!(
                "{}:{}",
                serde_json::to_string(key).unwrap(),
                serde_json::to_string(value).unwrap()
            ))
            .collect::<Vec<_>>()
            .join(",")
    );
    for body in [format!(" \t{canonical}\t "), escaped, reversed_keys] {
        let value: Value = serde_json::from_str(&body).unwrap();
        assert!(schema.is_valid(&value));
        let decoded = Record::from_json(body.as_bytes()).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&decoded.to_json().unwrap()).unwrap(),
            value
        );
    }
}

#[test]
fn every_object_field_is_required_and_unknown_fields_are_rejected() {
    fn check(value: &Value, root: &Value, path: &str, name: &Value) {
        let rejects = |body: &Value, mutation: &str| {
            assert!(
                !validator().is_valid(body),
                "schema accepted missing/unknown field in {name}"
            );
            assert!(decode(body).is_err(), "Rust accepted {mutation} in {name}");
        };
        match value {
            Value::Object(map) => {
                let mut extra = root.clone();
                extra.pointer_mut(path).unwrap()["forbidden_private_detail"] =
                    json!("CANARY_PRIVATE_VALUE");
                rejects(&extra, &format!("{path}/unknown"));
                for (key, child) in map {
                    let mut missing = root.clone();
                    missing
                        .pointer_mut(path)
                        .unwrap()
                        .as_object_mut()
                        .unwrap()
                        .remove(key);
                    let child_path = format!("{path}/{key}");
                    rejects(&missing, &format!("{child_path} missing"));
                    check(child, root, &child_path, name);
                }
            }
            Value::Array(items) => {
                for (i, child) in items.iter().enumerate() {
                    check(child, root, &format!("{path}/{i}"), name);
                }
            }
            _ => {}
        }
    }
    for f in fixtures() {
        check(&f["record"], &f["record"], "", &f["name"]);
    }
}

#[test]
fn forbidden_success_combinations_are_rejected_by_both_layers() {
    let schema = validator();
    for (name, path, value) in [
        (
            "prepared_founding",
            "/event/basis",
            json!({"kind":"commit","commit_ref":"c".repeat(64)}),
        ),
        (
            "prepared_invite",
            "/event/basis",
            json!({"kind":"unavailable"}),
        ),
        ("prepared_founding", "/event/outer_event_ref", Value::Null),
        (
            "prepared_founding",
            "/event/key_package_event_ref",
            Value::Null,
        ),
        ("prepared_founding", "/group_ref", Value::Null),
        ("selection_failed", "/event/retention", json!("committed")),
        (
            "selection_failed",
            "/event/reason",
            json!("retention_failed"),
        ),
        ("publish_started", "/event/required_acks", json!(0)),
        ("publish_started", "/event/target_count", json!(0)),
        (
            "publish_finished",
            "/event/results/0/failure_kind",
            json!("possibly_exposed"),
        ),
        (
            "publish_rejected",
            "/event/results/0/failure_kind",
            Value::Null,
        ),
        (
            "publish_rejected",
            "/event/retained_state",
            json!("completed"),
        ),
        ("local_replay", "/event/endpoint_ref", json!("e".repeat(64))),
        ("unwrapped", "/event/rumor_event_ref", Value::Null),
        ("unwrap_rejected", "/event/reason", json!("unwrap_failed")),
        (
            "unwrap_rejected",
            "/event/key_package_event_ref",
            json!("f".repeat(64)),
        ),
        ("unwrap_failed", "/event/reason", json!("invalid_signature")),
        (
            "unwrap_failed",
            "/event/rumor_event_ref",
            json!("f".repeat(64)),
        ),
        (
            "unwrap_failed",
            "/event/key_package_event_ref",
            json!("f".repeat(64)),
        ),
        (
            "unwrap_failed",
            "/event/reason",
            json!("missing_key_package"),
        ),
        ("joined", "/event/engine_commit", json!("unknown")),
        ("joined", "/group_ref", Value::Null),
        ("joined", "/event/epoch", Value::Null),
        ("join_rejected", "/event/engine_commit", json!("committed")),
        ("join_rejected", "/event/reason", json!("duplicate")),
        ("app_pending", "/event/compute", json!("failed")),
        ("app_failed", "/event/invite_state", json!("accepted")),
        (
            "app_confirmed",
            "/event/invite_state",
            json!("pending_confirmation"),
        ),
        ("baseline", "/event/epoch", Value::Null),
        ("baseline", "/event/members/0/admin", Value::Null),
        (
            "added_leaves",
            "/event/members/0/add_leaf_not_after",
            json!(1_796_083_200),
        ),
        ("added_leaves", "/event/members_complete", json!(false)),
        ("baseline_partial", "/event/limitations", json!([])),
        ("baseline_partial", "/event/members_complete", json!(true)),
        ("baseline_failed", "/event/epoch", json!("0")),
    ] {
        let mut body = fixture(name);
        *body.pointer_mut(path).unwrap() = value;
        assert!(!schema.is_valid(&body), "schema accepted {name} {path}");
        assert!(decode(&body).is_err(), "Rust accepted {name} {path}");
    }
}

/// Rules JSON Schema cannot express: the added-leaf list is sorted by member
/// with no repeats, and the row names its group.
#[test]
fn added_leaves_are_sorted_unique_and_group_scoped() {
    let body = fixture("added_leaves");
    assert_accepted(&body);

    let mut empty = body.clone();
    empty["event"]["members"] = json!([]);
    assert!(decode(&empty).is_ok(), "an empty list means no such leaf");

    let member = body["event"]["members"][0].clone();
    let mut ordered = body.clone();
    let mut second = member.clone();
    second["member_ref"] = json!("f".repeat(64));
    ordered["event"]["members"] = json!([member, second]);
    assert_accepted(&ordered);
    ordered["event"]["members"]
        .as_array_mut()
        .unwrap()
        .reverse();
    assert!(validator().is_valid(&ordered));
    assert_eq!(
        decode(&ordered).unwrap_err().to_string(),
        "members must be bounded, sorted and unique"
    );

    let mut repeated = body.clone();
    repeated["event"]["members"] = json!([member.clone(), member]);
    assert!(
        decode(&repeated).is_err(),
        "Rust accepted a repeated member"
    );

    let mut account_scoped = body;
    account_scoped["group_ref"] = Value::Null;
    assert_rejected(&account_scoped);
}

#[test]
fn unwrap_result_reason_sets_are_closed_in_rust_and_schema() {
    let rejected = ["wrong_recipient", "invalid_signature", "invalid_encoding"];
    let failed = ["unwrap_failed", "internal_failed", "unclassified"];
    for (name, allowed) in [("unwrap_rejected", rejected), ("unwrap_failed", failed)] {
        let mut body = fixture(name);
        for reason in rejected.into_iter().chain(failed) {
            body["event"]["reason"] = json!(reason);
            if allowed.contains(&reason) {
                assert_accepted(&body);
            } else {
                assert_rejected(&body);
            }
        }
        for invalid in [Value::Null, json!("unknown")] {
            body["event"]["reason"] = invalid;
            assert_rejected(&body);
        }
    }
}

#[test]
fn semantic_count_and_identity_rules_supplement_json_schema() {
    for (name, path, value) in [
        ("publish_started", "/event/target_count", json!(2)),
        (
            "publish_finished",
            "/event/accepted_this_attempt_count",
            json!(2),
        ),
        ("publish_finished", "/event/accepted_total_count", json!(0)),
        ("publish_finished", "/event/required_acks", json!(2)),
        ("publish_rejected", "/event/accepted_total_count", json!(1)),
        ("baseline", "/event/member_count", json!(2)),
        ("baseline_partial", "/event/member_count", json!(0)),
    ] {
        let mut body = fixture(name);
        // Partial empty subset with total zero is not inherently inconsistent; supply one member.
        if name == "baseline_partial" {
            body["event"]["members"] = fixture("baseline")["event"]["members"].clone();
        }
        *body.pointer_mut(path).unwrap() = value;
        assert!(decode(&body).is_err(), "accepted {name} {path}");
    }
    let mut body = fixture("publish_finished");
    let mut result = body["event"]["results"][0].clone();
    result["status"] = json!("failed");
    result["failure_kind"] = json!("possibly_exposed");
    body["event"]["results"]
        .as_array_mut()
        .unwrap()
        .push(result);
    assert!(
        decode(&body).is_err(),
        "same endpoint cannot have two result entries"
    );
}

#[test]
fn incomplete_publication_keeps_discarded_ack_counts_unknown() {
    let mut body = fixture("publish_finished");
    body["event"]["results_complete"] = json!(false);
    body["event"]["accepted_this_attempt_count"] = Value::Null;
    body["event"]["accepted_total_count"] = Value::Null;
    body["event"]["policy"] = json!("unknown");
    body["event"]["retained_state"] = json!("pending");
    assert_accepted(&body);
    for policy in ["met", "unmet"] {
        let mut invalid = body.clone();
        invalid["event"]["policy"] = json!(policy);
        assert_rejected(&invalid);
    }
    let mut false_complete = body;
    false_complete["event"]["results_complete"] = json!(true);
    assert!(decode(&false_complete).is_err());
}

#[test]
fn opened_baseline_inventory_reports_the_actual_64_group_selection() {
    let body = fixture("baseline_inventory");
    assert_accepted(&body);
    let mut enabled = body.clone();
    enabled["event"]["reason"] = json!("audit_enabled");
    assert_accepted(&enabled);
    for (path, value) in [
        ("/event/reason", json!("created")),
        ("/group_ref", fixture("baseline")["group_ref"].take()),
    ] {
        let mut invalid = body.clone();
        *invalid.pointer_mut(path).unwrap() = value;
        assert_rejected(&invalid);
    }

    let mut false_selection = body.clone();
    false_selection["event"]["selected_group_count"] = json!(63);
    false_selection["event"]["omitted_by_limit_count"] = json!(2);
    assert!(decode(&false_selection).is_err());

    for (field, value) in [
        ("eligible_group_count", Value::Null),
        ("failed_read_count", json!(65)),
    ] {
        let mut invalid = body.clone();
        invalid["event"][field] = value;
        assert_rejected(&invalid);
    }
}

#[test]
fn canonical_integer_strings_and_strict_json_boundaries() {
    let schema = validator();
    for text in [
        "0",
        "01",
        "+1",
        "-1",
        "1.0",
        "1e3",
        "18446744073709551616",
        "1\n",
    ] {
        let mut v = fixture("observed");
        v["seq"] = json!(text);
        assert!(!schema.is_valid(&v), "schema accepted seq {text:?}");
        assert!(decode(&v).is_err());
    }
    for text in ["18446744073709551615", "9007199254740993"] {
        let mut v = fixture("observed");
        v["seq"] = json!(text);
        assert_accepted(&v);
    }
    for text in ["-9223372036854775808", "9223372036854775807", "0"] {
        let mut v = fixture("observed");
        v["wall_time_ms"] = json!(text);
        assert_accepted(&v);
    }
    for text in [
        "-0",
        "9223372036854775808",
        "-9223372036854775809",
        "00",
        "+1",
    ] {
        let mut v = fixture("observed");
        v["wall_time_ms"] = json!(text);
        assert_rejected(&v);
    }
    let body = serde_json::to_string(&fixture("observed")).unwrap();
    for bad in [
        body.replacen("\"seq\":", "\"seq\":\"1\",\"seq\":", 1),
        body.replace("\"type\":", "\"type\":\"welcome_observed\",\"type\":"),
        body.replace("\"fetch_id\":", "\"fetch_id\":null,\"fetch_id\":"),
        body.replace("\"host_build\":", "\"host_build\":null,\"host_build\":"),
        format!("{body}\n"),
        format!("{body}{{}}"),
        format!("{}{body}", " ".repeat(MAX_BODY_BYTES)),
        body.replace("\"mono_us\":\"0\"", "\"mono_us\":NaN"),
    ] {
        assert!(Record::from_json(bad.as_bytes()).is_err());
    }
    assert!(Record::from_json(&[0xff]).is_err());
    let mut count = serde_json::to_string(&fixture("publish_started")).unwrap();
    count = count.replace("\"required_acks\":1", "\"required_acks\":1.0");
    assert!(
        Record::from_json(count.as_bytes()).is_err(),
        "integer-valued floats are not count syntax"
    );
}

#[test]
fn maximum_shapes_fit_and_overflow_is_not_silently_trimmed() {
    let schema = validator();
    let mut v = fixture("baseline");
    v["seq"] = json!(u64::MAX.to_string());
    v["mono_us"] = v["seq"].clone();
    v["wall_time_ms"] = json!(i64::MIN.to_string());
    v["producer"]["mdk_revision"] = json!("f".repeat(64));
    v["producer"]["host_build"] = json!("X".repeat(64));
    v["event"]["members"] = (0..MAX_MEMBERS)
        .map(|i| json!({"member_ref":format!("{i:064x}"),"admin":false}))
        .collect();
    v["event"]["member_count"] = json!(MAX_MEMBERS);
    assert!(schema.is_valid(&v));
    let record = decode(&v).unwrap();
    assert!(record.to_json().unwrap().len() < MAX_BODY_BYTES);
    let extra = json!({"member_ref":format!("{:064x}", MAX_MEMBERS),"admin":true});
    v["event"]["members"].as_array_mut().unwrap().push(extra);
    v["event"]["member_count"] = json!(MAX_MEMBERS + 1);
    assert_rejected(&v);
    let mut v = fixture("publish_finished");
    v["event"]["results"] = (0..MAX_ENDPOINTS).map(|i| json!({"endpoint_ref":format!("{i:064x}"),"status":"failed","failure_kind":"retryable_unavailable","rejection_category":"auth-required"})).collect();
    v["event"]["accepted_this_attempt_count"] = json!(0);
    v["event"]["accepted_total_count"] = json!(u32::MAX);
    assert!(schema.is_valid(&v));
    assert!(decode(&v).unwrap().to_json().unwrap().len() < MAX_BODY_BYTES);
    let mut extra = v["event"]["results"][0].clone();
    extra["endpoint_ref"] = json!(format!("{MAX_ENDPOINTS:064x}"));
    v["event"]["results"].as_array_mut().unwrap().push(extra);
    assert!(!schema.is_valid(&v));
    assert_eq!(
        decode(&v).unwrap_err().to_string(),
        "results must be bounded, sorted and endpoint-unique"
    );
}

#[test]
fn domain_separated_references_match_portable_vectors() {
    let vectors: Vec<Value> =
        serde_json::from_str(include_str!("fixtures/v5/references.json")).unwrap();
    for v in vectors {
        let bytes = hex::decode(v["input_hex"].as_str().unwrap()).unwrap();
        let actual: String = match v["kind"].as_str().unwrap() {
            "group" => GroupRef::from_group_id(&bytes).unwrap().into(),
            "member" => MemberRef::from_member_identity(&bytes).unwrap().into(),
            "nostr_event" => {
                NostrEventRef::from_validated_event_id(&bytes.try_into().unwrap()).into()
            }
            "engine_message" => EngineMessageRef::from_message_id(&bytes).unwrap().into(),
            _ => unreachable!(),
        };
        assert_eq!(actual, v["expected"]);
    }
    let endpoints: Vec<Value> =
        serde_json::from_str(include_str!("fixtures/v5/endpoints.json")).unwrap();
    for v in endpoints {
        assert_eq!(
            EndpointRef::from_normalized_url(v["normalized"].as_str().unwrap())
                .unwrap()
                .as_str(),
            v["expected"].as_str().unwrap()
        );
    }
    assert!(GroupRef::from_group_id(&[]).is_err());
    assert_ne!(
        GroupRef::from_group_id(&[1; 32]).unwrap().as_str(),
        MemberRef::from_member_identity(&[1; 32]).unwrap().as_str()
    );
}

#[test]
fn diagnostics_never_echo_rejected_input() {
    let mut v = fixture("observed");
    v["producer"]["host_build"] = json!("PRIVATE_SECRET /arbitrary/path");
    let error = decode(&v).unwrap_err();
    assert!(!error.to_string().contains("PRIVATE_SECRET"));
    assert!(!format!("{error:?}").contains("PRIVATE_SECRET"));
}

#[test]
fn scalar_encodings_and_count_ranges_agree_with_schema() {
    for (path, value) in [
        ("/source_ref", json!("A".repeat(32))),
        ("/session_id", json!("0".repeat(31))),
        ("/event/receive_id", json!("g".repeat(32))),
        ("/event/outer_event_ref", json!("0".repeat(63))),
        ("/producer/mdk_revision", json!("f".repeat(41))),
        ("/producer/host_build", json!("x".repeat(65))),
        ("/producer/host_build", json!("")),
        ("/producer/host_build", json!("build/secret")),
        ("/seq", json!(1)),
        ("/mono_us", json!("-1")),
        ("/wall_time_ms", json!("1.1")),
        ("/schema_version", json!("marmot-forensics-audit/v4")),
        ("/event/acquisition", json!("guessed")),
    ] {
        let mut body = fixture("observed");
        *body.pointer_mut(path).unwrap() = value;
        assert_rejected(&body);
    }
    for value in [json!(-1), json!(4294967296_u64), json!(1.5), json!("1")] {
        let mut body = fixture("publish_started");
        body["event"]["accepted_before_count"] = value;
        assert_rejected(&body);
    }
    let mut body = fixture("publish_started");
    body["event"]["accepted_before_count"] = json!(u32::MAX);
    assert_accepted(&body);
}

#[test]
fn publication_endpoint_classifications_match_nostr_owner_contract() {
    let schema = validator();
    let kinds = [
        None,
        Some("not_exposed"),
        Some("possibly_exposed"),
        Some("retryable_unavailable"),
        Some("terminal_rejected"),
    ];
    let categories = [
        None,
        Some("duplicate"),
        Some("pow"),
        Some("blocked"),
        Some("rate-limited"),
        Some("invalid"),
        Some("error"),
        Some("unsupported"),
        Some("auth-required"),
        Some("restricted"),
    ];
    for (status, fixture_name) in [
        ("acknowledged", "publish_finished"),
        ("failed", "publish_rejected"),
    ] {
        let mut body = fixture(fixture_name);
        body["event"]["results"][0]["status"] = json!(status);
        for kind in kinds {
            for category in categories {
                // The source owner accepts duplicate replies before classifying failures.
                // Enumerate every status/kind/category combination, including forbidden pairs.
                let expected = matches!(
                    (status, kind, category),
                    ("acknowledged", None, None | Some("duplicate"))
                        | ("failed", Some("not_exposed"), None)
                        | ("failed", Some("possibly_exposed"), None | Some("error"))
                        | (
                            "failed",
                            Some("retryable_unavailable"),
                            None | Some("rate-limited" | "auth-required"),
                        )
                        | (
                            "failed",
                            Some("terminal_rejected"),
                            Some("pow" | "blocked" | "invalid" | "unsupported" | "restricted"),
                        )
                );
                body["event"]["results"][0]["failure_kind"] = json!(kind);
                body["event"]["results"][0]["rejection_category"] = json!(category);
                assert_eq!(
                    schema.is_valid(&body),
                    expected,
                    "schema: {status}/{kind:?}/{category:?}"
                );
                assert_eq!(
                    decode(&body).is_ok(),
                    expected,
                    "Rust: {status}/{kind:?}/{category:?}"
                );
            }
        }
    }
}

#[test]
fn lifecycle_and_app_outcome_shapes_reject_false_scope_and_counts() {
    let mut unknown_partial_count = fixture("app_update_outcome");
    unknown_partial_count["event"]["compute"] = json!("failed");
    unknown_partial_count["event"]["transaction"] = json!("unknown");
    unknown_partial_count["event"]["failure_stage"] = json!("projection");
    unknown_partial_count["event"]["failure_reason"] = json!("projection");
    unknown_partial_count["event"]["affected_group_count"] = Value::Null;
    assert_accepted(&unknown_partial_count);
    let mut computed_but_not_committed = fixture("app_update_outcome");
    computed_but_not_committed["event"]["transaction"] = json!("not_committed");
    computed_but_not_committed["event"]["failure_stage"] = json!("transaction");
    computed_but_not_committed["event"]["failure_reason"] = json!("storage");
    assert_accepted(&computed_but_not_committed);
    let reject = |body: Value| {
        assert!(decode(&body).is_err(), "Rust accepted invalid {body}");
        // JSON Schema cannot express addition of independent decimal-string
        // counts; the Rust and receiver semantic parsers enforce that case.
        if body["event"]["type"] != "runtime_publication_outcome"
            || body["event"]["accepted_by_broadcast"] != "2"
        {
            assert!(
                !validator().is_valid(&body),
                "schema accepted invalid {body}"
            );
        }
    };
    let scoped = |name| {
        let mut body = fixture(name);
        body["group_ref"] =
            json!("1e50a718a6a13c6bac32359e1bdadfacb0a3e41845081b0dfdeb197bfb648b10");
        reject(body);
    };
    let invalid = |name, field: &str, value| {
        let mut body = fixture(name);
        body["event"][field] = value;
        reject(body);
    };
    scoped("recording_started");
    invalid(
        "recording_started",
        "limitations",
        json!(["best_effort_local_writes"]),
    );
    invalid("capture_loss", "write_failed_attempts", json!("0"));
    invalid("app_update_outcome", "failure_stage", json!("projection"));
    let mut committed_failure = fixture("app_update_outcome");
    committed_failure["event"]["compute"] = json!("failed");
    committed_failure["event"]["failure_stage"] = json!("transaction");
    committed_failure["event"]["failure_reason"] = json!("storage");
    reject(committed_failure);
    invalid(
        "runtime_publication_outcome",
        "accepted_by_broadcast",
        json!("2"),
    );
    scoped("runtime_publication_outcome");
    invalid(
        "app_update_outcome",
        "message_ref",
        json!("wss://private.example"),
    );
}

/// A withdrawn Welcome carries an oversized size class exactly when it was
/// refused as too large, and both new Welcome rows name their group, in Rust
/// and in the schema alike, as a receiver porting the rules needs.
#[test]
fn withdrawn_and_size_rows_are_group_scoped_and_pair_size_with_reason() {
    let schema = validator();
    let reject = |name: &str, body: &Value| {
        assert!(decode(body).is_err(), "Rust accepted {name}");
        assert!(!schema.is_valid(body), "schema accepted {name}");
    };
    for (name, size) in [
        ("welcome_withdrawn_too_large", Value::Null),
        ("welcome_withdrawn_superseded", json!("under_64_kib")),
    ] {
        let mut body = fixture(name);
        body["event"]["oversized_size_class"] = size;
        reject(name, &body);
    }
    for name in [
        "welcome_withdrawn_superseded",
        "welcome_withdrawn_too_large",
        "welcome_event_size",
    ] {
        let mut account_scoped = fixture(name);
        account_scoped["group_ref"] = Value::Null;
        reject(name, &account_scoped);
    }
}

#[test]
fn sibling_recovery_phase2_trigger_and_reasons_round_trip() {
    for (role, stage, trigger, reason) in [
        ("requester", "probe_sent", Some("automatic"), None),
        (
            "requester",
            "refused",
            Some("automatic"),
            Some("automatic_budget_exhausted"),
        ),
        (
            "coordinator",
            "refused",
            None,
            Some("group_commit_rate_cap"),
        ),
    ] {
        let mut row = fixture("recording_started");
        row["group_ref"] =
            json!("1e50a718a6a13c6bac32359e1bdadfacb0a3e41845081b0dfdeb197bfb648b10");
        let mut event = json!({
            "type": "sibling_recovery_changed",
            "role": role,
            "stage": stage,
            "request_ref": "0000000000000000000000000000000000000000000000000000000000000000"
        });
        if let Some(trigger) = trigger {
            event["trigger"] = json!(trigger);
        }
        if let Some(reason) = reason {
            event["outcome_reason"] = json!(reason);
        }
        row["event"] = event;
        assert_round_trip(&row);
    }
}

#[test]
fn attachment_upload_and_download_outcomes_round_trip_and_enforce_contract() {
    let schema = validator();
    let endpoint_ref =
        marmot_forensics::v5::EndpointRef::from_normalized_url("https://blossom.example/").unwrap();
    let group_ref = json!("1e50a718a6a13c6bac32359e1bdadfacb0a3e41845081b0dfdeb197bfb648b10");

    let valid_upload_success = json!({
        "type": "attachment_upload_outcome",
        "endpoint_ref": endpoint_ref.as_str(),
        "stage": "verify",
        "outcome": "succeeded",
        "http_status_class": "2xx",
        "byte_size_bucket": "from_64_to_256_kib",
        "duration_ms": 120
    });
    let valid_upload_encrypt_fail = json!({
        "type": "attachment_upload_outcome",
        "stage": "encrypt",
        "outcome": "failed",
        "failure_category": "crypto",
        "byte_size_bucket": "under_64_kib",
        "duration_ms": 4
    });
    let valid_download_complete = json!({
        "type": "attachment_download_outcome",
        "endpoint_ref": endpoint_ref.as_str(),
        "outcome": "completed",
        "http_status_class": "2xx",
        "retry_count": 0,
        "duration_ms": 88
    });
    let valid_download_retained = json!({
        "type": "attachment_download_outcome",
        "outcome": "completed",
        "retry_count": 0,
        "duration_ms": 2
    });
    let valid_download_fail = json!({
        "type": "attachment_download_outcome",
        "endpoint_ref": endpoint_ref.as_str(),
        "outcome": "terminal_failure",
        "failure_category": "integrity_mismatch",
        "http_status_class": "2xx",
        "retry_count": 1,
        "duration_ms": 310
    });

    for event in [
        valid_upload_success,
        valid_upload_encrypt_fail,
        valid_download_complete,
        valid_download_retained,
        valid_download_fail,
    ] {
        let mut row = fixture("recording_started");
        row["group_ref"] = group_ref.clone();
        row["event"] = event;
        assert!(schema.is_valid(&row), "schema rejected valid row: {row}");
        assert_round_trip(&row);
    }

    // Raw URLs, unprotected endpoint_url aliases, and inconsistent combinations
    // must be rejected.
    let invalid_cases = [
        json!({
            "type": "attachment_upload_outcome",
            "endpoint_url": "https://blossom.example/",
            "stage": "http",
            "outcome": "failed",
            "failure_category": "server_error",
            "http_status_class": "5xx",
            "byte_size_bucket": "under_64_kib",
            "duration_ms": 10
        }),
        json!({
            "type": "attachment_upload_outcome",
            "endpoint_ref": "https://blossom.example/",
            "stage": "http",
            "outcome": "failed",
            "failure_category": "server_error",
            "http_status_class": "5xx",
            "byte_size_bucket": "under_64_kib",
            "duration_ms": 10
        }),
        json!({
            "type": "attachment_upload_outcome",
            "endpoint_ref": endpoint_ref.as_str(),
            "stage": "verify",
            "outcome": "succeeded",
            "failure_category": "other",
            "http_status_class": "2xx",
            "byte_size_bucket": "under_64_kib",
            "duration_ms": 10
        }),
        json!({
            "type": "attachment_upload_outcome",
            "endpoint_ref": endpoint_ref.as_str(),
            "stage": "auth",
            "outcome": "failed",
            "failure_category": "auth_signing",
            "http_status_class": "4xx",
            "byte_size_bucket": "under_64_kib",
            "duration_ms": 10
        }),
        json!({
            "type": "attachment_download_outcome",
            "endpoint_ref": endpoint_ref.as_str(),
            "outcome": "completed",
            "failure_category": "timeout",
            "retry_count": 0,
            "duration_ms": 10
        }),
        json!({
            "type": "attachment_download_outcome",
            "endpoint_ref": endpoint_ref.as_str(),
            "outcome": "completed",
            "http_status_class": "5xx",
            "retry_count": 0,
            "duration_ms": 10
        }),
    ];

    for event in invalid_cases {
        let mut row = fixture("recording_started");
        row["group_ref"] = group_ref.clone();
        row["event"] = event;
        assert!(
            decode(&row).is_err(),
            "decoder must reject invalid row: {row}"
        );
    }
}
