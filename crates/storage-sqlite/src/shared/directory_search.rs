//! Streaming directory search. SQL filters in primary-key order before its
//! cap; explicit-ID reads evaluate the same rule entirely in Rust.

use crate::base::text_search::text_search_rank;
use rusqlite::{Connection, functions::FunctionFlags};
use serde::de::{DeserializeOwned, IgnoredAny};
use std::borrow::Cow;

pub(super) const SCAN_SQL: &str = "SELECT account_id_hex, npub, profile_json FROM directory_users
    WHERE marmot_directory_search_rank(profile_json, npub, account_id_hex, ?1) < 18
    ORDER BY account_id_hex LIMIT ?2";

pub(super) struct Evaluation {
    pub(super) created_at: Option<u64>,
    pub(super) rank: u8,
    pub(super) malformed: bool,
}

pub(super) fn evaluate(
    profile: Option<&str>,
    npub: &str,
    account_id: &str,
    query: &str,
) -> Evaluation {
    let mut rank =
        (text_search_rank(npub, query) * 6 + 4).min(text_search_rank(account_id, query) * 6 + 5);
    let fields = profile.and_then(profile_fields);
    let created_at = fields.as_ref().and_then(|fields| match fields[4] {
        None => Some(0),
        Some(token) => token.parse::<u64>().ok(),
    });
    if let Some(fields) = fields.filter(|_| created_at.is_some()) {
        for (index, field) in fields[..4].iter().enumerate() {
            let quality = field
                .and_then(search_text)
                .map_or(3, |value| text_search_rank(&value, query));
            rank = rank.min(quality * 6 + index as u8);
        }
    }
    Evaluation {
        created_at,
        rank,
        malformed: profile.is_some() && created_at.is_none(),
    }
}

pub(super) fn register(conn: &Connection) -> rusqlite::Result<()> {
    conn.create_scalar_function(
        "marmot_directory_search_rank",
        4,
        FunctionFlags::SQLITE_UTF8
            | FunctionFlags::SQLITE_DETERMINISTIC
            | FunctionFlags::SQLITE_INNOCUOUS,
        |ctx| {
            let profile = ctx.get_raw(0);
            let profile = profile_text(profile);
            Ok(evaluate(
                profile,
                ctx.get_raw(1).as_str()?,
                ctx.get_raw(2).as_str()?,
                ctx.get_raw(3).as_str()?,
            )
            .rank)
        },
    )
}

// Non-TEXT values are malformed rather than a query error. An empty string
// retains that distinction from SQL NULL through evaluation and projection.
pub(super) fn profile_text(value: rusqlite::types::ValueRef<'_>) -> Option<&str> {
    match value {
        rusqlite::types::ValueRef::Null => None,
        rusqlite::types::ValueRef::Text(bytes) => Some(std::str::from_utf8(bytes).unwrap_or("")),
        _ => Some(""),
    }
}

// SQLite counts the root container toward JSON_MAX_DEPTH (1000). Ignore
// brackets inside strings, including escaped quotes, while bounding nesting.
fn within_sqlite_depth(input: &str) -> bool {
    let mut depth = 0usize;
    let mut quoted = false;
    let mut escaped = false;
    for byte in input.bytes() {
        if quoted {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = false;
            }
        } else {
            match byte {
                b'"' => quoted = true,
                b'{' | b'[' => {
                    depth += 1;
                    if depth > 1000 {
                        return false;
                    }
                }
                b'}' | b']' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
    }
    true
}

fn whitespace(input: &str) -> &str {
    input.trim_start_matches([' ', '\t', '\r', '\n'])
}

fn token<T: DeserializeOwned>(input: &str) -> Option<(T, &str, &str)> {
    let mut stream = serde_json::Deserializer::from_str(input).into_iter::<T>();
    let value = stream.next()?.ok()?;
    let (raw, remaining) = input.split_at(stream.byte_offset());
    Some((value, raw, remaining))
}

/// Keep the first occurrence of each field, matching SQLite json_extract.
/// IgnoredAny validates each value without allocating an entire JSON tree or
/// losing the timestamp's lexical form (e.g. 1e0 and -0 are not u64 tokens).
fn profile_fields(input: &str) -> Option<[Option<&str>; 5]> {
    if !within_sqlite_depth(input) {
        return None;
    }
    let mut input = whitespace(input).strip_prefix('{')?;
    let mut fields = [None; 5];
    if let Some(end) = whitespace(input).strip_prefix('}') {
        return whitespace(end).is_empty().then_some(fields);
    }
    loop {
        let (_, key, end) = token::<IgnoredAny>(whitespace(input))?;
        if !key.starts_with('"') {
            return None;
        }
        // SQLite accepts unpaired surrogate escapes in JSON. Such an unknown
        // key must not discard the rest of an otherwise readable profile.
        let key = serde_json::from_str::<String>(key).ok();
        let value = whitespace(whitespace(end).strip_prefix(':')?);
        let (_, raw, end) = token::<IgnoredAny>(value)?;
        if let Some(index) = ["name", "nip05", "display_name", "about", "created_at"]
            .iter()
            .position(|field| Some(*field) == key.as_deref())
            && fields[index].is_none()
        {
            fields[index] = Some(raw);
        }
        let end = whitespace(end);
        if let Some(end) = end.strip_prefix('}') {
            return whitespace(end).is_empty().then_some(fields);
        }
        input = whitespace(end.strip_prefix(',')?);
    }
}

fn search_text(raw: &str) -> Option<Cow<'_, str>> {
    match raw.as_bytes().first()? {
        b'"' => serde_json::from_str::<String>(raw).ok().map(Cow::Owned),
        b'{' | b'[' => {
            // SQLite returns objects/arrays as compact JSON text, preserving
            // member order, number spelling and string escapes.
            let mut quoted = false;
            let mut escaped = false;
            Some(Cow::Owned(
                raw.chars()
                    .filter(|&ch| {
                        if quoted {
                            if escaped {
                                escaped = false;
                            } else if ch == '\\' {
                                escaped = true;
                            } else if ch == '"' {
                                quoted = false;
                            }
                            true
                        } else if ch == '"' {
                            quoted = true;
                            true
                        } else {
                            !matches!(ch, ' ' | '\t' | '\r' | '\n')
                        }
                    })
                    .collect(),
            ))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::super::SqliteSharedStorage;
    use super::*;
    use rusqlite::params;

    #[test]
    fn profile_scan_streams_and_id_reads_skip_sql_ranking() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let store = SqliteSharedStorage::in_memory().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        {
            let conn = store.lock().unwrap();
            let plan = conn
                .prepare(&format!("EXPLAIN QUERY PLAN {SCAN_SQL}"))
                .unwrap()
                .query_map(
                    params!["alice", super::super::PUBLIC_DIRECTORY_USERS_MAX as i64],
                    |row| row.get::<_, String>(3),
                )
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            assert!(
                plan.iter()
                    .all(|line| !line.contains("MATERIALIZE") && !line.contains("TEMP B-TREE")),
                "{plan:?}"
            );
            conn.execute_batch(
                "WITH RECURSIVE n(x) AS (VALUES(0) UNION ALL SELECT x+1 FROM n WHERE x < 10000)
                INSERT INTO directory_users(account_id_hex, npub, profile_json, relay_lists_json)
                SELECT printf('%064x', x), 'npub-alice', '{\"name\":\"Alice\"}', '{}' FROM n;",
            )
            .unwrap();
            let observed = calls.clone();
            conn.create_scalar_function(
                "marmot_directory_search_rank",
                4,
                FunctionFlags::SQLITE_UTF8,
                move |ctx| {
                    observed.fetch_add(1, Ordering::Relaxed);
                    Ok(evaluate(
                        Some(ctx.get_raw(0).as_str()?),
                        ctx.get_raw(1).as_str()?,
                        ctx.get_raw(2).as_str()?,
                        ctx.get_raw(3).as_str()?,
                    )
                    .rank)
                },
            )
            .unwrap();
        }
        let rows = store.public_directory_profiles("alice", &[]).unwrap();
        assert_eq!(rows.len(), 10000);
        assert_eq!(
            calls.swap(0, Ordering::Relaxed),
            10000,
            "the cap must stop evaluation"
        );
        let rows = store
            .public_directory_profiles("unmatched", &[format!("{:064x}", 10000)])
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].2, 18);
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }

    /// The oracle is the SQL from 09b06b859, before #3807. Pin timestamp
    /// tokens, duplicate-field order, JSON field types and malformed counts.
    #[test]
    fn profile_evaluation_matches_original_sql_semantics() {
        let store = SqliteSharedStorage::in_memory().unwrap();
        let conn = store.lock().unwrap();
        conn.create_scalar_function(
            "marmot_is_valid_u64",
            1,
            FunctionFlags::SQLITE_UTF8,
            |ctx| {
                Ok(ctx
                    .get_raw(0)
                    .as_str()
                    .ok()
                    .is_some_and(|s| s.parse::<u64>().is_ok()))
            },
        )
        .unwrap();
        for (index, json) in [
            None,
            Some("{"),
            Some("null"),
            Some("[]"),
            Some("42"),
            Some("\"Alice\""),
            Some(r#"{"name":"Alice"}"#),
            Some(r#"{"name":"Alice","created_at":0}"#),
            Some(r#"{"name":"Alice","created_at":18446744073709551615}"#),
            Some(r#"{"name":"Alice","created_at":18446744073709551616}"#),
            Some(r#"{"name":"Alice","created_at":null}"#),
            Some(r#"{"name":"Alice","created_at":"42"}"#),
            Some(r#"{"name":"Alice","created_at":-1}"#),
            Some(r#"{"name":"Alice","created_at":-0}"#),
            Some(r#"{"name":"Alice","created_at":1.0}"#),
            Some(r#"{"name":"Alice","created_at":1e0}"#),
            Some(r#"{"name":"Alice","created_at":true}"#),
            Some(r#"{"name":"Alice","created_at":{}}"#),
            Some(r#"{"name":"Alice","created_at":[]}"#),
            Some(r#"{"name":42,"about":true}"#),
            Some(r#"{"name":{"z":1,"a":"Alice"},"nip05":["Alice",2]}"#),
            Some(r#"{"name":"A\u006cice","display_name":"ALICE","created_at":17}"#),
            Some(r#"{"name":"Alice","name":"ignored","created_at":7,"created_at":null}"#),
            Some(r#"{"name":"Alice","created_at":null,"created_at":7}"#),
            Some(r#" { "created_at": 42 , "name": "Alice" } "#),
            Some(r#"{"name":"Alice","other":1e9999}"#),
            Some(r#"{"name":"Alice","creat\u0065d_at":7}"#),
            Some(r#"{"name":{"b":[1e+1,"\u006c"],"a":2}}"#),
            Some(r#"{"\ud800":"ignored","name":"Alice"}"#),
            Some(r#"{"name":"Alice",}"#),
            Some(r#"{"name":"Alice"} garbage"#),
        ]
        .into_iter()
        .enumerate()
        {
            let id = format!("{index:064x}");
            conn.execute("INSERT INTO directory_users(account_id_hex, npub, profile_json, relay_lists_json) VALUES(?1, 'npub-alice', ?2, '{}')", params![&id, json]).unwrap();
            for query in ["alice", "17", "\"z\":1", "\\u006c"] {
                let expected = conn
                    .query_row(LEGACY_SQL, params![query, &id], |row| {
                        Ok((
                            row.get::<_, Option<String>>(2)?,
                            row.get::<_, Option<String>>(3)?
                                .and_then(|s| s.parse::<u64>().ok()),
                            row.get::<_, u8>(4)?,
                            row.get::<_, bool>(5)?,
                        ))
                    })
                    .unwrap();
                let actual = evaluate(json, "npub-alice", &id, query);
                assert_eq!(
                    (actual.created_at, actual.rank, actual.malformed),
                    (expected.1, expected.2, expected.3),
                    "{json:?}, {query}"
                );
                // The shared helper is also the explicit-ID path's projection.
                let raw_profile = if actual.malformed {
                    None
                } else {
                    json.map(str::to_owned)
                };
                assert_eq!(raw_profile, expected.0, "{json:?}");
            }
        }
        drop(conn);
        // Empirically pin bundled SQLite's exact root-inclusive depth limit,
        // and exercise both real projections for non-TEXT storage classes.
        use rusqlite::types::Value;
        let nested = |depth: usize| {
            format!(
                "{{\"name\":\"Alice\",\"other\":{}0{}}}",
                "[".repeat(depth - 1),
                "]".repeat(depth - 1)
            )
        };
        for (index, (value, valid)) in [
            (Value::Text(nested(1000)), true),
            (Value::Text(nested(1001)), false),
            (Value::Blob(vec![0xff, 0x00]), false),
            (Value::Integer(42), false),
            (Value::Real(1.5), false),
        ]
        .into_iter()
        .enumerate()
        {
            let id = format!("{:064x}", 100 + index);
            let expected = {
                let conn = store.lock().unwrap();
                if index < 2 {
                    let json_valid: bool = conn
                        .query_row("SELECT json_valid(?1)", [&value], |row| row.get(0))
                        .unwrap();
                    assert_eq!(json_valid, valid, "depth {}", 1000 + index);
                }
                conn.execute("DELETE FROM directory_users", []).unwrap();
                conn.execute("INSERT INTO directory_users(account_id_hex, npub, profile_json, relay_lists_json) VALUES(?1, 'npub-alice', ?2, '{}')", params![&id, &value]).unwrap();
                conn.query_row(LEGACY_SQL, params!["alice", &id], |row| {
                    Ok((
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, Option<String>>(3)?
                            .and_then(|s| s.parse::<u64>().ok()),
                        row.get::<_, u8>(4)?,
                        row.get::<_, bool>(5)?,
                    ))
                })
                .unwrap()
            };
            assert_eq!(expected.3, !valid);
            for ids in [vec![], vec![id.clone()]] {
                let actual = store.public_directory_profiles("alice", &ids).unwrap();
                assert_eq!(actual.len(), 1);
                assert_eq!(
                    (&actual[0].0.profile_json, actual[0].1, actual[0].2),
                    (&expected.0, expected.1, expected.2),
                    "case {index}, IDs {ids:?}"
                );
            }
            let conn = store.lock().unwrap();
            let raw = conn
                .query_row("SELECT profile_json FROM directory_users", [], |row| {
                    Ok(profile_text(row.get_ref(0)?).map(str::to_owned))
                })
                .unwrap();
            assert_eq!(
                evaluate(raw.as_deref(), "npub-alice", &id, "alice").malformed,
                expected.3
            );
        }
    }

    const LEGACY_SQL: &str = r#"SELECT account_id_hex, npub, profile_json, created_at_token,
                        search_rank, malformed_profile
                 FROM (
                     SELECT account_id_hex,
                            npub,
                            CASE WHEN profile_valid THEN profile_json ELSE NULL END AS profile_json,
                            CASE WHEN profile_valid THEN created_at_token ELSE NULL END AS created_at_token,
                            CASE WHEN profile_valid
                                 THEN min(
                                     marmot_search_rank(json_extract(profile_json, '$.name'), ?1) * 6,
                                     marmot_search_rank(json_extract(profile_json, '$.nip05'), ?1) * 6 + 1,
                                     marmot_search_rank(json_extract(profile_json, '$.display_name'), ?1) * 6 + 2,
                                     marmot_search_rank(json_extract(profile_json, '$.about'), ?1) * 6 + 3,
                                     identity_rank
                                 )
                                 ELSE identity_rank
                            END AS search_rank,
                            (profile_json IS NOT NULL AND NOT profile_valid) AS malformed_profile
                     FROM (
                         SELECT account_id_hex,
                                npub,
                                profile_json,
                                created_at_token,
                                (created_at_token IS NOT NULL
                                 AND marmot_is_valid_u64(created_at_token)) AS profile_valid,
                                identity_rank
                         FROM (
                             SELECT account_id_hex,
                                    npub,
                                    profile_json,
                                    CASE
                                        WHEN profile_json IS NULL THEN NULL
                                        WHEN NOT json_valid(profile_json) THEN 'invalid'
                                        WHEN json_type(profile_json) != 'object' THEN 'invalid'
                                        ELSE COALESCE(profile_json -> '$.created_at', '0')
                                    END AS created_at_token,
                                    min(
                                        marmot_search_rank(npub, ?1) * 6 + 4,
                                        marmot_search_rank(account_id_hex, ?1) * 6 + 5
                                    ) AS identity_rank
                             FROM directory_users
                             WHERE account_id_hex = ?2
                         )
                     )
                 )
                 "#;
}
