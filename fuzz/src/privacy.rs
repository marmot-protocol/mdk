//! Privacy, synthetic-data, and sanitized-report guards for fuzzing artifacts.
//!
//! Fuzz inputs, reproducers, and nightly artifacts must remain strictly
//! synthetic and capped cleanly below [`MAX_INPUT_BYTES`]. Sanitized reports
//! expose only metadata (`target`, `engine_version`, `seed`, counts, timings,
//! `input_sha256`, `input_len`, `error_class`) — never secrets, keys, IDs,
//! pubkeys, relay URLs, or payload contents.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::MAX_INPUT_BYTES;

/// Hard maximum size for static checked-in offline fixtures (`2 MiB`).
pub const MAX_FIXTURE_BYTES: usize = 2 * 1024 * 1024;

/// Sanitized single-failure summary safe for stdout and CI artifacts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedFailure {
    pub input_sha256: String,
    pub input_len: usize,
    pub error_class: String,
}

/// Sanitized campaign or replay summary safe for stdout and CI artifacts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedReport {
    pub schema_version: u32,
    pub mode: String,
    pub target: String,
    pub engine_version: String,
    pub seed: u64,
    pub workers: usize,
    pub corpus_seeds: usize,
    pub iterations: u64,
    pub elapsed_ms: u64,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<SanitizedFailure>,
}

const REPORT_REQUIRED_KEYS: &[&str] = &[
    "schema_version",
    "mode",
    "target",
    "engine_version",
    "seed",
    "workers",
    "corpus_seeds",
    "iterations",
    "elapsed_ms",
    "status",
];

const REPORT_ALLOWED_KEYS: &[&str] = &[
    "schema_version",
    "mode",
    "target",
    "engine_version",
    "seed",
    "workers",
    "corpus_seeds",
    "iterations",
    "elapsed_ms",
    "status",
    "failure",
];

const FAILURE_ALLOWED_KEYS: &[&str] = &["input_sha256", "input_len", "error_class"];

const ALLOWED_MODES: &[&str] = &["replay", "fuzz"];
const ALLOWED_TARGETS: &[&str] = &[
    "all",
    "nostr_peeler",
    "mls_ingest",
    "marmot_media_events",
    "uniffi_media",
    "marmot_markdown",
    "image_headers",
    "nip19_references",
    "attachment_sniff",
    "pq_welcome",
    "marmot_pairing",
    "app_components",
    "pq_app_wire",
];
const ALLOWED_STATUSES: &[&str] = &["ok", "failed"];
const ALLOWED_ERROR_CLASSES: &[&str] = &[
    "panic_non_string",
    "panic_bounds_check",
    "panic_arithmetic_overflow",
    "panic_unwrap",
    "panic_invariant_assertion",
    "panic_utf8_boundary",
    "panic_allocation",
    "panic_runtime",
    "timeout",
    "worker_aborted",
];

const SENSITIVE_MARKERS: &[&str] = &[
    "nsec1",
    "npub1",
    "begin private key",
    "begin openssh private key",
    "wnar_",
    "ghp_",
    "gho_",
    "authorization:",
    "bearer ",
];

const SYNTHETIC_ALLOWED_IP_LITERALS: &[&str] = &[
    "127.0.0.1",
    "[::1]",
    "localhost",
    "10.0.0.1",
    "192.168.1.1",
    "169.254.169.254",
];

/// Compute lowercase hex SHA-256 of arbitrary bytes without echoing content.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Classify a Rust `catch_unwind` payload into a low-cardinality category
/// without copying attacker-controlled strings, keys, IDs, or URLs.
#[must_use]
pub fn classify_panic_payload(payload: &(dyn std::any::Any + Send)) -> String {
    let text = if let Some(s) = payload.downcast_ref::<&str>() {
        *s
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.as_str()
    } else {
        return "panic_non_string".to_owned();
    };
    let lower = text.to_ascii_lowercase();
    if lower.contains("index out of bounds") || lower.contains("slice index") {
        "panic_bounds_check".to_owned()
    } else if lower.contains("overflow") || lower.contains("attempt to subtract") {
        "panic_arithmetic_overflow".to_owned()
    } else if lower.contains("unwrap") || lower.contains("expect") {
        "panic_unwrap".to_owned()
    } else if lower.contains("assertion") || lower.contains("assert") {
        "panic_invariant_assertion".to_owned()
    } else if lower.contains("utf-8") || lower.contains("char boundary") {
        "panic_utf8_boundary".to_owned()
    } else if lower.contains("capacity") || lower.contains("allocation") {
        "panic_allocation".to_owned()
    } else {
        "panic_runtime".to_owned()
    }
}

/// Validate one binary seed/reproducer input buffer against size limits,
/// secret markers, and live external network URLs.
pub fn check_corpus_bytes(bytes: &[u8]) -> Result<(), Vec<String>> {
    check_bytes_with_limit(bytes, MAX_INPUT_BYTES, "MAX_INPUT_BYTES")
}

/// Validate one static offline fixture buffer against size limits, secret
/// markers, and live external network URLs.
pub fn check_fixture_bytes(bytes: &[u8]) -> Result<(), Vec<String>> {
    check_bytes_with_limit(bytes, MAX_FIXTURE_BYTES, "MAX_FIXTURE_BYTES")
}

fn check_bytes_with_limit(
    bytes: &[u8],
    max_bytes: usize,
    limit_name: &str,
) -> Result<(), Vec<String>> {
    if bytes.len() > max_bytes {
        return Err(vec![format!(
            "input length {} exceeds {limit_name} ({max_bytes})",
            bytes.len()
        )]);
    }
    let mut violations = Vec::new();
    let lossy = String::from_utf8_lossy(bytes);
    let lower = lossy.to_ascii_lowercase();
    for marker in SENSITIVE_MARKERS {
        if lower.contains(marker) {
            violations.push(format!("input contains forbidden marker class '{marker}'"));
        }
    }
    for host in extract_url_hosts(&lower) {
        if !is_synthetic_host(&host) {
            violations.push(
                "input contains non-synthetic URL host (must use .example/.invalid/.test)"
                    .to_owned(),
            );
            break;
        }
    }
    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

/// Validate a file or directory tree of corpus/reproducer artifacts (`<= MAX_INPUT_BYTES`).
/// Returns the number of checked binary corpus files on success.
pub fn check_corpus_path(path: &Path) -> Result<usize, Vec<String>> {
    check_path_with_limit(path, MAX_INPUT_BYTES, "MAX_INPUT_BYTES")
}

/// Validate a file or directory tree of offline deterministic fixture files.
/// Returns the number of checked fixture files on success.
pub fn check_fixture_path(path: &Path) -> Result<usize, Vec<String>> {
    check_path_with_limit(path, MAX_FIXTURE_BYTES, "MAX_FIXTURE_BYTES")
}

fn check_path_with_limit(
    path: &Path,
    max_bytes: usize,
    limit_name: &str,
) -> Result<usize, Vec<String>> {
    if path.is_file() {
        let bytes = crate::read_file_bounded(path, max_bytes.saturating_add(1))
            .map_err(|err| vec![format!("failed reading {}: {err}", path.display())])?;
        if bytes.len() > max_bytes {
            return Err(vec![format!(
                "{}: input length exceeds {limit_name} ({max_bytes})",
                path.display()
            )]);
        }
        check_bytes_with_limit(&bytes, max_bytes, limit_name).map_err(|errs| {
            errs.into_iter()
                .map(|msg| format!("{}: {msg}", path.display()))
                .collect::<Vec<_>>()
        })?;
        return Ok(1);
    }
    if !path.is_dir() {
        return Err(vec![format!(
            "corpus path does not exist: {}",
            path.display()
        )]);
    }
    let mut stack = vec![path.to_path_buf()];
    let mut checked = 0_usize;
    let mut violations = Vec::new();
    while let Some(dir) = stack.pop() {
        let mut entries = match fs::read_dir(&dir) {
            Ok(iter) => iter.filter_map(Result::ok).collect::<Vec<_>>(),
            Err(err) => {
                violations.push(format!("failed reading {}: {err}", dir.display()));
                continue;
            }
        };
        entries.sort_by_key(|entry| entry.path());
        for entry in entries {
            let entry_path = entry.path();
            if entry_path.is_dir() {
                stack.push(entry_path);
                continue;
            }
            match check_path_with_limit(&entry_path, max_bytes, limit_name) {
                Ok(count) => checked += count,
                Err(errs) => violations.extend(errs),
            }
        }
    }
    if violations.is_empty() {
        Ok(checked)
    } else {
        Err(violations)
    }
}

/// Verify a serialized JSON report strictly matches the sanitized schema.
pub fn check_report_json(raw: &str) -> Result<(), Vec<String>> {
    let mut violations = Vec::new();
    let value: serde_json::Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(err) => return Err(vec![format!("invalid report JSON: {err}")]),
    };
    let lower = raw.to_ascii_lowercase();
    for marker in SENSITIVE_MARKERS {
        if lower.contains(marker) {
            violations.push(format!("report contains sensitive marker '{marker}'"));
        }
    }
    if !extract_url_hosts(&lower).is_empty() {
        violations.push("report must not contain URLs".to_owned());
    }
    let Some(obj) = value.as_object() else {
        violations.push("report top-level JSON must be an object".to_owned());
        return Err(violations);
    };
    for key in obj.keys() {
        if !REPORT_ALLOWED_KEYS.contains(&key.as_str()) {
            violations.push(format!("unexpected report key '{key}'"));
        }
    }
    for req in REPORT_REQUIRED_KEYS {
        if !obj.contains_key(*req) {
            violations.push(format!("missing required report key '{req}'"));
        }
    }
    if obj
        .get("schema_version")
        .and_then(serde_json::Value::as_u64)
        != Some(1)
    {
        violations.push("report schema_version must equal 1".to_owned());
    }
    check_enum_string_field(obj, "mode", ALLOWED_MODES, &mut violations);
    check_enum_string_field(obj, "target", ALLOWED_TARGETS, &mut violations);
    check_engine_version_field(obj, &mut violations);
    for int_key in [
        "seed",
        "workers",
        "corpus_seeds",
        "iterations",
        "elapsed_ms",
    ] {
        if obj
            .get(int_key)
            .and_then(serde_json::Value::as_u64)
            .is_none()
        {
            violations.push(format!(
                "report field '{int_key}' must be an unsigned integer"
            ));
        }
    }
    check_enum_string_field(obj, "status", ALLOWED_STATUSES, &mut violations);
    let status = obj.get("status").and_then(serde_json::Value::as_str);

    match obj.get("failure") {
        None | Some(serde_json::Value::Null) => {
            if status == Some("failed") {
                violations.push("failed report must include a failure object".to_owned());
            }
        }
        Some(serde_json::Value::Object(failure)) => {
            if status == Some("ok") {
                violations.push("ok report must not include a failure object".to_owned());
            }
            for key in failure.keys() {
                if !FAILURE_ALLOWED_KEYS.contains(&key.as_str()) {
                    violations.push(format!("unexpected failure key '{key}'"));
                }
            }
            for req in FAILURE_ALLOWED_KEYS {
                if !failure.contains_key(*req) {
                    violations.push(format!("missing required failure key '{req}'"));
                }
            }
            let valid_sha = failure
                .get("input_sha256")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|s| {
                    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                });
            if !valid_sha {
                violations.push(
                    "failure.input_sha256 must be a 64-character lowercase hex digest".to_owned(),
                );
            }
            if failure
                .get("input_len")
                .and_then(serde_json::Value::as_u64)
                .is_none()
            {
                violations.push("failure.input_len must be an unsigned integer".to_owned());
            }
            if !failure
                .get("error_class")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|s| ALLOWED_ERROR_CLASSES.contains(&s))
            {
                violations.push("failure.error_class must be an allowed error class".to_owned());
            }
        }
        Some(_) => {
            violations.push("report field 'failure' must be an object or null".to_owned());
        }
    }
    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

fn check_enum_string_field(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    allowed: &[&str],
    violations: &mut Vec<String>,
) {
    match obj.get(key).and_then(serde_json::Value::as_str) {
        Some(val) if allowed.contains(&val) => {}
        _ => violations.push(format!("report field '{key}' has invalid value")),
    }
}

fn check_engine_version_field(
    obj: &serde_json::Map<String, serde_json::Value>,
    violations: &mut Vec<String>,
) {
    let valid = obj
        .get("engine_version")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| {
            !s.is_empty()
                && s.len() <= 64
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'))
        });
    if !valid {
        violations.push("report field 'engine_version' has invalid format".to_owned());
    }
}

pub(crate) fn is_ignored_corpus_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    name.starts_with('.') || name.ends_with(".md")
}

fn extract_url_hosts(lower: &str) -> Vec<String> {
    let mut hosts = Vec::new();
    for scheme in ["http://", "https://", "ws://", "wss://"] {
        let mut cursor = lower;
        while let Some(idx) = cursor.find(scheme) {
            let after_scheme = &cursor[idx + scheme.len()..];
            let authority_end = after_scheme
                .find(|ch: char| {
                    matches!(ch, '/' | '?' | '#' | '"' | '\'' | ' ' | '\n' | '\r' | '\t')
                        || ch.is_control()
                })
                .unwrap_or(after_scheme.len());
            let authority = &after_scheme[..authority_end];
            let host_port = authority
                .rsplit_once('@')
                .map_or(authority, |(_, right)| right);
            let host = if host_port.starts_with('[') {
                host_port
                    .find(']')
                    .map_or(host_port, |end| &host_port[..=end])
            } else {
                host_port.split(':').next().unwrap_or("")
            };
            if !host.is_empty() {
                hosts.push(host.to_owned());
            }
            cursor = &after_scheme[authority_end..];
        }
    }
    hosts
}

fn is_synthetic_host(host: &str) -> bool {
    let trimmed = host.trim_end_matches('.');
    trimmed.ends_with(".example")
        || trimmed.ends_with(".invalid")
        || trimmed.ends_with(".test")
        || trimmed == "example"
        || trimmed == "invalid"
        || trimmed == "test"
        || SYNTHETIC_ALLOWED_IP_LITERALS.contains(&trimmed)
}
