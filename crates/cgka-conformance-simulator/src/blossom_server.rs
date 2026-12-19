//! Loopback BUD-02 Blossom HTTP server for offline simulator and runtime tests.
//!
//! Supports `PUT /upload`, `GET /<sha256>`, `HEAD /<sha256>`, and
//! `DELETE /<sha256>` with kind-24242 Nostr authorization verification,
//! SHA-256 integrity checks, fault-injection toggles, and aggregate operation
//! metrics. Designed to bind loopback by default so harness and multi-process
//! tests never dial live production Blossom hosts.

use std::collections::HashMap;
use std::io;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nostr::prelude::{Event as NostrEvent, Timestamp};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};

const MAX_REQUEST_HEAD_BYTES: usize = 16 * 1024;
const MAX_BLOSSOM_BODY_BYTES: usize = 64 * 1024 * 1024;
const CONNECTION_IO_TIMEOUT: Duration = Duration::from_secs(30);
const BUD02_AUTH_KIND: u16 = 24242;
const BUD02_MAX_EXPIRATION_WINDOW_SECS: u64 = 900;

/// One recorded HTTP request handled by [`LoopbackBlossomServer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlossomOpLog {
    pub method: String,
    pub path: String,
    pub sha256: String,
    pub content_type: Option<String>,
    pub status: u16,
    pub size: usize,
}

/// Aggregate request and storage counters for [`LoopbackBlossomServer`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoopbackBlossomMetrics {
    pub put_count: usize,
    pub get_count: usize,
    pub head_count: usize,
    pub delete_count: usize,
    pub failed_count: usize,
    pub blob_count: usize,
}

#[derive(Default)]
struct BlossomState {
    base_url: String,
    base_path: String,
    blobs: HashMap<String, Vec<u8>>,
    fail_uploads: bool,
    fail_gets: bool,
    fail_heads: bool,
    fail_deletes: bool,
    ops: Vec<BlossomOpLog>,
}

/// Reusable offline BUD-02 Blossom test server.
pub struct LoopbackBlossomServer {
    base_url: String,
    state: Arc<Mutex<BlossomState>>,
    task: JoinHandle<()>,
}

impl Drop for LoopbackBlossomServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl LoopbackBlossomServer {
    /// Start a loopback Blossom server bound to `127.0.0.1:0` with no path prefix.
    pub async fn start() -> io::Result<Self> {
        Self::start_with_prefix("").await
    }

    /// Start a loopback Blossom server bound to `127.0.0.1:0` under `prefix`.
    pub async fn start_with_prefix(prefix: &str) -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        Self::from_listener(listener, None, prefix)
    }

    /// Serve Blossom requests from an existing [`TcpListener`].
    ///
    /// When `advertise_base_url` is `None`, descriptor URLs use
    /// `http://<listener_local_addr><prefix>`.
    pub fn from_listener(
        listener: TcpListener,
        advertise_base_url: Option<String>,
        prefix: &str,
    ) -> io::Result<Self> {
        let local_addr = listener.local_addr()?;
        let normalized_prefix = normalize_prefix(prefix);
        let base_url = match advertise_base_url {
            Some(url) => format!("{}{}", url.trim().trim_end_matches('/'), normalized_prefix),
            None => format!("http://{local_addr}{normalized_prefix}"),
        };
        let state = Arc::new(Mutex::new(BlossomState {
            base_url: base_url.clone(),
            base_path: normalized_prefix,
            ..BlossomState::default()
        }));
        let state_bg = Arc::clone(&state);
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else {
                            break;
                        };
                        let st = Arc::clone(&state_bg);
                        connections.spawn(async move {
                            let _ = tokio::time::timeout(
                                CONNECTION_IO_TIMEOUT,
                                serve_connection(stream, st),
                            )
                            .await;
                        });
                    }
                    Some(_) = connections.join_next(), if !connections.is_empty() => {}
                }
            }
        });
        Ok(Self {
            base_url,
            state,
            task,
        })
    }

    /// Base HTTP URL to pass into `MarmotDeployment::new_group_media_endpoints`.
    pub fn url(&self) -> &str {
        &self.base_url
    }

    pub fn set_fail_uploads(&self, fail: bool) {
        self.state.lock().expect("blossom state lock").fail_uploads = fail;
    }

    pub fn set_fail_gets(&self, fail: bool) {
        self.state.lock().expect("blossom state lock").fail_gets = fail;
    }

    pub fn set_fail_heads(&self, fail: bool) {
        self.state.lock().expect("blossom state lock").fail_heads = fail;
    }

    pub fn set_fail_deletes(&self, fail: bool) {
        self.state.lock().expect("blossom state lock").fail_deletes = fail;
    }

    pub fn has_blob(&self, sha256_hex: &str) -> bool {
        self.state
            .lock()
            .expect("blossom state lock")
            .blobs
            .contains_key(sha256_hex)
    }

    pub fn evict_blob(&self, sha256_hex: &str) -> Option<Vec<u8>> {
        self.state
            .lock()
            .expect("blossom state lock")
            .blobs
            .remove(sha256_hex)
    }

    pub fn blob_count(&self) -> usize {
        self.state.lock().expect("blossom state lock").blobs.len()
    }

    pub fn metrics(&self) -> LoopbackBlossomMetrics {
        let state = self.state.lock().expect("blossom state lock");
        let mut metrics = LoopbackBlossomMetrics {
            blob_count: state.blobs.len(),
            ..LoopbackBlossomMetrics::default()
        };
        for op in &state.ops {
            match op.method.as_str() {
                "PUT" => metrics.put_count += 1,
                "GET" => metrics.get_count += 1,
                "HEAD" => metrics.head_count += 1,
                "DELETE" => metrics.delete_count += 1,
                _ => {}
            }
            if op.status >= 400 {
                metrics.failed_count += 1;
            }
        }
        metrics
    }

    pub fn ops(&self) -> Vec<BlossomOpLog> {
        self.state.lock().expect("blossom state lock").ops.clone()
    }
}

fn normalize_prefix(prefix: &str) -> String {
    let trimmed = prefix.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    }
}

fn strip_prefix_and_query<'a>(raw_path: &'a str, base_path: &str) -> Option<&'a str> {
    let without_query = raw_path.split('?').next().unwrap_or(raw_path);
    if base_path.is_empty() {
        Some(without_query)
    } else {
        without_query.strip_prefix(base_path)
    }
}

fn extract_sha256_segment(relative_path: &str) -> Option<&str> {
    let trimmed = relative_path.strip_prefix('/')?;
    if trimmed.is_empty() || trimmed.contains('/') {
        return None;
    }
    let candidate = trimmed.strip_suffix(".bin").unwrap_or(trimmed);
    let is_sha256 = candidate.len() == 64
        && candidate
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    is_sha256.then_some(candidate)
}

fn validate_blossom_auth(
    header_val: &str,
    expected_action: &str,
    expected_sha: &str,
) -> Result<(), &'static str> {
    let encoded = header_val
        .strip_prefix("Nostr ")
        .ok_or("missing Nostr auth scheme")?;
    let raw = decode_base64(encoded.trim()).ok_or("invalid base64 auth payload")?;
    let event: NostrEvent = serde_json::from_slice(&raw).map_err(|_| "invalid BUD-02 JSON")?;
    event.verify().map_err(|_| "invalid BUD-02 signature")?;
    if event.kind.as_u16() != BUD02_AUTH_KIND {
        return Err("unexpected BUD-02 event kind");
    }
    let mut found_t = None;
    let mut found_x = None;
    let mut found_exp = None;
    for tag in event.tags.iter() {
        let slice = tag.as_slice();
        match slice.first().map(String::as_str) {
            Some("t") => found_t = slice.get(1).map(String::as_str),
            Some("x") => found_x = slice.get(1).map(String::as_str),
            Some("expiration") => {
                found_exp = slice.get(1).and_then(|v| v.parse::<u64>().ok());
            }
            _ => {}
        }
    }
    if found_t != Some(expected_action) {
        return Err("BUD-02 action mismatch");
    }
    if found_x != Some(expected_sha) {
        return Err("BUD-02 sha256 mismatch");
    }
    let exp = found_exp.ok_or("missing BUD-02 expiration")?;
    let created = event.created_at.as_secs();
    let now = Timestamp::now().as_secs();
    if created > now
        || exp <= created
        || exp <= now
        || exp > created.saturating_add(BUD02_MAX_EXPIRATION_WINDOW_SECS)
    {
        return Err("invalid BUD-02 expiration window");
    }
    Ok(())
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let mut bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.is_empty() {
        return None;
    }
    match bytes.len() % 4 {
        0 => {}
        1 => return None,
        2 => {
            if bytes.contains(&b'=') {
                return None;
            }
            bytes.extend_from_slice(b"==");
        }
        3 => {
            if bytes.contains(&b'=') {
                return None;
            }
            bytes.push(b'=');
        }
        _ => unreachable!(),
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let mut chunks = bytes.as_chunks::<4>().0.iter().peekable();
    while let Some(chunk) = chunks.next() {
        let is_last = chunks.peek().is_none();
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (idx, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                if !is_last || idx < 2 || (idx == 2 && chunk[3] != b'=') {
                    return None;
                }
                pad += 1;
                vals[idx] = 0;
            } else {
                if pad > 0 {
                    return None;
                }
                vals[idx] = base64_value(b)?;
            }
        }
        if (pad == 2 && (vals[1] & 0x0f) != 0) || (pad == 1 && (vals[2] & 0x03) != 0) {
            return None;
        }
        let triple = (u32::from(vals[0]) << 18)
            | (u32::from(vals[1]) << 12)
            | (u32::from(vals[2]) << 6)
            | u32::from(vals[3]);
        out.push(((triple >> 16) & 0xff) as u8);
        if pad < 2 {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if pad == 0 {
            out.push((triple & 0xff) as u8);
        }
    }
    Some(out)
}

fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

async fn write_empty_response(stream: &mut TcpStream, status_line: &str) {
    let response =
        format!("HTTP/1.1 {status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

async fn serve_connection(mut stream: TcpStream, state: Arc<Mutex<BlossomState>>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        match stream.read(&mut tmp).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if buf.len() > MAX_REQUEST_HEAD_BYTES {
                    write_empty_response(&mut stream, "431 Request Header Fields Too Large").await;
                    return;
                }
            }
        }
    };
    let head_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head_str.lines();
    let Some(req_line) = lines.next() else {
        return;
    };
    let mut req_parts = req_line.split_whitespace();
    let (Some(method), Some(raw_path)) = (req_parts.next(), req_parts.next()) else {
        write_empty_response(&mut stream, "400 Bad Request").await;
        return;
    };
    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let content_len = match headers.get("content-length") {
        Some(raw) => match raw.parse::<usize>() {
            Ok(len) => len,
            Err(_) => {
                write_empty_response(&mut stream, "400 Bad Request").await;
                return;
            }
        },
        None => 0,
    };
    if content_len > MAX_BLOSSOM_BODY_BYTES {
        write_empty_response(&mut stream, "413 Payload Too Large").await;
        return;
    }
    if headers
        .get("expect")
        .is_some_and(|value| value.eq_ignore_ascii_case("100-continue"))
    {
        let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
    }
    while buf.len() < header_end + content_len {
        let Ok(n) = stream.read(&mut tmp).await else {
            return;
        };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = buf[header_end..header_end + content_len].to_vec();

    let (base_url, base_path) = {
        let st = state.lock().expect("blossom state lock");
        (st.base_url.clone(), st.base_path.clone())
    };
    let Some(relative_path) = strip_prefix_and_query(raw_path, &base_path) else {
        record_op(&state, method, raw_path, "", None, 404, body.len());
        write_empty_response(&mut stream, "404 Not Found").await;
        return;
    };

    match method {
        "PUT" => {
            if relative_path != "/upload" {
                record_op(&state, method, raw_path, "", None, 404, body.len());
                write_empty_response(&mut stream, "404 Not Found").await;
                return;
            }
            let sha_hex = hex::encode(Sha256::digest(&body));
            let content_type = headers.get("content-type").cloned();
            if let Some(declared_sha) = headers.get("x-sha-256")
                && !declared_sha.eq_ignore_ascii_case(&sha_hex)
            {
                record_op(
                    &state,
                    method,
                    raw_path,
                    &sha_hex,
                    content_type,
                    400,
                    body.len(),
                );
                write_empty_response(&mut stream, "400 Bad Request").await;
                return;
            }
            let auth_ok = headers
                .get("authorization")
                .is_some_and(|val| validate_blossom_auth(val, "upload", &sha_hex).is_ok());
            if !auth_ok {
                record_op(
                    &state,
                    method,
                    raw_path,
                    &sha_hex,
                    content_type,
                    401,
                    body.len(),
                );
                write_empty_response(&mut stream, "401 Unauthorized").await;
                return;
            }
            let fail = state.lock().expect("blossom state lock").fail_uploads;
            if fail {
                record_op(
                    &state,
                    method,
                    raw_path,
                    &sha_hex,
                    content_type,
                    500,
                    body.len(),
                );
                write_empty_response(&mut stream, "500 Internal Server Error").await;
                return;
            }
            let uploaded = Timestamp::now().as_secs();
            let blob_type = content_type
                .clone()
                .unwrap_or_else(|| "application/octet-stream".to_owned());
            {
                let mut st = state.lock().expect("blossom state lock");
                st.blobs.insert(sha_hex.clone(), body.clone());
                st.ops.push(BlossomOpLog {
                    method: "PUT".into(),
                    path: raw_path.into(),
                    sha256: sha_hex.clone(),
                    content_type,
                    status: 200,
                    size: body.len(),
                });
            }
            let url = format!("{base_url}/{sha_hex}");
            let descriptor = serde_json::json!({
                "url": url,
                "sha256": sha_hex,
                "size": body.len(),
                "type": blob_type,
                "uploaded": uploaded,
            })
            .to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{descriptor}",
                descriptor.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
        "HEAD" => {
            let Some(sha_hex) = extract_sha256_segment(relative_path) else {
                record_op(&state, method, raw_path, "", None, 404, 0);
                write_empty_response(&mut stream, "404 Not Found").await;
                return;
            };
            let (fail, blob_len) = {
                let st = state.lock().expect("blossom state lock");
                (st.fail_heads, st.blobs.get(sha_hex).map(Vec::len))
            };
            if fail {
                record_op(&state, method, raw_path, sha_hex, None, 500, 0);
                write_empty_response(&mut stream, "500 Internal Server Error").await;
                return;
            }
            if let Some(len) = blob_len {
                record_op(&state, method, raw_path, sha_hex, None, 200, len);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            } else {
                record_op(&state, method, raw_path, sha_hex, None, 404, 0);
                write_empty_response(&mut stream, "404 Not Found").await;
            }
        }
        "GET" => {
            let Some(sha_hex) = extract_sha256_segment(relative_path) else {
                record_op(&state, method, raw_path, "", None, 404, 0);
                write_empty_response(&mut stream, "404 Not Found").await;
                return;
            };
            let (fail, stored) = {
                let st = state.lock().expect("blossom state lock");
                (st.fail_gets, st.blobs.get(sha_hex).cloned())
            };
            if fail {
                record_op(&state, method, raw_path, sha_hex, None, 500, 0);
                write_empty_response(&mut stream, "500 Internal Server Error").await;
                return;
            }
            if let Some(blob) = stored {
                record_op(&state, method, raw_path, sha_hex, None, 200, blob.len());
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    blob.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.write_all(&blob).await;
                let _ = stream.shutdown().await;
            } else {
                record_op(&state, method, raw_path, sha_hex, None, 404, 0);
                write_empty_response(&mut stream, "404 Not Found").await;
            }
        }
        "DELETE" => {
            let Some(sha_hex) = extract_sha256_segment(relative_path) else {
                record_op(&state, method, raw_path, "", None, 404, 0);
                write_empty_response(&mut stream, "404 Not Found").await;
                return;
            };
            let auth_ok = headers
                .get("authorization")
                .is_some_and(|val| validate_blossom_auth(val, "delete", sha_hex).is_ok());
            if !auth_ok {
                record_op(&state, method, raw_path, sha_hex, None, 401, 0);
                write_empty_response(&mut stream, "401 Unauthorized").await;
                return;
            }
            let fail = {
                let mut st = state.lock().expect("blossom state lock");
                if !st.fail_deletes {
                    st.blobs.remove(sha_hex);
                }
                st.fail_deletes
            };
            if fail {
                record_op(&state, method, raw_path, sha_hex, None, 500, 0);
                write_empty_response(&mut stream, "500 Internal Server Error").await;
            } else {
                record_op(&state, method, raw_path, sha_hex, None, 200, 0);
                write_empty_response(&mut stream, "200 OK").await;
            }
        }
        _ => {
            record_op(&state, method, raw_path, "", None, 405, body.len());
            write_empty_response(&mut stream, "405 Method Not Allowed").await;
        }
    }
}

fn record_op(
    state: &Arc<Mutex<BlossomState>>,
    method: &str,
    path: &str,
    sha256: &str,
    content_type: Option<String>,
    status: u16,
    size: usize,
) {
    state
        .lock()
        .expect("blossom state lock")
        .ops
        .push(BlossomOpLog {
            method: method.into(),
            path: path.into(),
            sha256: sha256.into(),
            content_type,
            status,
            size,
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr::prelude::{EventBuilder, FinalizeEvent as _, Keys, Kind, Tag};

    fn encode_base64_url_safe_no_pad(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = u32::from(chunk[0]);
            let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
            let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
            let triple = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
            }
            if chunk.len() > 2 {
                out.push(TABLE[(triple & 0x3f) as usize] as char);
            }
        }
        out
    }

    fn encode_base64(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = u32::from(chunk[0]);
            let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
            let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
            let triple = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
            out.push(if chunk.len() > 1 {
                TABLE[((triple >> 6) & 0x3f) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TABLE[(triple & 0x3f) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    fn bud02_auth_header(keys: &Keys, action: &str, sha256_hex: &str) -> String {
        let now = Timestamp::now().as_secs();
        let event = EventBuilder::new(Kind::Custom(BUD02_AUTH_KIND), format!("{action} blob"))
            .tags([
                Tag::parse(["t", action]).unwrap(),
                Tag::parse(["x", sha256_hex]).unwrap(),
                Tag::parse(["expiration", &(now + 300).to_string()]).unwrap(),
            ])
            .finalize(keys)
            .unwrap();
        let encoded = encode_base64(serde_json::to_string(&event).unwrap().as_bytes());
        format!("Nostr {encoded}")
    }

    async fn raw_http(url_base: &str, request: &[u8]) -> (u16, Vec<u8>) {
        let addr = url_base
            .strip_prefix("http://")
            .unwrap()
            .split('/')
            .next()
            .unwrap();
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(request).await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = std::str::from_utf8(&resp[..split]).unwrap();
        let status = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        (status, resp[split + 4..].to_vec())
    }

    #[tokio::test]
    async fn put_head_get_delete_and_fault_toggles_work_over_loopback() {
        let server = LoopbackBlossomServer::start().await.unwrap();
        let keys = Keys::generate();
        let payload = b"synthetic-external-ratchet-tree-ciphertext".to_vec();
        let sha_hex = hex::encode(Sha256::digest(&payload));

        // Upload fails when upload fault toggle is active.
        server.set_fail_uploads(true);
        let auth_put = bud02_auth_header(&keys, "upload", &sha_hex);
        let mut put_req = format!(
            "PUT /upload HTTP/1.1\r\nHost: localhost\r\nAuthorization: {auth_put}\r\nContent-Type: application/octet-stream\r\nX-SHA-256: {sha_hex}\r\nContent-Length: {}\r\n\r\n",
            payload.len()
        )
        .into_bytes();
        put_req.extend_from_slice(&payload);
        let (status, _) = raw_http(server.url(), &put_req).await;
        assert_eq!(status, 500);
        assert!(!server.has_blob(&sha_hex));

        // Upload succeeds once toggle clears and validates BUD-02 auth.
        server.set_fail_uploads(false);
        let (status, body) = raw_http(server.url(), &put_req).await;
        assert_eq!(status, 200);
        let desc: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(desc["sha256"].as_str(), Some(sha_hex.as_str()));
        assert_eq!(desc["size"].as_u64(), Some(payload.len() as u64));
        assert_eq!(desc["type"].as_str(), Some("application/octet-stream"));
        assert!(desc["uploaded"].as_u64().is_some_and(|ts| ts > 0));
        assert_eq!(
            desc["url"].as_str(),
            Some(format!("{}/{sha_hex}", server.url()).as_str())
        );
        assert!(server.has_blob(&sha_hex));

        // HEAD succeeds, then fails under fail_heads.
        let head_req = format!("HEAD /{sha_hex} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        let (status, body) = raw_http(server.url(), head_req.as_bytes()).await;
        assert_eq!(status, 200);
        assert!(body.is_empty());
        server.set_fail_heads(true);
        let (status, _) = raw_http(server.url(), head_req.as_bytes()).await;
        assert_eq!(status, 500);
        server.set_fail_heads(false);

        // GET succeeds, then fails under fail_gets.
        let get_req = format!("GET /{sha_hex} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        let (status, body) = raw_http(server.url(), get_req.as_bytes()).await;
        assert_eq!(status, 200);
        assert_eq!(body, payload);
        server.set_fail_gets(true);
        let (status, _) = raw_http(server.url(), get_req.as_bytes()).await;
        assert_eq!(status, 500);
        server.set_fail_gets(false);

        // DELETE rejects missing auth and removes blob with valid BUD-02 auth.
        let unauth_delete = format!("DELETE /{sha_hex} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        let (status, _) = raw_http(server.url(), unauth_delete.as_bytes()).await;
        assert_eq!(status, 401);
        assert!(server.has_blob(&sha_hex));

        let auth_delete = bud02_auth_header(&keys, "delete", &sha_hex);
        let delete_req = format!(
            "DELETE /{sha_hex} HTTP/1.1\r\nHost: localhost\r\nAuthorization: {auth_delete}\r\n\r\n"
        );
        let (status, _) = raw_http(server.url(), delete_req.as_bytes()).await;
        assert_eq!(status, 200);
        assert!(!server.has_blob(&sha_hex));

        let metrics = server.metrics();
        assert_eq!(metrics.put_count, 2);
        assert_eq!(metrics.head_count, 2);
        assert_eq!(metrics.get_count, 2);
        assert_eq!(metrics.delete_count, 2);
        assert_eq!(metrics.failed_count, 4);
        assert_eq!(metrics.blob_count, 0);
    }

    #[tokio::test]
    async fn put_requires_fresh_auth_and_accepts_unpadded_url_safe_base64_lengths() {
        assert_eq!(decode_base64(""), None);
        assert_eq!(decode_base64("A"), None);
        assert_eq!(decode_base64("Y=I"), None);
        assert_eq!(decode_base64("YR"), None);
        assert_eq!(decode_base64("YR=="), None);
        assert_eq!(decode_base64("YQ").as_deref(), Some(b"a".as_slice()));
        assert_eq!(decode_base64("YWI").as_deref(), Some(b"ab".as_slice()));
        assert_eq!(decode_base64("YWJj").as_deref(), Some(b"abc".as_slice()));

        let server = LoopbackBlossomServer::start().await.unwrap();
        let keys = Keys::generate();
        let payload = b"bud02-unpadded-url-safe-auth-test".to_vec();
        let sha_hex = hex::encode(Sha256::digest(&payload));

        // PUT without Authorization header must fail closed with 401.
        let mut unauth_put = format!(
            "PUT /upload HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/octet-stream\r\nX-SHA-256: {sha_hex}\r\nContent-Length: {}\r\n\r\n",
            payload.len()
        )
        .into_bytes();
        unauth_put.extend_from_slice(&payload);
        let (status, _) = raw_http(server.url(), &unauth_put).await;
        assert_eq!(status, 401);
        assert!(!server.has_blob(&sha_hex));

        // PUT with expired BUD-02 token (exp > created_at, but exp <= now) must return 401.
        let now = Timestamp::now().as_secs();
        let expired_event = EventBuilder::new(Kind::Custom(BUD02_AUTH_KIND), "expired upload")
            .custom_created_at(Timestamp::from(now.saturating_sub(120)))
            .tags([
                Tag::parse(["t", "upload"]).unwrap(),
                Tag::parse(["x", &sha_hex]).unwrap(),
                Tag::parse(["expiration", &now.saturating_sub(10).to_string()]).unwrap(),
            ])
            .finalize(&keys)
            .unwrap();
        let expired_auth = format!(
            "Nostr {}",
            encode_base64_url_safe_no_pad(
                serde_json::to_string(&expired_event).unwrap().as_bytes()
            )
        );
        let mut expired_put = format!(
            "PUT /upload HTTP/1.1\r\nHost: localhost\r\nAuthorization: {expired_auth}\r\nContent-Type: application/octet-stream\r\nX-SHA-256: {sha_hex}\r\nContent-Length: {}\r\n\r\n",
            payload.len()
        )
        .into_bytes();
        expired_put.extend_from_slice(&payload);
        let (status, _) = raw_http(server.url(), &expired_put).await;
        assert_eq!(status, 401);
        assert!(!server.has_blob(&sha_hex));

        // PUT with future-created BUD-02 token (created_at > now) must return 401.
        let future_created = now.saturating_add(86_400);
        let future_event = EventBuilder::new(Kind::Custom(BUD02_AUTH_KIND), "future upload")
            .custom_created_at(Timestamp::from(future_created))
            .tags([
                Tag::parse(["t", "upload"]).unwrap(),
                Tag::parse(["x", &sha_hex]).unwrap(),
                Tag::parse(["expiration", &(future_created + 300).to_string()]).unwrap(),
            ])
            .finalize(&keys)
            .unwrap();
        let future_auth = format!(
            "Nostr {}",
            encode_base64_url_safe_no_pad(serde_json::to_string(&future_event).unwrap().as_bytes())
        );
        let mut future_put = format!(
            "PUT /upload HTTP/1.1\r\nHost: localhost\r\nAuthorization: {future_auth}\r\nContent-Type: application/octet-stream\r\nX-SHA-256: {sha_hex}\r\nContent-Length: {}\r\n\r\n",
            payload.len()
        )
        .into_bytes();
        future_put.extend_from_slice(&payload);
        let (status, _) = raw_http(server.url(), &future_put).await;
        assert_eq!(status, 401);
        assert!(!server.has_blob(&sha_hex));

        // Exercise URL_SAFE_NO_PAD across all three JSON length residues (len % 4 in {0, 2, 3}),
        // matching marmot-app's Blossom auth header encoding.
        let mut seen_mod4 = std::collections::BTreeSet::new();
        for suffix in ["", "x", "xx"] {
            let content = format!("upload blob{suffix}");
            let event = EventBuilder::new(Kind::Custom(BUD02_AUTH_KIND), content)
                .tags([
                    Tag::parse(["t", "upload"]).unwrap(),
                    Tag::parse(["x", &sha_hex]).unwrap(),
                    Tag::parse(["expiration", &(now + 300).to_string()]).unwrap(),
                ])
                .finalize(&keys)
                .unwrap();
            let encoded =
                encode_base64_url_safe_no_pad(serde_json::to_string(&event).unwrap().as_bytes());
            seen_mod4.insert(encoded.len() % 4);
            let mut put_req = format!(
                "PUT /upload HTTP/1.1\r\nHost: localhost\r\nAuthorization: Nostr {encoded}\r\nContent-Type: application/octet-stream\r\nX-SHA-256: {sha_hex}\r\nContent-Length: {}\r\n\r\n",
                payload.len()
            )
            .into_bytes();
            put_req.extend_from_slice(&payload);
            let (status, _) = raw_http(server.url(), &put_req).await;
            assert_eq!(status, 200);
        }
        assert_eq!(seen_mod4, [0, 2, 3].into_iter().collect());
        assert!(server.has_blob(&sha_hex));
    }
}
