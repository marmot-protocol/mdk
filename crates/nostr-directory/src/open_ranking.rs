//! Bounded Open Ranking profile discovery.
//!
//! The provider returns derived ranking data only: pubkeys and scores. Raw
//! profile events are hydrated separately through the directory relay plane so
//! they still receive the normal Nostr signature, freshness, and host-safety
//! checks.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use cgka_traits::app_components::reject_non_public_ip;
use reqwest::header::RETRY_AFTER;
use serde::{Deserialize, Serialize};
use tokio::time::{sleep, timeout};
use url::{Host, Url};

use super::config::HttpClientBuilder;
use crate::ids::parse_account_id_hex;

const OPEN_RANKING_TIMEOUT: Duration = Duration::from_secs(5);
const OPEN_RANKING_MAX_RESPONSE_BYTES: usize = 64 * 1024;
const OPEN_RANKING_MAX_QUERY_CHARS: usize = 512;
const OPEN_RANKING_MAX_ACCEPTED_RETRIES: usize = 3;
const OPEN_RANKING_MIN_RETRY_DELAY: Duration = Duration::from_millis(250);
pub(crate) const OPEN_RANKING_RESULT_LIMIT: usize = 20;

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RankedPubkey {
    pub(crate) account_id_hex: String,
    pub(crate) rank: f64,
}

#[derive(Serialize)]
struct SearchRequest<'a> {
    query: &'a str,
    limit: usize,
}

#[derive(Deserialize)]
struct SearchResponse {
    results: Vec<SearchResult>,
    #[serde(default)]
    ttl: Option<u64>,
}

#[derive(Deserialize)]
struct SearchResult {
    pubkey: String,
    rank: f64,
}

/// Ask a configured Open Ranking provider for ranked pubkeys.
///
/// The entire operation, including DNS and any protocol-mandated `202` retry,
/// is bounded to five seconds. Results are normalized, deduplicated, and sorted
/// locally before they cross into directory search.
pub(crate) async fn search_ranked_pubkeys(
    endpoint: &str,
    query: &str,
    http_builder: HttpClientBuilder,
) -> Result<Vec<RankedPubkey>, String> {
    let query = query.trim();
    if query.is_empty() {
        return Ok(Vec::new());
    }
    if query.chars().count() > OPEN_RANKING_MAX_QUERY_CHARS {
        return Err("Open Ranking query exceeds the protocol limit".to_owned());
    }

    timeout(
        OPEN_RANKING_TIMEOUT,
        search_ranked_pubkeys_inner(endpoint, query, http_builder),
    )
    .await
    .map_err(|_| "Open Ranking request timed out".to_owned())?
}

async fn search_ranked_pubkeys_inner(
    endpoint: &str,
    query: &str,
    http_builder: HttpClientBuilder,
) -> Result<Vec<RankedPubkey>, String> {
    let url =
        Url::parse(endpoint).map_err(|_| "Open Ranking provider URL is invalid".to_owned())?;
    let client = open_ranking_http_client(&url, http_builder).await?;
    let request = SearchRequest {
        query,
        limit: OPEN_RANKING_RESULT_LIMIT,
    };

    let mut accepted_retries = 0usize;
    loop {
        let mut response = client
            .post(url.clone())
            .json(&request)
            .send()
            .await
            .map_err(open_ranking_reqwest_error)?;
        if response.status() == reqwest::StatusCode::ACCEPTED {
            let retry_after = response
                .headers()
                .get(RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<u64>().ok())
                .ok_or_else(|| "Open Ranking 202 response omitted Retry-After".to_owned())?;
            let retry_delay = accepted_retry_delay(&mut accepted_retries, retry_after)?;
            sleep(retry_delay).await;
            continue;
        }
        if !response.status().is_success() {
            return Err(format!(
                "Open Ranking request returned HTTP {}",
                response.status().as_u16()
            ));
        }

        let body = read_limited_body(&mut response, OPEN_RANKING_MAX_RESPONSE_BYTES).await?;
        let response: SearchResponse = serde_json::from_slice(&body)
            .map_err(|_| "Open Ranking response was invalid JSON".to_owned())?;
        let _cache_hint_seconds = response.ttl;
        return validate_ranked_pubkeys(response.results);
    }
}

fn accepted_retry_delay(
    accepted_retries: &mut usize,
    retry_after_seconds: u64,
) -> Result<Duration, String> {
    if *accepted_retries >= OPEN_RANKING_MAX_ACCEPTED_RETRIES {
        return Err("Open Ranking request was never ready".to_owned());
    }
    *accepted_retries += 1;
    Ok(Duration::from_secs(retry_after_seconds).max(OPEN_RANKING_MIN_RETRY_DELAY))
}

fn validate_ranked_pubkeys(results: Vec<SearchResult>) -> Result<Vec<RankedPubkey>, String> {
    if results.len() > OPEN_RANKING_RESULT_LIMIT {
        return Err("Open Ranking response exceeded the requested limit".to_owned());
    }

    let mut ranks_by_pubkey = HashMap::<String, f64>::new();
    for result in results {
        let account_id_hex = parse_account_id_hex(&result.pubkey)
            .map_err(|_| "Open Ranking response contained an invalid pubkey".to_owned())?;
        if !result.rank.is_finite() {
            return Err("Open Ranking response contained an invalid rank".to_owned());
        }
        ranks_by_pubkey
            .entry(account_id_hex)
            .and_modify(|rank| *rank = rank.max(result.rank))
            .or_insert(result.rank);
    }

    let mut ranked = ranks_by_pubkey
        .into_iter()
        .map(|(account_id_hex, rank)| RankedPubkey {
            account_id_hex,
            rank,
        })
        .collect::<Vec<_>>();
    ranked.sort_by(|left, right| {
        right
            .rank
            .total_cmp(&left.rank)
            .then_with(|| left.account_id_hex.cmp(&right.account_id_hex))
    });
    Ok(ranked)
}

async fn open_ranking_http_client(
    url: &Url,
    http_builder: HttpClientBuilder,
) -> Result<reqwest::Client, String> {
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err("Open Ranking provider URL is unsafe".to_owned());
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "the builder is handed straight to http_builder, which applies the proxy policy"
    )]
    let builder = reqwest::Client::builder()
        .use_preconfigured_tls(transport_nostr_adapter::tls::http1_client_config());
    let mut builder = http_builder(builder)
        .map_err(str::to_owned)?
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(OPEN_RANKING_TIMEOUT)
        .read_timeout(OPEN_RANKING_TIMEOUT)
        .timeout(OPEN_RANKING_TIMEOUT)
        .no_gzip()
        .no_brotli()
        .no_zstd()
        .no_deflate();
    if let Some((domain, addresses)) = resolve_open_ranking_host(url).await? {
        builder = builder.resolve_to_addrs(&domain, &addresses);
    }
    builder
        .build()
        .map_err(|_| "failed to build Open Ranking HTTP client".to_owned())
}

async fn resolve_open_ranking_host(url: &Url) -> Result<Option<(String, Vec<SocketAddr>)>, String> {
    let host = url
        .host()
        .ok_or_else(|| "Open Ranking provider URL is missing a host".to_owned())?;
    match host {
        Host::Domain(domain) => {
            let port = url
                .port_or_known_default()
                .ok_or_else(|| "Open Ranking provider URL is missing a port".to_owned())?;
            let addresses =
                transport_nostr_adapter::network_proxy::resolve_policy_host(domain, port)
                    .await
                    .map_err(|_| "Open Ranking provider lookup failed".to_owned())?
                    .into_iter()
                    .map(|ip| std::net::SocketAddr::new(ip, port))
                    .collect::<Vec<_>>();
            if addresses.is_empty() {
                return Err("Open Ranking provider DNS lookup returned no addresses".to_owned());
            }
            for address in &addresses {
                reject_non_public_ip(address.ip(), false)
                    .map_err(|_| "Open Ranking provider resolved unsafely".to_owned())?;
            }
            Ok(Some((domain.to_ascii_lowercase(), addresses)))
        }
        Host::Ipv4(address) => {
            reject_non_public_ip(address.into(), false)
                .map_err(|_| "Open Ranking provider address is unsafe".to_owned())?;
            Ok(None)
        }
        Host::Ipv6(address) => {
            reject_non_public_ip(address.into(), false)
                .map_err(|_| "Open Ranking provider address is unsafe".to_owned())?;
            Ok(None)
        }
    }
}

async fn read_limited_body(
    response: &mut reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if response
        .content_length()
        .is_some_and(|length| length > max_bytes as u64)
    {
        return Err("Open Ranking response exceeded the size limit".to_owned());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(open_ranking_reqwest_error)? {
        let remaining = max_bytes
            .checked_sub(body.len())
            .ok_or_else(|| "Open Ranking response exceeded the size limit".to_owned())?;
        if chunk.len() > remaining {
            return Err("Open Ranking response exceeded the size limit".to_owned());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn open_ranking_reqwest_error(error: reqwest::Error) -> String {
    if let Some(status) = error.status() {
        format!("Open Ranking HTTP {}", status.as_u16())
    } else if error.is_timeout() {
        "Open Ranking request timed out".to_owned()
    } else if error.is_connect() {
        "Open Ranking connection failed".to_owned()
    } else if error.is_body() || error.is_decode() {
        "Open Ranking response body was invalid".to_owned()
    } else {
        "Open Ranking request failed".to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranked_pubkeys_are_normalized_deduplicated_and_sorted() {
        let first = "ab".repeat(32);
        let second = "11".repeat(32);
        let third = "22".repeat(32);
        let ranked = validate_ranked_pubkeys(vec![
            SearchResult {
                pubkey: first.clone(),
                rank: 0.25,
            },
            SearchResult {
                pubkey: third.clone(),
                rank: 0.5,
            },
            SearchResult {
                pubkey: first.to_ascii_uppercase(),
                rank: 0.75,
            },
            SearchResult {
                pubkey: second.clone(),
                rank: 0.5,
            },
            SearchResult {
                pubkey: first.clone(),
                rank: 0.125,
            },
        ])
        .unwrap();

        assert_eq!(
            ranked,
            vec![
                RankedPubkey {
                    account_id_hex: first,
                    rank: 0.75,
                },
                RankedPubkey {
                    account_id_hex: second,
                    rank: 0.5,
                },
                RankedPubkey {
                    account_id_hex: third,
                    rank: 0.5,
                },
            ]
        );
    }

    #[test]
    fn ranked_pubkeys_reject_invalid_provider_data() {
        let error = validate_ranked_pubkeys(vec![SearchResult {
            pubkey: "not-a-pubkey".to_owned(),
            rank: 1.0,
        }])
        .unwrap_err();
        assert_eq!(error, "Open Ranking response contained an invalid pubkey");
    }

    #[test]
    fn accepted_retries_are_bounded_and_back_off() {
        let mut retries = 0;
        assert_eq!(
            accepted_retry_delay(&mut retries, 0).unwrap(),
            OPEN_RANKING_MIN_RETRY_DELAY
        );
        assert_eq!(
            accepted_retry_delay(&mut retries, 1).unwrap(),
            Duration::from_secs(1)
        );
        assert_eq!(
            accepted_retry_delay(&mut retries, 2).unwrap(),
            Duration::from_secs(2)
        );
        assert_eq!(
            accepted_retry_delay(&mut retries, 0).unwrap_err(),
            "Open Ranking request was never ready"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn open_ranking_client_hello_offers_x25519mlkem768_first() {
        use std::sync::atomic::{AtomicU16, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use transport_nostr_adapter::tls::test_support::{
            parse_client_hello_groups, read_client_hello_handshake,
        };

        static PROXY_PORT: AtomicU16 = AtomicU16::new(0);

        fn test_proxy_http_builder(
            builder: reqwest::ClientBuilder,
        ) -> Result<reqwest::ClientBuilder, &'static str> {
            let port = PROXY_PORT.load(Ordering::SeqCst);
            let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{port}"))
                .map_err(|_| "invalid test proxy")?;
            Ok(builder.no_proxy().proxy(proxy))
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        PROXY_PORT.store(listener.local_addr().unwrap().port(), Ordering::SeqCst);

        let url = Url::parse("https://1.1.1.1/search").unwrap();
        let client = open_ranking_http_client(&url, test_proxy_http_builder)
            .await
            .unwrap();

        let accept = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut connect_buf = Vec::new();
            loop {
                let mut byte = [0u8; 1];
                stream.read_exact(&mut byte).await.unwrap();
                connect_buf.push(byte[0]);
                if connect_buf.ends_with(b"\r\n\r\n") {
                    break;
                }
                assert!(connect_buf.len() < 8192);
            }
            let connect_req = String::from_utf8(connect_buf).unwrap();
            assert!(connect_req.starts_with("CONNECT 1.1.1.1:443 "));
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            stream.flush().await.unwrap();

            let handshake = read_client_hello_handshake(&mut stream).await;
            drop(stream);
            handshake
        };

        let (handshake, result) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(accept, client.get(url).send())
        })
        .await
        .unwrap();
        assert!(result.is_err());

        let (key_share_groups, supported_groups) = parse_client_hello_groups(&handshake);
        assert_eq!(key_share_groups, vec![0x11EC, 0x001D]);
        assert_eq!(supported_groups.first().copied(), Some(0x11EC));
    }
}
