//! `marmot.group.encrypted-media.v1` component state and codec.

use std::borrow::Borrow;

use serde::{Deserialize, Serialize};
use url::{Host, Url};

use super::codec::{decode_var_bytes, encode_component_vectors, encode_var_bytes};
use super::host_safety::{is_loopback_host, reject_non_routable_ipv4};
use super::{
    BLOSSOM_LOCATOR_KIND_V1, ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN, ENCRYPTED_MEDIA_FORMAT_V1,
    ENCRYPTED_MEDIA_LOCATOR_KIND_MAX_LEN, ENCRYPTED_MEDIA_MAX_BLOB_ENDPOINTS,
    ENCRYPTED_MEDIA_MAX_LOCATOR_KINDS,
};

// Bound the nested var-bytes vectors before decoding their entries.
pub(crate) const ENCRYPTED_MEDIA_LOCATOR_KINDS_VECTOR_MAX_LEN: usize =
    ENCRYPTED_MEDIA_MAX_LOCATOR_KINDS * (ENCRYPTED_MEDIA_LOCATOR_KIND_MAX_LEN + 2);
const ENCRYPTED_MEDIA_ENDPOINT_ENTRY_MAX_LEN: usize =
    (ENCRYPTED_MEDIA_LOCATOR_KIND_MAX_LEN + 2) + (ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN + 2);
pub(crate) const ENCRYPTED_MEDIA_BLOB_ENDPOINTS_VECTOR_MAX_LEN: usize =
    ENCRYPTED_MEDIA_MAX_BLOB_ENDPOINTS * (ENCRYPTED_MEDIA_ENDPOINT_ENTRY_MAX_LEN + 2);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobStoreEndpointV1 {
    pub locator_kind: String,
    pub base_url: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedMediaPolicyV1 {
    pub media_format: String,
    pub allowed_locator_kinds: Vec<String>,
    pub default_blob_endpoints: Vec<BlobStoreEndpointV1>,
}

impl EncryptedMediaPolicyV1 {
    pub fn blossom_default(
        endpoints: impl IntoIterator<Item = String>,
        allow_loopback_http: bool,
    ) -> Result<Self, String> {
        Self::new(
            ENCRYPTED_MEDIA_FORMAT_V1.to_owned(),
            vec![BLOSSOM_LOCATOR_KIND_V1.to_owned()],
            endpoints.into_iter().map(|base_url| BlobStoreEndpointV1 {
                locator_kind: BLOSSOM_LOCATOR_KIND_V1.to_owned(),
                base_url,
            }),
            allow_loopback_http,
        )
    }

    pub fn new(
        media_format: String,
        allowed_locator_kinds: Vec<String>,
        endpoints: impl IntoIterator<Item = BlobStoreEndpointV1>,
        allow_loopback_http: bool,
    ) -> Result<Self, String> {
        let policy = Policy::normalize(&media_format, &allowed_locator_kinds, endpoints, |url| {
            validate_and_normalize_blob_endpoint_url(url, allow_loopback_http)
        })?;
        Ok(Self {
            media_format: policy.media_format,
            allowed_locator_kinds: policy.allowed_locator_kinds,
            default_blob_endpoints: policy.default_blob_endpoints,
        })
    }
}

impl Endpoint for BlobStoreEndpointV1 {
    const FORMAT: &'static str = ENCRYPTED_MEDIA_FORMAT_V1;

    fn fields(&self) -> (&str, &str) {
        (&self.locator_kind, &self.base_url)
    }

    fn from_fields(locator_kind: String, base_url: String) -> Self {
        Self {
            locator_kind,
            base_url,
        }
    }
}

pub fn encode_encrypted_media_policy_v1(
    policy: &EncryptedMediaPolicyV1,
) -> Result<Vec<u8>, String> {
    let normalized = Policy::<BlobStoreEndpointV1>::normalize(
        &policy.media_format,
        &policy.allowed_locator_kinds,
        &policy.default_blob_endpoints,
        |url| validate_and_normalize_blob_endpoint_url(url, true),
    )?;
    Ok(normalized.encode())
}

pub(super) trait Endpoint: Eq {
    const FORMAT: &'static str;
    fn fields(&self) -> (&str, &str);
    fn from_fields(locator_kind: String, base_url: String) -> Self;
}

pub(super) struct Policy<E> {
    pub(super) media_format: String,
    pub(super) allowed_locator_kinds: Vec<String>,
    pub(super) default_blob_endpoints: Vec<E>,
}

impl<E: Endpoint> Policy<E> {
    pub(super) fn normalize(
        format: &str,
        kinds: &[String],
        endpoints: impl IntoIterator<Item = impl Borrow<E>>,
        normalize_url: impl Fn(&str) -> Result<String, String>,
    ) -> Result<Self, String> {
        validate_format(format.trim(), E::FORMAT)?;
        let mut allowed_locator_kinds = Vec::new();
        for kind in kinds {
            let kind = normalize_locator_kind(kind, "allowed locator kind")?;
            if !allowed_locator_kinds.contains(&kind) {
                allowed_locator_kinds.push(kind);
            }
        }
        validate_kind_count(allowed_locator_kinds.len())?;
        let mut default_blob_endpoints = Vec::new();
        for endpoint in endpoints {
            let (kind, url) = endpoint.borrow().fields();
            let kind = normalize_locator_kind(kind, "endpoint locator kind")?;
            if !allowed_locator_kinds.contains(&kind) {
                return Err("encrypted media endpoint locator kind is not allowed".into());
            }
            let endpoint = E::from_fields(kind, normalize_url(url)?);
            if !default_blob_endpoints.contains(&endpoint) {
                default_blob_endpoints.push(endpoint);
            }
        }
        validate_endpoint_count(default_blob_endpoints.len())?;
        Ok(Self {
            media_format: E::FORMAT.to_owned(),
            allowed_locator_kinds,
            default_blob_endpoints,
        })
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut allowed = Vec::new();
        for kind in &self.allowed_locator_kinds {
            encode_var_bytes(kind.as_bytes(), &mut allowed);
        }
        let mut endpoints = Vec::new();
        for endpoint in &self.default_blob_endpoints {
            let (kind, base_url) = endpoint.fields();
            // Per group-encrypted-media-v1.md, `default_blob_endpoints` is `Type
            // items<V>`: one outer length (added by `encode_component_vectors`) then
            // the concatenated `BlobStoreEndpointV1` structs with NO per-item wrapper.
            encode_var_bytes(kind.as_bytes(), &mut endpoints);
            encode_var_bytes(base_url.as_bytes(), &mut endpoints);
        }
        encode_component_vectors(&[self.media_format.as_bytes(), &allowed, &endpoints])
    }
}

/// Decode `marmot.group.encrypted-media.v1` state strictly.
///
/// Per [`../foundation/canonical-encoding.md`] ("Canonical decoding"), this is a
/// decoder of signed, state-selecting Marmot bytes: it MUST reject input that is
/// not already canonical and MUST NOT trim, case-fold, normalize, deduplicate, or
/// reorder anything. Unlike the producer-side [`EncryptedMediaPolicyV1::new`],
/// nothing here repairs non-canonical state — every check is a validation, and a
/// failure is an `Err`.
pub fn decode_encrypted_media_policy_v1(bytes: &[u8]) -> Result<EncryptedMediaPolicyV1, String> {
    // Loopback http is valid component state for every member. Permission to
    // contact it is a separate local rule.
    let policy = Policy::decode(bytes, |url| {
        validate_and_normalize_blob_endpoint_url(url, true)
    })?;
    Ok(EncryptedMediaPolicyV1 {
        media_format: policy.media_format,
        allowed_locator_kinds: policy.allowed_locator_kinds,
        default_blob_endpoints: policy.default_blob_endpoints,
    })
}

impl<E: Endpoint> Policy<E> {
    pub(super) fn decode(
        mut cursor: &[u8],
        normalize_url: impl Fn(&str) -> Result<String, String>,
    ) -> Result<Self, String> {
        let media_format = decode_var_bytes(&mut cursor, 64, "encrypted media format")?;
        let allowed_bytes = super::codec::decode_var_slice(
            &mut cursor,
            ENCRYPTED_MEDIA_LOCATOR_KINDS_VECTOR_MAX_LEN,
            "encrypted media locator kinds",
        )?;
        let endpoints_bytes = super::codec::decode_var_slice(
            &mut cursor,
            ENCRYPTED_MEDIA_BLOB_ENDPOINTS_VECTOR_MAX_LEN,
            "encrypted media default blob endpoints",
        )?;
        if !cursor.is_empty() {
            return Err("encrypted media policy has trailing bytes".into());
        }
        let media_format = String::from_utf8(media_format)
            .map_err(|e| format!("encrypted media format is not UTF-8: {e}"))?;
        validate_format(&media_format, E::FORMAT)?;

        let mut allowed_cursor = allowed_bytes;
        let mut allowed_locator_kinds = Vec::new();
        while !allowed_cursor.is_empty() {
            let kind = decode_var_bytes(
                &mut allowed_cursor,
                ENCRYPTED_MEDIA_LOCATOR_KIND_MAX_LEN,
                "encrypted media locator kind",
            )?;
            let kind = String::from_utf8(kind)
                .map_err(|e| format!("encrypted media locator kind is not UTF-8: {e}"))?;
            validate_locator_kind(&kind, "allowed locator kind")?;
            if allowed_locator_kinds.contains(&kind) {
                return Err("encrypted media policy has a duplicate allowed locator kind".into());
            }
            allowed_locator_kinds.push(kind);
        }
        validate_kind_count(allowed_locator_kinds.len())?;

        let mut endpoints_cursor = endpoints_bytes;
        let mut default_blob_endpoints = Vec::new();
        while !endpoints_cursor.is_empty() {
            let locator_kind = decode_var_bytes(
                &mut endpoints_cursor,
                ENCRYPTED_MEDIA_LOCATOR_KIND_MAX_LEN,
                "encrypted media endpoint locator kind",
            )?;
            let base_url = decode_var_bytes(
                &mut endpoints_cursor,
                ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN,
                "encrypted media endpoint base URL",
            )?;
            let locator_kind = String::from_utf8(locator_kind)
                .map_err(|e| format!("encrypted media endpoint locator kind is not UTF-8: {e}"))?;
            let base_url = String::from_utf8(base_url)
                .map_err(|e| format!("encrypted media endpoint base URL is not UTF-8: {e}"))?;
            validate_locator_kind(&locator_kind, "endpoint locator kind")?;
            if !allowed_locator_kinds.contains(&locator_kind) {
                return Err("encrypted media endpoint locator kind is not allowed".into());
            }
            // Reject noncanonical state rather than repairing signed bytes.
            validate_blob_endpoint_url_is_canonical(&base_url, &normalize_url)?;
            let endpoint = E::from_fields(locator_kind, base_url);
            if default_blob_endpoints.contains(&endpoint) {
                return Err("encrypted media policy has a duplicate default blob endpoint".into());
            }
            default_blob_endpoints.push(endpoint);
        }
        validate_endpoint_count(default_blob_endpoints.len())?;

        Ok(Self {
            media_format,
            allowed_locator_kinds,
            default_blob_endpoints,
        })
    }
}

pub fn validate_and_normalize_blob_endpoint_url(
    raw: &str,
    allow_loopback_http: bool,
) -> Result<String, String> {
    let url = parse_endpoint_url(raw)?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("encrypted media endpoint URL must not include credentials".into());
    }
    if url.fragment().is_some() {
        return Err("encrypted media endpoint URL must not include a fragment".into());
    }
    // Per group-encrypted-media-v1.md the invalidity list is userinfo, fragments,
    // missing hosts, and unsafe hosts only. Query strings are NOT invalid: WHATWG
    // parse-and-serialize preserves a query, so a spec-conformant producer can emit
    // `https://blossom.example/?x=1` as valid normalized state. Rejecting it here
    // forked commit acceptance (issue #374). This also matches the sibling avatar
    // validator, which has no query check.
    let host = url
        .host()
        .ok_or("encrypted media endpoint URL must include a host")?;
    match url.scheme() {
        "https" => match host {
            Host::Domain(_) if is_loopback_host(host.clone()) => {
                return Err("encrypted media https endpoint must not point at localhost".into());
            }
            Host::Domain(_) => {}
            Host::Ipv4(addr) => reject_non_routable_ipv4(addr).map_err(|_| {
                "encrypted media endpoint URL must not point at a non-routable address".to_owned()
            })?,
            Host::Ipv6(addr) if !v1_ipv6_endpoint_allowed(addr) => {
                return Err(
                    "encrypted media endpoint URL must not point at a non-routable address".into(),
                );
            }
            Host::Ipv6(_) => {}
        },
        "http" if allow_loopback_http && is_loopback_host(host) => {}
        "http" => {
            return Err(
                "encrypted media endpoint URL scheme must be https unless loopback http is explicitly allowed"
                    .into(),
            );
        }
        _ => return Err("encrypted media endpoint URL scheme must be https".into()),
    }
    // Normalization is WHATWG parse-and-serialize, matching group-avatar-url-v1.md
    // and group-encrypted-media-v1.md. The serializer's output is the stored form:
    // it serializes an empty path as `/`, so do NOT strip a trailing slash here.
    normalized_endpoint_url(url)
}

pub(super) fn parse_endpoint_url(raw: &str) -> Result<Url, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("encrypted media endpoint URL must not be empty".into());
    }
    if raw.len() > ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN {
        return Err(format!(
            "encrypted media endpoint URL exceeds {ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN} bytes"
        ));
    }
    Url::parse(raw).map_err(|e| format!("encrypted media endpoint URL is invalid: {e}"))
}

pub(super) fn normalized_endpoint_url(url: Url) -> Result<String, String> {
    if url.as_str().len() > ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN {
        return Err(format!(
            "encrypted media endpoint URL exceeds {ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN} bytes"
        ));
    }
    Ok(url.into())
}

fn validate_format(format: &str, expected: &str) -> Result<(), String> {
    if format != expected {
        return Err(format!("encrypted media format must be {expected}"));
    }
    Ok(())
}

fn validate_kind_count(count: usize) -> Result<(), String> {
    if count == 0 {
        return Err("encrypted media policy must allow at least one locator kind".into());
    }
    if count > ENCRYPTED_MEDIA_MAX_LOCATOR_KINDS {
        return Err(format!(
            "encrypted media policy allows more than {ENCRYPTED_MEDIA_MAX_LOCATOR_KINDS} locator kinds"
        ));
    }
    Ok(())
}

fn validate_endpoint_count(count: usize) -> Result<(), String> {
    if count == 0 {
        return Err(
            "encrypted media policy must include at least one default blob endpoint".into(),
        );
    }
    if count > ENCRYPTED_MEDIA_MAX_BLOB_ENDPOINTS {
        return Err(format!(
            "encrypted media policy includes more than {ENCRYPTED_MEDIA_MAX_BLOB_ENDPOINTS} default blob endpoints"
        ));
    }
    Ok(())
}

/// Producer-side locator-kind normalization: trims and lowercases, then enforces
/// the same canonical rule a decoder validates with [`validate_locator_kind`].
fn normalize_locator_kind(value: &str, label: &'static str) -> Result<String, String> {
    let value = value.trim().to_ascii_lowercase();
    validate_locator_kind(&value, label)?;
    Ok(value)
}

/// Canonical locator-kind rule per group-encrypted-media-v1.md: 1..64 bytes,
/// lowercase ASCII letters (`a-z`), digits (`0-9`), and `-`. This is a pure
/// validation (no trimming, case-folding, or rewriting) so it can run on the
/// strict decode path.
fn validate_locator_kind(value: &str, label: &'static str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    if value.len() > ENCRYPTED_MEDIA_LOCATOR_KIND_MAX_LEN {
        return Err(format!(
            "{label} exceeds {ENCRYPTED_MEDIA_LOCATOR_KIND_MAX_LEN} bytes"
        ));
    }
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err(format!(
            "{label} must contain only lowercase ASCII letters, digits, and '-'"
        ));
    }
    Ok(())
}

/// Strict decode-side check that a stored endpoint base URL is already canonical:
/// it validates as an encrypted-media endpoint URL AND is byte-equal to its own
/// producer-side normalization. A non-normalized URL is rejected, never repaired.
fn validate_blob_endpoint_url_is_canonical(
    base_url: &str,
    normalize_url: impl Fn(&str) -> Result<String, String>,
) -> Result<(), String> {
    let normalized = normalize_url(base_url)?;
    if normalized != base_url {
        return Err("encrypted media endpoint base URL is not normalized".into());
    }
    Ok(())
}

// V1 commit validity uses the original 2000::/3 exclusions. The current
// allocation list applies when dialing, never when validating signed state.
fn v1_ipv6_endpoint_allowed(addr: std::net::Ipv6Addr) -> bool {
    if let Some(mapped) = addr.to_ipv4_mapped() {
        return super::host_safety::is_public_ipv4(mapped);
    }
    let [first, second, ..] = addr.segments();
    matches!(first, 0x2000..=0x3fff)
        && !matches!(
            (first, second),
            (0x2001, 0..=0x01ff | 0x0db8) | (0x2002, _) | (0x3fff, 0..=0x0fff)
        )
}
