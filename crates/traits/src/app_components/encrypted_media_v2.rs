//! `marmot.group.encrypted-media.v2` component state and codec.

use serde::{Deserialize, Serialize};

use super::encrypted_media::{Endpoint, Policy, normalized_endpoint_url, parse_endpoint_url};
use super::{BLOSSOM_LOCATOR_KIND_V1, ENCRYPTED_MEDIA_FORMAT_V2};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobStoreEndpointV2 {
    pub locator_kind: String,
    pub base_url: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedMediaPolicyV2 {
    pub media_format: String,
    pub allowed_locator_kinds: Vec<String>,
    pub default_blob_endpoints: Vec<BlobStoreEndpointV2>,
}

impl EncryptedMediaPolicyV2 {
    pub fn blossom_default(endpoints: impl IntoIterator<Item = String>) -> Result<Self, String> {
        Self::new(
            ENCRYPTED_MEDIA_FORMAT_V2.to_owned(),
            vec![BLOSSOM_LOCATOR_KIND_V1.to_owned()],
            endpoints.into_iter().map(|base_url| BlobStoreEndpointV2 {
                locator_kind: BLOSSOM_LOCATOR_KIND_V1.to_owned(),
                base_url,
            }),
        )
    }

    pub fn new(
        media_format: String,
        allowed_locator_kinds: Vec<String>,
        endpoints: impl IntoIterator<Item = BlobStoreEndpointV2>,
    ) -> Result<Self, String> {
        let policy = Policy::normalize(
            &media_format,
            &allowed_locator_kinds,
            endpoints,
            validate_and_normalize_blob_endpoint_url_v2,
        )?;
        Ok(Self {
            media_format: policy.media_format,
            allowed_locator_kinds: policy.allowed_locator_kinds,
            default_blob_endpoints: policy.default_blob_endpoints,
        })
    }
}

impl Endpoint for BlobStoreEndpointV2 {
    const FORMAT: &'static str = ENCRYPTED_MEDIA_FORMAT_V2;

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

pub fn encode_encrypted_media_policy_v2(
    policy: &EncryptedMediaPolicyV2,
) -> Result<Vec<u8>, String> {
    let normalized = Policy::<BlobStoreEndpointV2>::normalize(
        &policy.media_format,
        &policy.allowed_locator_kinds,
        &policy.default_blob_endpoints,
        validate_and_normalize_blob_endpoint_url_v2,
    )?;
    Ok(normalized.encode())
}

/// Strictly decode canonical `marmot.group.encrypted-media.v2` state.
pub fn decode_encrypted_media_policy_v2(bytes: &[u8]) -> Result<EncryptedMediaPolicyV2, String> {
    let policy = Policy::decode(bytes, validate_and_normalize_blob_endpoint_url_v2)?;
    Ok(EncryptedMediaPolicyV2 {
        media_format: policy.media_format,
        allowed_locator_kinds: policy.allowed_locator_kinds,
        default_blob_endpoints: policy.default_blob_endpoints,
    })
}

/// Producer-side WHATWG parse-and-serialize normalization for V2 endpoint
/// state. Reachability and permission to contact the endpoint are deliberately
/// not component validity rules.
pub fn validate_and_normalize_blob_endpoint_url_v2(raw: &str) -> Result<String, String> {
    let url = parse_endpoint_url(raw)?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("encrypted media endpoint URL scheme must be http or https".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("encrypted media endpoint URL must not include credentials".into());
    }
    if url.host().is_none() {
        return Err("encrypted media endpoint URL must include a host".into());
    }
    if url.query().is_some() {
        return Err("encrypted media endpoint URL must not include a query".into());
    }
    if url.fragment().is_some() {
        return Err("encrypted media endpoint URL must not include a fragment".into());
    }
    normalized_endpoint_url(url)
}
