//! Out-of-band ratchet tree reference types and validation
//! (`features/ratchet-tree-reference.md`, marmot-protocol/mdk#3516).
//!
//! A Welcome delivery can carry a reference to a single encrypted, padded TLS
//! `optional<Node> ratchet_tree<V>` blob hosted outside the relay message. No
//! decryption key ever travels inside the reference or delivery tags: both the
//! inviter and joiner derive `tree_key` inside MLS via
//! `MLS-Exporter("marmot", "ratchet-tree-v1", 32)` at the resulting epoch.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use url::Url;

use crate::app_components::{
    BLOSSOM_LOCATOR_KIND_V1, ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN,
    ENCRYPTED_MEDIA_LOCATOR_KIND_MAX_LEN,
};
use crate::capabilities::{Capability, Feature};

/// Private-use MLS extension capability marker advertised in
/// `LeafNode.capabilities.extensions` (`marmot.feature.ratchet_tree_reference.v1`).
pub const RATCHET_TREE_REFERENCE_EXTENSION_TYPE: u16 = 0xF2E1;

/// Feature name for receiving Welcomes with out-of-band ratchet trees.
pub const RATCHET_TREE_REFERENCE_FEATURE: Feature =
    Feature("marmot.feature.ratchet_tree_reference.v1");

/// Leaf capability required of invitees whose Welcomes omit the inline
/// `ratchet_tree` extension. Never enters group `RequiredCapabilities`.
pub const RATCHET_TREE_REFERENCE_CAPABILITY: Capability =
    Capability::Extension(RATCHET_TREE_REFERENCE_EXTENSION_TYPE);

/// Wire version for [`RatchetTreeReference`].
pub const RATCHET_TREE_REFERENCE_VERSION: u8 = 1;

/// Minimum ciphertext blob size: 12-byte nonce + 4-byte length prefix + 32-byte
/// minimum padded payload + 16-byte Poly1305 tag.
pub const RATCHET_TREE_MIN_BLOB_SIZE: u32 = 64;

/// Maximum number of ordered locators carried by one reference.
pub const RATCHET_TREE_MAX_LOCATORS: usize = 4;

/// Maximum UTF-8 byte length of a locator `kind` (`ENCRYPTED_MEDIA_LOCATOR_KIND_MAX_LEN`).
pub const RATCHET_TREE_MAX_LOCATOR_KIND_LEN: usize = ENCRYPTED_MEDIA_LOCATOR_KIND_MAX_LEN;

/// Maximum UTF-8 byte length of a locator `value` (fits a 2,048-byte base URL
/// plus `"/"` and a 64-character hex SHA-256 hash).
pub const RATCHET_TREE_MAX_LOCATOR_VALUE_LEN: usize = 2176;

/// `MLS-Exporter` label for external ratchet-tree key derivation.
pub const RATCHET_TREE_EXPORTER_LABEL: &str = "marmot";

/// `MLS-Exporter` context bytes for external ratchet-tree key derivation.
pub const RATCHET_TREE_EXPORTER_CONTEXT: &[u8] = b"ratchet-tree-v1";

/// AEAD AAD bytes for external ratchet-tree blob encryption.
pub const RATCHET_TREE_AEAD_AAD: &[u8] = b"marmot-ratchet-tree-v1";

/// One ordered storage locator for an external ratchet-tree blob.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RatchetTreeLocator {
    pub kind: String,
    pub value: String,
}

impl RatchetTreeLocator {
    /// Structurally validate locator `kind` and `value` bounds.
    ///
    /// Unsupported locator kinds and non-canonical `blossom-v1` URLs are NOT
    /// rejected here: receivers skip unfetchable locators without dialing per
    /// `features/ratchet-tree-reference.md`.
    pub fn validate(&self) -> Result<(), &'static str> {
        if !(1..=RATCHET_TREE_MAX_LOCATOR_KIND_LEN).contains(&self.kind.len()) {
            return Err("ratchet_tree locator kind must be 1 to 64 bytes");
        }
        if !self
            .kind
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err("ratchet_tree locator kind must contain only [a-z0-9-]");
        }
        if !(1..=RATCHET_TREE_MAX_LOCATOR_VALUE_LEN).contains(&self.value.len()) {
            return Err("ratchet_tree locator value must be 1 to 2176 UTF-8 bytes");
        }
        if self.value.trim() != self.value {
            return Err("ratchet_tree locator value must not have leading or trailing whitespace");
        }
        Ok(())
    }

    /// Return the canonical `blossom-v1` BUD-01 fetch URL (`server_root/<hash_hex>`)
    /// if this locator uses `blossom-v1`, has no query/fragment/extension or
    /// path normalization bypasses, and its hash path segment matches
    /// `expected_sha256` in lowercase hex.
    ///
    /// Returns `None` for unsupported kinds, mismatched hashes, `.bin` or other
    /// suffixes, query/fragment components, trailing slashes on `server_root`,
    /// or malformed URLs so callers skip them without dialing.
    pub fn canonical_blossom_v1_url(&self, expected_sha256: &[u8; 32]) -> Option<&str> {
        if self.kind != BLOSSOM_LOCATOR_KIND_V1 || self.validate().is_err() {
            return None;
        }
        if self
            .value
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return None;
        }
        if self.value.contains('?') || self.value.contains('#') || self.value.contains('\\') {
            return None;
        }
        let expected_hex = hex::encode(expected_sha256);
        let (server_root, tail) = self.value.rsplit_once('/')?;
        if tail != expected_hex {
            return None;
        }
        if server_root.is_empty()
            || server_root.len() > ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN
            || server_root.ends_with('/')
        {
            return None;
        }
        let (_, after_scheme) = server_root.split_once("://")?;
        let authority = after_scheme.split('/').next().unwrap_or(after_scheme);
        if authority.is_empty() || authority.contains('@') {
            return None;
        }
        if let Some((_, raw_path)) = after_scheme.split_once('/')
            && raw_path
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            return None;
        }
        let root_url = Url::parse(server_root).ok()?;
        let full_url = Url::parse(&self.value).ok()?;
        if !matches!(full_url.scheme(), "http" | "https")
            || full_url.host().is_none()
            || !full_url.username().is_empty()
            || full_url.password().is_some()
            || full_url.query().is_some()
            || full_url.fragment().is_some()
            || root_url.origin() != full_url.origin()
            || full_url.as_str() != self.value
            || root_url.as_str().trim_end_matches('/') != server_root
        {
            return None;
        }
        Some(&self.value)
    }
}

/// Metadata identifying an out-of-band encrypted MLS ratchet tree blob.
///
/// Carried on a Welcome delivery (kind `444` `ratchet_tree` tag or
/// `SiblingWelcomeV4.ratchet_tree`), never inside `GroupInfo`, and never
/// containing decryption key material.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RatchetTreeReference {
    pub version: u8,
    pub blob_sha256: [u8; 32],
    pub blob_size: u32,
    pub available_until: u64,
    pub locators: Vec<RatchetTreeLocator>,
}

impl RatchetTreeReference {
    /// Strictly validate every structural invariant on this reference.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.version != RATCHET_TREE_REFERENCE_VERSION {
            return Err("unsupported ratchet_tree reference version");
        }
        if self.blob_size < RATCHET_TREE_MIN_BLOB_SIZE {
            return Err("ratchet_tree blob_size must be at least 64 bytes");
        }
        if !(1..=RATCHET_TREE_MAX_LOCATORS).contains(&self.locators.len()) {
            return Err("ratchet_tree reference must contain 1 to 4 locators");
        }
        let mut seen = BTreeSet::new();
        for locator in &self.locators {
            locator.validate()?;
            if !seen.insert((locator.kind.as_str(), locator.value.as_str())) {
                return Err("ratchet_tree reference contains duplicate locators");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash_bytes() -> [u8; 32] {
        [0xab; 32]
    }

    fn hash_hex() -> String {
        hex::encode(hash_bytes())
    }

    fn sample_ref(locators: Vec<RatchetTreeLocator>) -> RatchetTreeReference {
        RatchetTreeReference {
            version: RATCHET_TREE_REFERENCE_VERSION,
            blob_sha256: hash_bytes(),
            blob_size: RATCHET_TREE_MIN_BLOB_SIZE,
            available_until: 1_800_000_000,
            locators,
        }
    }

    #[test]
    fn reference_validation_enforces_bounds_and_uniqueness() {
        let valid_url = format!("https://blossom.example/{}", hash_hex());
        let locator = RatchetTreeLocator {
            kind: BLOSSOM_LOCATOR_KIND_V1.into(),
            value: valid_url.clone(),
        };
        assert!(sample_ref(vec![locator.clone()]).validate().is_ok());

        let mut bad_version = sample_ref(vec![locator.clone()]);
        bad_version.version = 2;
        assert!(bad_version.validate().is_err());

        let mut too_small = sample_ref(vec![locator.clone()]);
        too_small.blob_size = 63;
        assert!(too_small.validate().is_err());

        assert!(sample_ref(vec![]).validate().is_err());

        let mut five = Vec::new();
        for i in 0..5 {
            five.push(RatchetTreeLocator {
                kind: BLOSSOM_LOCATOR_KIND_V1.into(),
                value: format!("https://b{i}.example/{}", hash_hex()),
            });
        }
        assert!(sample_ref(five).validate().is_err());

        assert!(
            sample_ref(vec![locator.clone(), locator.clone()])
                .validate()
                .is_err()
        );

        let bad_kind = RatchetTreeLocator {
            kind: "Blossom_V1".into(),
            value: valid_url.clone(),
        };
        assert!(bad_kind.validate().is_err());

        let too_long_kind = RatchetTreeLocator {
            kind: "a".repeat(65),
            value: valid_url,
        };
        assert!(too_long_kind.validate().is_err());

        let max_len_value = RatchetTreeLocator {
            kind: "other-v1".into(),
            value: "x".repeat(RATCHET_TREE_MAX_LOCATOR_VALUE_LEN),
        };
        assert!(max_len_value.validate().is_ok());

        let over_len_value = RatchetTreeLocator {
            kind: "other-v1".into(),
            value: "x".repeat(RATCHET_TREE_MAX_LOCATOR_VALUE_LEN + 1),
        };
        assert!(over_len_value.validate().is_err());

        let ws_value = RatchetTreeLocator {
            kind: "other-v1".into(),
            value: " https://example.com".into(),
        };
        assert!(ws_value.validate().is_err());
    }

    #[test]
    fn canonical_blossom_v1_url_rejects_non_canonical_and_wrong_hash_urls() {
        let digest = hash_bytes();
        let hex_hash = hash_hex();

        let good = RatchetTreeLocator {
            kind: BLOSSOM_LOCATOR_KIND_V1.into(),
            value: format!("https://cdn.example:8443/sub/{hex_hash}"),
        };
        assert_eq!(
            good.canonical_blossom_v1_url(&digest),
            Some(good.value.as_str())
        );

        // Supported non-Blossom kind validates structurally, but yields None as a Blossom URL.
        let other_kind = RatchetTreeLocator {
            kind: "ipfs".into(),
            value: format!("ipfs://{hex_hash}"),
        };
        assert!(other_kind.validate().is_ok());
        assert_eq!(other_kind.canonical_blossom_v1_url(&digest), None);

        let wrong_hash = hex::encode([0xcd; 32]);
        let rejected = [
            format!("https://cdn.example/{hex_hash}.bin"),
            format!("https://cdn.example/{hex_hash}?foo=1"),
            format!("https://cdn.example/{hex_hash}#frag"),
            format!("https://cdn.example//{hex_hash}"),
            format!("https://cdn.example/./{hex_hash}"),
            format!("https://cdn.example/../{hex_hash}"),
            format!("https://cdn.example/\\{hex_hash}"),
            format!("https://cdn.example/{wrong_hash}"),
            format!("https://cdn.example/{}", hex_hash.to_uppercase()),
            format!("https://user:pass@cdn.example/{hex_hash}"),
            format!("https://@cdn.example/{hex_hash}"),
            format!("https://CDN.example/{hex_hash}"),
            format!("HTTPS://cdn.example/{hex_hash}"),
            format!("https://cdn.example:443/{hex_hash}"),
            format!("http://cdn.example:80/{hex_hash}"),
            format!("https://cdn.example/%2e%2e/{hex_hash}"),
            format!("ftp://cdn.example/{hex_hash}"),
            format!("https://{hex_hash}"),
            // server_root exceeding ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN (2048)
            format!("https://{}.example/{hex_hash}", "a".repeat(2040)),
        ];
        for url in rejected {
            let loc = RatchetTreeLocator {
                kind: BLOSSOM_LOCATOR_KIND_V1.into(),
                value: url.clone(),
            };
            assert!(
                loc.canonical_blossom_v1_url(&digest).is_none(),
                "must skip non-canonical URL without dialing: {url}"
            );
        }

        // Exact 2,048-byte server_root + "/" + 64-hex hash = 2,113 bytes <= 2,176 fits.
        let prefix = "https://cdn.example/";
        let max_root = format!(
            "{prefix}{}",
            "a".repeat(ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN - prefix.len())
        );
        assert_eq!(max_root.len(), ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN);
        let max_valid = RatchetTreeLocator {
            kind: BLOSSOM_LOCATOR_KIND_V1.into(),
            value: format!("{max_root}/{hex_hash}"),
        };
        assert_eq!(
            max_valid.canonical_blossom_v1_url(&digest),
            Some(max_valid.value.as_str())
        );
    }
}
