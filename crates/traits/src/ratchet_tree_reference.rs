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
use std::fmt;
use url::Url;
use zeroize::Zeroize;

use crate::app_components::{
    BLOSSOM_LOCATOR_KIND_V1, ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN,
    ENCRYPTED_MEDIA_LOCATOR_KIND_MAX_LEN, decode_quic_varint, encode_quic_varint,
};
use crate::capabilities::{Capability, Feature};
use crate::{EpochId, GroupId, MessageId};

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

/// Serialized Welcome event bytes (64 KiB) above which external ratchet-tree
/// delivery (`0xF2E1`) is selected whenever all Commit invitees support
/// `0xF2E1` and a Blossom upload endpoint is available.
///
/// Keeping inline Welcomes capped at 64 KiB avoids hitting common relay
/// `max_content_length` and `max_message_length` limits on post-quantum
/// (`0x0020`) and multi-member groups, regardless of whether NIP-11 metadata
/// is cached or complete. NIP-11 limits govern preflight refusal, legacy
/// non-`0xF2E1` recipients, and whether a transient Blossom upload failure may
/// safely fall back to inline delivery.
pub const RATCHET_TREE_INLINE_THRESHOLD_BYTES: usize = 64 * 1024;

/// Default Blossom custody retention duration from Welcome release (30 days).
pub const RATCHET_TREE_CUSTODY_RETENTION_SECS: u64 = 30 * 24 * 60 * 60;

/// Maximum Blossom endpoints targeted per external ratchet-tree blob upload.
pub const RATCHET_TREE_MAX_UPLOAD_ENDPOINTS: usize = 2;

/// Default minimum steady-state interval between jittered `HEAD` availability
/// checks during custody while at least one invitee lacks completion evidence
/// (7 days; after a one-time early jittered check in `[2h, 8h]` while unjoined,
/// subsequent scheduled checks are jittered in `[interval, 2 * interval]`,
/// i.e., 7–14 days, yielding at most 5 scheduled checks over the 30-day
/// custody window, each with a small bounded quick-retry burst on failure
/// before waiting for the next 7–14 day jittered slot).
pub const RATCHET_TREE_CUSTODY_REPAIR_CHECK_INTERVAL_SECS: u64 = 7 * 24 * 60 * 60;

/// Privacy-safe error from uploading an encrypted ratchet-tree blob to an
/// external store (such as Blossom).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RatchetTreeBlobUploadError {
    pub privacy_safe_kind: &'static str,
}

impl RatchetTreeBlobUploadError {
    pub const fn new(privacy_safe_kind: &'static str) -> Self {
        Self { privacy_safe_kind }
    }
}

impl fmt::Display for RatchetTreeBlobUploadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.privacy_safe_kind)
    }
}

impl std::error::Error for RatchetTreeBlobUploadError {}

/// Host-supplied uploader for out-of-band encrypted ratchet-tree blobs
/// (`0xF2E1`).
///
/// Injecting this trait into `marmot-session` keeps `cgka-engine` completely
/// transport- and HTTP-free while allowing one unified Welcome tree-delivery
/// coordinator in `marmot-session` to handle founding creates, direct and
/// engine-queued invites, `ReInit` Phase 2, and `AddOwnAccountDevices`.
#[async_trait::async_trait]
pub trait RatchetTreeBlobUploader: Send + Sync {
    /// Deployment-level default Blossom upload endpoints (already filtered
    /// and capped to canonical allowed endpoints).
    fn deployment_upload_endpoints(&self) -> Vec<String>;

    /// Whether `raw_endpoint` is permitted for ratchet-tree blob upload under
    /// the host's endpoint-safety policy (including loopback dev flags).
    fn upload_endpoint_allowed(&self, raw_endpoint: &str) -> bool;

    /// Upload encrypted padded ratchet-tree `payload` to one validated `server`
    /// endpoint using `upload_secret_key`, returning its canonical `blossom-v1`
    /// locator.
    async fn upload_blob(
        &self,
        server: &str,
        payload: &[u8],
        blob_sha256: &[u8; 32],
        upload_secret_key: &[u8; 32],
    ) -> Result<RatchetTreeLocator, RatchetTreeBlobUploadError>;

    /// Notify the host that outbound ratchet-tree custody state changed
    /// (for example, a blob was staged, released, or condemned).
    fn note_custody_changed(&self) {}
}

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

    /// Construct and verify a canonical `blossom-v1` locator from a server base
    /// URL (trimming trailing `'/'`) and lowercase SHA-256 hash bytes.
    pub fn canonical_blossom_v1(
        server_root: &str,
        blob_sha256: &[u8; 32],
    ) -> Result<Self, &'static str> {
        let root = server_root.trim().trim_end_matches('/');
        if root.is_empty() || root.len() > ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN {
            return Err("invalid blossom server root URL for ratchet_tree locator");
        }
        let locator = Self {
            kind: BLOSSOM_LOCATOR_KIND_V1.to_owned(),
            value: format!("{root}/{}", hex::encode(blob_sha256)),
        };
        if locator.canonical_blossom_v1_url(blob_sha256).is_none() {
            return Err("non-canonical blossom-v1 ratchet_tree locator");
        }
        Ok(locator)
    }

    /// Build up to `RATCHET_TREE_MAX_UPLOAD_ENDPOINTS` deduplicated canonical
    /// `blossom-v1` locators from `endpoints`, skipping invalid entries while
    /// preserving order.
    pub fn canonical_blossom_v1_list(endpoints: &[String], blob_sha256: &[u8; 32]) -> Vec<Self> {
        let mut locators = Vec::with_capacity(RATCHET_TREE_MAX_UPLOAD_ENDPOINTS);
        for server in endpoints.iter().take(RATCHET_TREE_MAX_UPLOAD_ENDPOINTS) {
            if let Ok(locator) = Self::canonical_blossom_v1(server, blob_sha256)
                && !locators.contains(&locator)
            {
                locators.push(locator);
            }
        }
        locators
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

    /// Encode this reference as the field strings following `"ratchet_tree"` in
    /// a kind-444 Welcome rumor tag (`["ratchet_tree", "1", <sha256>, <size>, <until>, <locator>, ...]`).
    pub fn to_tag_fields(&self) -> Result<Vec<String>, &'static str> {
        self.validate()?;
        let mut fields = Vec::with_capacity(4 + self.locators.len());
        fields.push(self.version.to_string());
        fields.push(hex::encode(self.blob_sha256));
        fields.push(self.blob_size.to_string());
        fields.push(self.available_until.to_string());
        for locator in &self.locators {
            fields.push(format!("{} {}", locator.kind, locator.value));
        }
        Ok(fields)
    }

    /// Encode this reference in canonical Marmot binary format (`RatchetTreeReferenceV1`)
    /// using QUIC variable-length integer vector prefixes.
    pub fn encode_binary_v1(&self, out: &mut Vec<u8>) -> Result<(), &'static str> {
        self.validate()?;
        out.push(self.version);
        out.extend_from_slice(&self.blob_sha256);
        out.extend_from_slice(&self.blob_size.to_be_bytes());
        out.extend_from_slice(&self.available_until.to_be_bytes());
        let mut locators = Vec::new();
        for locator in &self.locators {
            let kind = locator.kind.as_bytes();
            encode_quic_varint(kind.len() as u64, &mut locators)
                .map_err(|_| "locator kind length encode")?;
            locators.extend_from_slice(kind);
            let value = locator.value.as_bytes();
            encode_quic_varint(value.len() as u64, &mut locators)
                .map_err(|_| "locator value length encode")?;
            locators.extend_from_slice(value);
        }
        encode_quic_varint(locators.len() as u64, out).map_err(|_| "locators length encode")?;
        out.extend_from_slice(&locators);
        Ok(())
    }

    /// Decode a canonical `RatchetTreeReferenceV1` from `cursor`, advancing it on
    /// success and enforcing all structural bounds and QUIC varint minimality.
    pub fn decode_binary_v1(cursor: &mut &[u8]) -> Result<Self, &'static str> {
        let (&version, rest) = cursor
            .split_first()
            .ok_or("ratchet_tree reference version truncated")?;
        if version != RATCHET_TREE_REFERENCE_VERSION {
            return Err("unsupported ratchet_tree reference version");
        }
        let (blob_sha256, rest) = rest
            .split_first_chunk::<32>()
            .ok_or("ratchet_tree blob_sha256 truncated")?;
        let (blob_size_bytes, rest) = rest
            .split_first_chunk::<4>()
            .ok_or("ratchet_tree blob_size truncated")?;
        let (available_until_bytes, rest) = rest
            .split_first_chunk::<8>()
            .ok_or("ratchet_tree available_until truncated")?;
        let (locators_len, prefix_len) =
            decode_quic_varint(rest).map_err(|_| "invalid ratchet_tree locators length")?;
        let locators_len =
            usize::try_from(locators_len).map_err(|_| "ratchet_tree locators length overflow")?;
        let end = prefix_len
            .checked_add(locators_len)
            .ok_or("ratchet_tree locators length overflow")?;
        if rest.len() < end {
            return Err("ratchet_tree locators truncated");
        }
        let mut remaining = &rest[prefix_len..end];
        let mut locators = Vec::new();
        while !remaining.is_empty() {
            if locators.len() >= RATCHET_TREE_MAX_LOCATORS {
                return Err("ratchet_tree reference exceeds maximum locator count");
            }
            let (kind_len, kind_prefix) = decode_quic_varint(remaining)
                .map_err(|_| "invalid ratchet_tree locator kind length")?;
            let kind_len = usize::try_from(kind_len)
                .map_err(|_| "ratchet_tree locator kind length overflow")?;
            if !(1..=RATCHET_TREE_MAX_LOCATOR_KIND_LEN).contains(&kind_len) {
                return Err("ratchet_tree locator kind must be 1 to 64 bytes");
            }
            let kind_end = kind_prefix
                .checked_add(kind_len)
                .ok_or("ratchet_tree locator kind length overflow")?;
            if remaining.len() < kind_end {
                return Err("ratchet_tree locator kind truncated");
            }
            let kind = std::str::from_utf8(&remaining[kind_prefix..kind_end])
                .map_err(|_| "ratchet_tree locator kind must be valid UTF-8")?
                .to_owned();
            remaining = &remaining[kind_end..];

            let (value_len, value_prefix) = decode_quic_varint(remaining)
                .map_err(|_| "invalid ratchet_tree locator value length")?;
            let value_len = usize::try_from(value_len)
                .map_err(|_| "ratchet_tree locator value length overflow")?;
            if !(1..=RATCHET_TREE_MAX_LOCATOR_VALUE_LEN).contains(&value_len) {
                return Err("ratchet_tree locator value must be 1 to 2176 UTF-8 bytes");
            }
            let value_end = value_prefix
                .checked_add(value_len)
                .ok_or("ratchet_tree locator value length overflow")?;
            if remaining.len() < value_end {
                return Err("ratchet_tree locator value truncated");
            }
            let value = std::str::from_utf8(&remaining[value_prefix..value_end])
                .map_err(|_| "ratchet_tree locator value must be valid UTF-8")?
                .to_owned();
            remaining = &remaining[value_end..];

            locators.push(RatchetTreeLocator { kind, value });
        }
        let reference = Self {
            version,
            blob_sha256: *blob_sha256,
            blob_size: u32::from_be_bytes(*blob_size_bytes),
            available_until: u64::from_be_bytes(*available_until_bytes),
            locators,
        };
        reference.validate()?;
        *cursor = &rest[end..];
        Ok(reference)
    }
}

/// NIP-44 `calc_padded_len` without the 65,535-byte cap.
///
/// For `1 <= L <= 32`, returns `32`; otherwise returns the smallest multiple of
/// `chunk` at least `L`, where `chunk` is `32` if `next_power_of_two(L) <= 256`
/// and `next_power_of_two(L) / 8` otherwise.
pub fn marmot_padded_len(unpadded_len: usize) -> Result<usize, &'static str> {
    if unpadded_len == 0 {
        return Err("padded plaintext length must be at least 1");
    }
    let len = u64::try_from(unpadded_len).map_err(|_| "plaintext length overflow")?;
    if len <= 32 {
        return Ok(32);
    }
    let next_power = len
        .checked_next_power_of_two()
        .ok_or("plaintext padding overflow")?;
    let chunk = if next_power <= 256 {
        32
    } else {
        next_power / 8
    };
    let padded = chunk
        .checked_mul(((len - 1) / chunk) + 1)
        .ok_or("plaintext padding overflow")?;
    usize::try_from(padded).map_err(|_| "padded plaintext length exceeds usize")
}

/// Per-Commit selection for how the MLS ratchet tree accompanies a Welcome.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboundRatchetTreeMode {
    /// Embed the MLS `ratchet_tree` extension inside the Welcome's `GroupInfo`.
    #[default]
    Inline,
    /// Omit the inline extension and stage an encrypted out-of-band ratchet
    /// tree blob whose Blossom locators and `available_until` are bound before publish.
    ExternalReference,
}

/// Unsealed external ratchet tree identity staged atomically with a Commit
/// before Blossom upload locators and release `available_until` are bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PendingRatchetTreeRef {
    pub version: u8,
    pub blob_sha256: [u8; 32],
    pub blob_size: u32,
}

impl PendingRatchetTreeRef {
    /// Materialize the final wire [`RatchetTreeReference`] once uploaded
    /// locators and the release-time `available_until` deadline are known.
    pub fn into_reference(
        self,
        available_until: u64,
        locators: Vec<RatchetTreeLocator>,
    ) -> Result<RatchetTreeReference, &'static str> {
        let reference = RatchetTreeReference {
            version: self.version,
            blob_sha256: self.blob_sha256,
            blob_size: self.blob_size,
            available_until,
            locators,
        };
        reference.validate()?;
        Ok(reference)
    }
}

/// Lifecycle state of an encrypted outbound ratchet-tree blob under sender custody.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboundRatchetTreeBlobState {
    /// Encrypted blob staged atomically with a Commit/Add; not yet uploaded.
    PendingUpload,
    /// Uploaded and verified on >= 1 Blossom server before Commit publish; no
    /// availability deadline is set while Commit confirmation or release is pending.
    Uploaded,
    /// Final Welcome delivery was sealed/released with `available_until`; keep
    /// retrievable and verify/repair until `available_until`, then condemn.
    Released,
    /// Obligation ended (deadline passed, Commit abandoned, branch terminally
    /// lost, all Welcomes failed/withdrawn, or founding create refused); delete
    /// remotely using `upload_secret_key` and purge row once gone.
    Condemned,
}

impl OutboundRatchetTreeBlobState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PendingUpload => "pending_upload",
            Self::Uploaded => "uploaded",
            Self::Released => "released",
            Self::Condemned => "condemned",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        match raw {
            "pending_upload" => Ok(Self::PendingUpload),
            "uploaded" => Ok(Self::Uploaded),
            "released" => Ok(Self::Released),
            "condemned" => Ok(Self::Condemned),
            _ => Err("unknown outbound ratchet_tree blob state"),
        }
    }
}

/// Durable sender-custody record for an outbound encrypted ratchet-tree blob.
#[derive(Clone, PartialEq, Eq)]
pub struct OutboundRatchetTreeBlob {
    pub blob_sha256: [u8; 32],
    pub blob_size: u32,
    pub group_id: GroupId,
    pub source_epoch: EpochId,
    pub target_epoch: EpochId,
    pub origin_commit_id: Option<MessageId>,
    pub ciphertext: Vec<u8>,
    pub upload_secret_key: [u8; 32],
    pub locators: Vec<RatchetTreeLocator>,
    pub attempted_locators: Vec<RatchetTreeLocator>,
    pub state: OutboundRatchetTreeBlobState,
    pub created_at: u64,
    pub uploaded_at: Option<u64>,
    pub available_until: Option<u64>,
    pub last_verified_at: Option<u64>,
    pub repair_attempts: u32,
    pub delete_attempts: u32,
    pub next_retry_at: Option<u64>,
    pub condemn_reason: Option<String>,
}

/// Lightweight scheduling/reconciliation view of an [`OutboundRatchetTreeBlob`]
/// excluding stored ciphertext and the ephemeral delete secret key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundRatchetTreeBlobMetadata {
    pub blob_sha256: [u8; 32],
    pub blob_size: u32,
    pub group_id: GroupId,
    pub source_epoch: EpochId,
    pub target_epoch: EpochId,
    pub origin_commit_id: Option<MessageId>,
    pub locators: Vec<RatchetTreeLocator>,
    pub attempted_locators: Vec<RatchetTreeLocator>,
    pub state: OutboundRatchetTreeBlobState,
    pub created_at: u64,
    pub uploaded_at: Option<u64>,
    pub available_until: Option<u64>,
    pub last_verified_at: Option<u64>,
    pub repair_attempts: u32,
    pub delete_attempts: u32,
    pub next_retry_at: Option<u64>,
    pub condemn_reason: Option<String>,
}

impl fmt::Debug for OutboundRatchetTreeBlob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboundRatchetTreeBlob")
            .field("blob_sha256", &hex::encode(self.blob_sha256))
            .field("blob_size", &self.blob_size)
            .field("source_epoch", &self.source_epoch)
            .field("target_epoch", &self.target_epoch)
            .field("has_commit_id", &self.origin_commit_id.is_some())
            .field("ciphertext_len", &self.ciphertext.len())
            .field("upload_secret_key", &"[REDACTED]")
            .field("locator_count", &self.locators.len())
            .field("attempted_locator_count", &self.attempted_locators.len())
            .field("state", &self.state)
            .field("available_until", &self.available_until)
            .field("repair_attempts", &self.repair_attempts)
            .field("delete_attempts", &self.delete_attempts)
            .finish()
    }
}

impl Drop for OutboundRatchetTreeBlob {
    fn drop(&mut self) {
        self.upload_secret_key.zeroize();
    }
}

impl OutboundRatchetTreeBlob {
    pub fn pending_ref(&self) -> PendingRatchetTreeRef {
        PendingRatchetTreeRef {
            version: RATCHET_TREE_REFERENCE_VERSION,
            blob_sha256: self.blob_sha256,
            blob_size: self.blob_size,
        }
    }

    pub fn to_reference(&self, available_until: u64) -> Result<RatchetTreeReference, &'static str> {
        self.pending_ref()
            .into_reference(available_until, self.locators.clone())
    }
}

/// Lifecycle state of an individual invited leaf tied to an outbound external
/// ratchet-tree delivery (`R12`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RatchetTreeInviteCustodyState {
    /// Add was staged/founding; awaiting release timestamp (`available_until`).
    Unreleased,
    /// Welcome released with `available_until`; awaiting authenticated join evidence.
    Active,
    /// Authenticated MLS Commit or application message received on the canonical
    /// branch from this leaf after its Add and before removal/replacement.
    Joined,
    /// Added leaf was removed or replaced, or its branch/Commit was aborted.
    RemovedOrReplaced,
    /// `available_until` elapsed with no completion evidence (`R12` observation).
    Expired,
    /// Host acknowledged/dismissed the `R12` expired-invitation observation.
    Dismissed,
}

impl RatchetTreeInviteCustodyState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unreleased => "unreleased",
            Self::Active => "active",
            Self::Joined => "joined",
            Self::RemovedOrReplaced => "removed_or_replaced",
            Self::Expired => "expired",
            Self::Dismissed => "dismissed",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        match raw {
            "unreleased" => Ok(Self::Unreleased),
            "active" => Ok(Self::Active),
            "joined" => Ok(Self::Joined),
            "removed_or_replaced" => Ok(Self::RemovedOrReplaced),
            "expired" => Ok(Self::Expired),
            "dismissed" => Ok(Self::Dismissed),
            _ => Err("unknown ratchet_tree invite custody state"),
        }
    }
}

/// Durable per-invitee custody row enabling `R8` / `R12` tracking without
/// ever inferring join status from relay ACKs or leaf presence alone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RatchetTreeInviteCustodyRecord {
    pub custody_id: String,
    pub group_id: GroupId,
    pub blob_sha256: [u8; 32],
    pub invitee_identity: Vec<u8>,
    pub key_package_event_id: MessageId,
    pub commit_id: Option<MessageId>,
    pub target_epoch: EpochId,
    pub leaf_index: u32,
    pub leaf_signature_key: Vec<u8>,
    pub is_own_device: bool,
    pub released_at: u64,
    pub available_until: u64,
    pub state: RatchetTreeInviteCustodyState,
    pub observed_at: u64,
}

/// Configurable sender-custody policy (defaults to 30 days retention and
/// 7-day minimum interval between jittered checks while invitees remain unjoined).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RatchetTreeCustodyPolicy {
    pub retention_secs: u64,
    pub repair_check_interval_secs: u64,
}

impl Default for RatchetTreeCustodyPolicy {
    fn default() -> Self {
        Self {
            retention_secs: RATCHET_TREE_CUSTODY_RETENTION_SECS,
            repair_check_interval_secs: RATCHET_TREE_CUSTODY_REPAIR_CHECK_INTERVAL_SECS,
        }
    }
}

#[cfg(test)]
mod outbound_tests {
    use super::*;

    #[test]
    fn canonical_blossom_v1_and_tag_fields_roundtrip() {
        let sha = [0x42; 32];
        let loc =
            RatchetTreeLocator::canonical_blossom_v1("https://blossom.example/", &sha).unwrap();
        assert_eq!(loc.kind, "blossom-v1");
        assert_eq!(
            loc.value,
            format!("https://blossom.example/{}", hex::encode(sha))
        );
        let reference = RatchetTreeReference {
            version: RATCHET_TREE_REFERENCE_VERSION,
            blob_sha256: sha,
            blob_size: 128,
            available_until: 1_900_000_000,
            locators: vec![loc.clone()],
        };
        let fields = reference.to_tag_fields().unwrap();
        assert_eq!(fields[0], "1");
        assert_eq!(fields[1], hex::encode(sha));
        assert_eq!(fields[2], "128");
        assert_eq!(fields[3], "1900000000");
        assert_eq!(fields[4], format!("{} {}", loc.kind, loc.value));

        let mut binary = Vec::new();
        reference.encode_binary_v1(&mut binary).unwrap();
        let mut cursor = binary.as_slice();
        let decoded = RatchetTreeReference::decode_binary_v1(&mut cursor).unwrap();
        assert_eq!(decoded, reference);
        assert!(cursor.is_empty());

        let mut trailing = binary.clone();
        trailing.push(0);
        let mut cursor = trailing.as_slice();
        assert_eq!(
            RatchetTreeReference::decode_binary_v1(&mut cursor).unwrap(),
            reference
        );
        assert_eq!(cursor, &[0]);

        let truncated = &binary[..binary.len() - 1];
        assert!(RatchetTreeReference::decode_binary_v1(&mut &*truncated).is_err());

        assert_eq!(marmot_padded_len(1), Ok(32));
        assert_eq!(marmot_padded_len(8), Ok(32));
        assert_eq!(marmot_padded_len(32), Ok(32));
        assert_eq!(marmot_padded_len(33), Ok(64));
        assert!(marmot_padded_len(0).is_err());
    }

    #[test]
    fn blob_debug_redacts_upload_secret_key() {
        let blob = OutboundRatchetTreeBlob {
            blob_sha256: [0x11; 32],
            blob_size: 64,
            group_id: GroupId::new([1u8; 16]),
            source_epoch: EpochId(1),
            target_epoch: EpochId(2),
            origin_commit_id: None,
            ciphertext: vec![0xaa; 64],
            upload_secret_key: [0x99; 32],
            locators: Vec::new(),
            attempted_locators: Vec::new(),
            state: OutboundRatchetTreeBlobState::PendingUpload,
            created_at: 100,
            uploaded_at: None,
            available_until: None,
            last_verified_at: None,
            repair_attempts: 0,
            delete_attempts: 0,
            next_retry_at: None,
            condemn_reason: None,
        };
        let rendered = format!("{blob:?}");
        assert!(!rendered.contains("99999999"));
        assert!(rendered.contains("[REDACTED]"));
    }

    #[test]
    fn state_parsers_roundtrip() {
        for state in [
            OutboundRatchetTreeBlobState::PendingUpload,
            OutboundRatchetTreeBlobState::Uploaded,
            OutboundRatchetTreeBlobState::Released,
            OutboundRatchetTreeBlobState::Condemned,
        ] {
            assert_eq!(
                OutboundRatchetTreeBlobState::parse(state.as_str()).unwrap(),
                state
            );
        }
        for state in [
            RatchetTreeInviteCustodyState::Unreleased,
            RatchetTreeInviteCustodyState::Active,
            RatchetTreeInviteCustodyState::Joined,
            RatchetTreeInviteCustodyState::RemovedOrReplaced,
            RatchetTreeInviteCustodyState::Expired,
            RatchetTreeInviteCustodyState::Dismissed,
        ] {
            assert_eq!(
                RatchetTreeInviteCustodyState::parse(state.as_str()).unwrap(),
                state
            );
        }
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
