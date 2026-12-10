//! Backup archives (mdk#2628 4.4b, D71, marmot#545): an account's chat history
//! and small state, written as Blossom blobs that only its recovery words open.
//!
//! A backup is blobs and one head, each one Blossom blob at the SHA-256 of
//! its bytes:
//!
//! - one blob per history bundle (`history_bundle.rs`), encrypted as a
//!   bundle is, but under a key the backup's archive key derives;
//! - at most one blob of small-state items, `{"v":1,"items":[...]}` as an
//!   update writes them, without the update's size limit, encrypted the same
//!   way under its own derived key and [`SMALL_STATE_AAD`];
//! - the head, which holds the archive key sealed to the account's recovery
//!   key and the index of the blobs, encrypted under a key the recovery
//!   key's public half derives.
//!
//! The head and the index are UTF-8 JSON objects written without
//! whitespace, members in this order, base64 standard with padding:
//!
//! ```text
//! head  = {"v":1|2,"id":"<32 hex>","key":"<base64>","index":"<base64>"}
//! index = {"v":1,"written_at":t,"writer":"<slot hex>","small_state":L?,"chats":[C,...]}
//!       | {"v":2,"written_at":t,"writer":"<slot hex>","small_state":L?,"chats":[C,...],"lineage":[R,...]}
//! C     = {"chat":"<MLS group id hex>","blobs":[B,...]}
//! B     = {"from":P,"to":P,"expires":t?,"sha256":"<64 hex>","size":n,"server":"<url>"}
//! L     = {"sha256":"<64 hex>","size":n,"server":"<url>"}
//! ```
//!
//! `P` is a chat position and `R` a `ReInit` link as bundles write them. Each
//! `B` is one bundle blob:
//! the stretch its bundle vouches for, when every event in it has expired
//! (absent when one never does), and where it is. Blobs are numbered from 0
//! in index order, each chat's in turn. Key derivation follows the recovery key
//! version: HKDF-SHA384 with `v2` salts and `"marmot backup pointer v2"` AAD
//! for Recovery Key v2 (`head.v = 2`, `pointer.v = 2`), or HKDF-SHA256 with
//! `v1` salts and `"marmot backup pointer v1"` AAD for legacy v1 keys
//! (`head.v = 1`, `pointer.v = 1`). Small-state AAD (`"marmot backup small
//! state v1"`), index AAD (`"marmot backup index v1"`), and the index
//! versions are shared across both versions.
//!
//! An index is `v: 2` when the writer held chats an MLS `ReInit` replaced
//! (mdk#3976): `lineage` then lists those `ReInit`s, so a reader that holds
//! only a newer group restores the older groups' history into the same
//! conversation. Otherwise it is `v: 1`, as before.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use cgka_traits::app_components::{DeviceSlotId, encode_component_vectors};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use hkdf::Hkdf;
use marmot_session::{RecoveryKeyVersion, recovery_key_version};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384};
use storage_sqlite::SmallStateItem;
use zeroize::Zeroizing;

use crate::AppError;
use crate::history_bundle::{
    ChatPosition, HISTORY_BUNDLE_MAX_PLAINTEXT, HistoryBundle, MAX_INTEGER, ReInitLink,
    is_chat_hex, is_hash_hex, is_lower_hex, links_form_chains, open_history_bundle, present,
    seal_history_bundle_with_key,
};
use crate::history_delivery::blossom_server_is_valid;
use crate::small_state::{decode_small_state_items, encode_small_state_items};

/// The length of a backup id.
pub(crate) const BACKUP_ID_LEN: usize = 16;
/// The longest blob a backup holds: a bundle's most plaintext and the AEAD
/// tag. The small-state blob holds no more plaintext than a bundle.
pub(crate) const MAX_BACKUP_BLOB_BYTES: u64 = HISTORY_BUNDLE_MAX_PLAINTEXT as u64 + TAG_LEN as u64;
/// The longest head.
pub(crate) const MAX_BACKUP_HEAD_BYTES: usize = HISTORY_BUNDLE_MAX_PLAINTEXT;
const BACKUP_INDEX_VERSION: u64 = 1;
/// An index that carries `lineage`.
const BACKUP_INDEX_LINEAGE_VERSION: u64 = 2;
const TAG_LEN: usize = 16;
const ARCHIVE_SALT_V1: &[u8] = b"marmot backup v1";
const ARCHIVE_SALT_V2: &[u8] = b"marmot backup v2";
const BLOB_INFO: &[u8] = b"marmot backup blob";
const SMALL_STATE_INFO: &[u8] = b"marmot backup small state";
/// The small-state blob's associated data (shared by v1 and v2).
const SMALL_STATE_AAD: &[u8] = b"marmot backup small state v1";
const INDEX_SALT_V1: &[u8] = b"marmot backup index v1";
const INDEX_SALT_V2: &[u8] = b"marmot backup index v2";
/// The index's associated data (shared by v1 and v2).
const INDEX_AAD: &[u8] = b"marmot backup index v1";
/// The sealed archive key's context starts with what it is for.
const SEAL_PURPOSE_V1: &[u8] = b"marmot backup v1";
const SEAL_PURPOSE_V2: &[u8] = b"marmot backup v2";
/// How many backups a pointer lists at most.
pub(crate) const MAX_POINTER_BACKUPS: usize = 16;
/// The longest pointer content, base64 included: well under the 64 KiB a
/// relay with default limits takes.
const MAX_POINTER_CONTENT_BYTES: usize = 56 * 1024;
const POINTER_SALT_V1: &[u8] = b"marmot backup pointer v1";
const POINTER_SALT_V2: &[u8] = b"marmot backup pointer v2";
const ADDRESS_INFO: &[u8] = b"marmot backup address";
const POINTER_KEY_INFO: &[u8] = b"marmot backup pointer key";
const POINTER_AAD_V1: &[u8] = b"marmot backup pointer v1";
const POINTER_AAD_V2: &[u8] = b"marmot backup pointer v2";
/// The random bytes each pointer's key is derived with.
const POINTER_NONCE_LEN: usize = 32;

const fn archive_salt(version: RecoveryKeyVersion) -> &'static [u8] {
    match version {
        RecoveryKeyVersion::V1 => ARCHIVE_SALT_V1,
        RecoveryKeyVersion::V2 => ARCHIVE_SALT_V2,
    }
}

const fn index_salt(version: RecoveryKeyVersion) -> &'static [u8] {
    match version {
        RecoveryKeyVersion::V1 => INDEX_SALT_V1,
        RecoveryKeyVersion::V2 => INDEX_SALT_V2,
    }
}

const fn seal_purpose(version: RecoveryKeyVersion) -> &'static [u8] {
    match version {
        RecoveryKeyVersion::V1 => SEAL_PURPOSE_V1,
        RecoveryKeyVersion::V2 => SEAL_PURPOSE_V2,
    }
}

const fn pointer_salt(version: RecoveryKeyVersion) -> &'static [u8] {
    match version {
        RecoveryKeyVersion::V1 => POINTER_SALT_V1,
        RecoveryKeyVersion::V2 => POINTER_SALT_V2,
    }
}

const fn pointer_aad(version: RecoveryKeyVersion) -> &'static [u8] {
    match version {
        RecoveryKeyVersion::V1 => POINTER_AAD_V1,
        RecoveryKeyVersion::V2 => POINTER_AAD_V2,
    }
}

fn hkdf_expand_32(
    version: RecoveryKeyVersion,
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0_u8; 32]);
    match version {
        RecoveryKeyVersion::V1 => Hkdf::<Sha256>::new(Some(salt), ikm)
            .expand(info, key.as_mut_slice())
            .expect("32 bytes is a valid HKDF-SHA256 output length"),
        RecoveryKeyVersion::V2 => Hkdf::<Sha384>::new(Some(salt), ikm)
            .expand(info, key.as_mut_slice())
            .expect("32 bytes is a valid HKDF-SHA384 output length"),
    }
    key
}

/// A backup's archive key: fresh for each backup and the source of every
/// blob's key. Only its head holds it, sealed; it is never stored.
pub(crate) struct ArchiveKey {
    version: RecoveryKeyVersion,
    bytes: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for ArchiveKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArchiveKey")
            .field("version", &self.version)
            .field("bytes", &"redacted")
            .finish()
    }
}

impl ArchiveKey {
    pub(crate) fn generate(version: RecoveryKeyVersion) -> Self {
        let mut bytes = Zeroizing::new([0_u8; 32]);
        OsRng.fill_bytes(bytes.as_mut_slice());
        Self { version, bytes }
    }

    pub(crate) const fn version(&self) -> RecoveryKeyVersion {
        self.version
    }

    /// The archive key a head's sealed key opened to, or none unless it is
    /// exactly 32 bytes.
    pub(crate) fn from_opened(version: RecoveryKeyVersion, opened: &[u8]) -> Option<Self> {
        let mut bytes = Zeroizing::new([0_u8; 32]);
        (opened.len() == 32).then(|| {
            bytes.copy_from_slice(opened);
            Self { version, bytes }
        })
    }

    fn expand(&self, info: &[u8]) -> Zeroizing<[u8; 32]> {
        hkdf_expand_32(
            self.version,
            archive_salt(self.version),
            self.bytes.as_slice(),
            info,
        )
    }

    fn blob_key(&self, number: u32) -> Zeroizing<[u8; 32]> {
        let mut info = BLOB_INFO.to_vec();
        info.extend_from_slice(&number.to_be_bytes());
        self.expand(&info)
    }

    fn small_state_key(&self) -> Zeroizing<[u8; 32]> {
        self.expand(SMALL_STATE_INFO)
    }
}

/// A fresh backup id.
pub(crate) fn new_backup_id() -> [u8; BACKUP_ID_LEN] {
    let mut id = [0_u8; BACKUP_ID_LEN];
    OsRng.fill_bytes(&mut id);
    id
}

/// One encrypted blob, and the SHA-256 Blossom names it by.
pub(crate) struct SealedBlob {
    pub(crate) ciphertext: Vec<u8>,
    pub(crate) sha256: [u8; 32],
}

/// Where a blob is: its SHA-256, its size and the Blossom server that holds
/// it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BlobLocator {
    pub(crate) sha256: String,
    pub(crate) size: u64,
    pub(crate) server: String,
}

impl BlobLocator {
    pub(crate) fn new(sealed: &SealedBlob, server: String) -> Self {
        Self {
            sha256: hex::encode(sealed.sha256),
            size: sealed.ciphertext.len() as u64,
            server,
        }
    }

    fn is_well_formed(&self) -> bool {
        is_hash_hex(&self.sha256)
            && (1..=MAX_BACKUP_BLOB_BYTES).contains(&self.size)
            && blossom_server_is_valid(&self.server)
    }

    /// Whether `ciphertext` is the blob this names, by size and hash.
    fn names(&self, ciphertext: &[u8]) -> bool {
        ciphertext.len() as u64 == self.size
            && hex::encode(Sha256::digest(ciphertext)) == self.sha256
    }

    fn sha256_bytes(&self) -> Result<[u8; 32], AppError> {
        let mut hash = [0_u8; 32];
        hex::decode_to_slice(&self.sha256, &mut hash).map_err(|_| backup_error("backup_format"))?;
        Ok(hash)
    }
}

/// What a backup holds and where: readable with the recovery key's public
/// half.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BackupIndex {
    pub(crate) v: u64,
    pub(crate) written_at: u64,
    pub(crate) writer: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub(crate) small_state: Option<BlobLocator>,
    pub(crate) chats: Vec<IndexChat>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub(crate) lineage: Option<Vec<ReInitLink>>,
}

/// One chat's bundle blobs, in chat order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IndexChat {
    pub(crate) chat: String,
    pub(crate) blobs: Vec<IndexBlob>,
}

/// One bundle blob: the stretch its bundle vouches for, when everything in
/// it has expired, and where it is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IndexBlob {
    pub(crate) from: ChatPosition,
    pub(crate) to: ChatPosition,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub(crate) expires: Option<u64>,
    pub(crate) sha256: String,
    pub(crate) size: u64,
    pub(crate) server: String,
}

impl IndexBlob {
    /// The blob `sealed` of `bundle`, held by `server`.
    pub(crate) fn new(bundle: &HistoryBundle, sealed: &SealedBlob, server: String) -> Self {
        let BlobLocator {
            sha256,
            size,
            server,
        } = BlobLocator::new(sealed, server);
        Self {
            from: bundle.from.clone(),
            to: bundle.to.clone(),
            expires: bundle_expires(bundle),
            sha256,
            size,
            server,
        }
    }

    pub(crate) fn locator(&self) -> BlobLocator {
        BlobLocator {
            sha256: self.sha256.clone(),
            size: self.size,
            server: self.server.clone(),
        }
    }

    fn is_well_formed(&self) -> bool {
        self.from.is_well_formed()
            && self.to.is_well_formed()
            && self.from <= self.to
            && self.expires.is_none_or(|at| at <= MAX_INTEGER)
            && self.locator().is_well_formed()
    }
}

/// When every event in `bundle` has expired, or none when one never does: its
/// retention is `0`, disappearing messages off, or it has none.
fn bundle_expires(bundle: &HistoryBundle) -> Option<u64> {
    bundle
        .events
        .iter()
        .try_fold(0, |latest: u64, event| match event.retention {
            Some(seconds) if seconds > 0 => Some(
                latest.max(
                    event
                        .event
                        .created_at
                        .saturating_add(seconds)
                        .min(MAX_INTEGER),
                ),
            ),
            _ => None,
        })
}

impl BackupIndex {
    /// An index of no blobs yet, written at `written_at` by the device at
    /// `writer`.
    pub(crate) fn new(written_at: u64, writer: &DeviceSlotId) -> Self {
        Self {
            v: BACKUP_INDEX_VERSION,
            written_at,
            writer: hex::encode(writer),
            small_state: None,
            chats: Vec::new(),
            lineage: None,
        }
    }

    /// Records the `ReInit`s between the writer's chats, making this a
    /// `v: 2` index when there are any.
    pub(crate) fn set_lineage(&mut self, lineage: Vec<ReInitLink>) {
        if lineage.is_empty() {
            self.v = BACKUP_INDEX_VERSION;
            self.lineage = None;
        } else {
            self.v = BACKUP_INDEX_LINEAGE_VERSION;
            self.lineage = Some(lineage);
        }
    }

    /// The `ReInit`s between the writer's chats.
    pub(crate) fn lineage(&self) -> &[ReInitLink] {
        self.lineage.as_deref().unwrap_or_default()
    }

    /// The number the next bundle blob takes.
    pub(crate) fn next_blob_number(&self) -> Result<u32, AppError> {
        let count = self
            .chats
            .iter()
            .map(|chat| chat.blobs.len())
            .sum::<usize>();
        u32::try_from(count).map_err(|_| backup_error("backup_too_large"))
    }

    /// Adds `blob`, of the chat `chat`, after every blob added so far. A
    /// chat's blobs are added together, in chat order.
    pub(crate) fn push_blob(&mut self, chat: &[u8], blob: IndexBlob) -> Result<(), AppError> {
        let chat = hex::encode(chat);
        match self.chats.iter().position(|held| held.chat == chat) {
            Some(at) if at + 1 == self.chats.len() => self.chats[at].blobs.push(blob),
            Some(_) => return Err(backup_error("backup_chat_order")),
            None => self.chats.push(IndexChat {
                chat,
                blobs: vec![blob],
            }),
        }
        Ok(())
    }

    /// Every bundle blob with its number and its chat, in index order.
    pub(crate) fn blobs(&self) -> impl Iterator<Item = (u32, &IndexChat, &IndexBlob)> {
        self.chats
            .iter()
            .flat_map(|chat| chat.blobs.iter().map(move |blob| (chat, blob)))
            .zip(0_u32..)
            .map(|((chat, blob), number)| (number, chat, blob))
    }

    fn encode(&self) -> Result<Vec<u8>, AppError> {
        serde_json::to_vec(self).map_err(|_| backup_error("backup_format"))
    }

    /// Decode an index, refusing it whole when anything in it breaks the
    /// format: a missing, extra or repeated member, a value out of range, a
    /// chat named twice or with no blobs, a stretch whose `from` is after its
    /// `to`, or a `lineage` on a `v: 1` index, missing from a `v: 2` one, or
    /// that does not form chains of `ReInit`s. Whitespace and member order are not checked, which only the
    /// writer's rule fixes.
    fn decode(bytes: &[u8]) -> Result<Self, AppError> {
        let index: Self =
            serde_json::from_slice(bytes).map_err(|_| backup_error("backup_format"))?;
        let mut chats = std::collections::BTreeSet::new();
        let version_holds = match index.lineage.as_deref() {
            None => index.v == BACKUP_INDEX_VERSION,
            Some(links) => {
                index.v == BACKUP_INDEX_LINEAGE_VERSION
                    && !links.is_empty()
                    && links_form_chains(links)
            }
        };
        let well_formed = version_holds
            && index.written_at <= MAX_INTEGER
            && is_hash_hex(&index.writer)
            && index
                .small_state
                .as_ref()
                .is_none_or(BlobLocator::is_well_formed)
            && index.chats.iter().all(|chat| {
                is_chat_hex(&chat.chat)
                    && chats.insert(chat.chat.as_str())
                    && !chat.blobs.is_empty()
                    && chat.blobs.iter().all(IndexBlob::is_well_formed)
            })
            && index.next_blob_number().is_ok();
        if !well_formed {
            return Err(backup_error("backup_format"));
        }
        Ok(index)
    }
}

/// Bundle blob `number` of a backup: `bundle`, encrypted as bundles are,
/// under the key `archive_key` derives for that number.
pub(crate) fn seal_backup_bundle(
    archive_key: &ArchiveKey,
    number: u32,
    bundle: &HistoryBundle,
) -> Result<SealedBlob, AppError> {
    let sealed = seal_history_bundle_with_key(bundle, archive_key.blob_key(number))?;
    Ok(SealedBlob {
        ciphertext: sealed.ciphertext,
        sha256: sealed.ciphertext_sha256,
    })
}

/// Open bundle blob `number`, which the index lists as `blob` of `chat`.
/// Refused unless it is the blob the index names, it decrypts under that
/// number's key, and its bundle names that chat and that stretch.
pub(crate) fn open_backup_bundle(
    archive_key: &ArchiveKey,
    number: u32,
    chat: &IndexChat,
    blob: &IndexBlob,
    ciphertext: &[u8],
) -> Result<HistoryBundle, AppError> {
    if !blob.locator().names(ciphertext) {
        return Err(backup_error("backup_blob_hash"));
    }
    let bundle = open_history_bundle(
        &archive_key.blob_key(number),
        &blob.locator().sha256_bytes()?,
        ciphertext,
    )?;
    if bundle.chat != chat.chat || bundle.from != blob.from || bundle.to != blob.to {
        return Err(backup_error("backup_blob_mismatch"));
    }
    Ok(bundle)
}

/// A backup's small-state blob: every valid item of `items`, encrypted under
/// the key `archive_key` derives for it. Refused when it would hold more
/// plaintext than a bundle.
pub(crate) fn seal_backup_small_state(
    archive_key: &ArchiveKey,
    items: &[SmallStateItem],
) -> Result<SealedBlob, AppError> {
    let plaintext = Zeroizing::new(encode_small_state_items(items).into_bytes());
    if plaintext.len() > HISTORY_BUNDLE_MAX_PLAINTEXT {
        return Err(backup_error("backup_too_large"));
    }
    let ciphertext = cipher(&archive_key.small_state_key())
        .encrypt(
            &Nonce::default(),
            Payload {
                msg: &plaintext,
                aad: SMALL_STATE_AAD,
            },
        )
        .map_err(|_| backup_error("backup_seal"))?;
    let sha256 = Sha256::digest(&ciphertext).into();
    Ok(SealedBlob { ciphertext, sha256 })
}

/// Open the small-state blob `locator` names. Refused unless it is that
/// blob, it decrypts, and it is an items object; an item that breaks the
/// item rules is skipped, as in an update.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "restoring backups (mdk#2628 4.4c) opens them; only tests do so far"
    )
)]
pub(crate) fn open_backup_small_state(
    archive_key: &ArchiveKey,
    locator: &BlobLocator,
    ciphertext: &[u8],
) -> Result<Vec<SmallStateItem>, AppError> {
    if !locator.names(ciphertext) {
        return Err(backup_error("backup_blob_hash"));
    }
    let plaintext = Zeroizing::new(
        cipher(&archive_key.small_state_key())
            .decrypt(
                &Nonce::default(),
                Payload {
                    msg: ciphertext,
                    aad: SMALL_STATE_AAD,
                },
            )
            .map_err(|_| backup_error("backup_decrypt"))?,
    );
    let content = std::str::from_utf8(&plaintext).map_err(|_| backup_error("backup_format"))?;
    decode_small_state_items(content, HISTORY_BUNDLE_MAX_PLAINTEXT)
}

/// A backup's head: its version (`1` or `2`), its id, its archive key sealed
/// to the recovery key, and its index's ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BackupHead {
    pub(crate) version: RecoveryKeyVersion,
    pub(crate) id: [u8; BACKUP_ID_LEN],
    sealed_key: Vec<u8>,
    index: Vec<u8>,
}

impl BackupHead {
    /// The head of backup `id`: `archive_key` sealed to `recovery_public_key`
    /// and `index` encrypted under the key that public half derives. Refused
    /// with `backup_recovery_key` when it is no key a value can be sealed
    /// to, and with `backup_too_large` when the head would be longer than
    /// [`MAX_BACKUP_HEAD_BYTES`].
    pub(crate) fn seal(
        id: [u8; BACKUP_ID_LEN],
        archive_key: &ArchiveKey,
        recovery_public_key: &[u8],
        index: &BackupIndex,
    ) -> Result<Self, AppError> {
        let version = recovery_key_version(recovery_public_key)
            .ok_or_else(|| backup_error("backup_recovery_key"))?;
        if archive_key.version() != version {
            return Err(backup_error("backup_format"));
        }
        let index = cipher(&index_key(version, recovery_public_key, &id))
            .encrypt(
                &Nonce::default(),
                Payload {
                    msg: &index.encode()?,
                    aad: INDEX_AAD,
                },
            )
            .map_err(|_| backup_error("backup_seal"))?;
        let sealed_key = marmot_session::seal_to_recovery_key(
            recovery_public_key,
            &seal_context(version, &id, &index),
            archive_key.bytes.as_slice(),
        )
        .ok_or(backup_error("backup_recovery_key"))?;
        let head = Self {
            version,
            id,
            sealed_key,
            index,
        };
        if head.encode().len() > MAX_BACKUP_HEAD_BYTES {
            return Err(backup_error("backup_too_large"));
        }
        Ok(head)
    }

    /// The head's bytes, in the canonical form.
    pub(crate) fn encode(&self) -> Vec<u8> {
        format!(
            r#"{{"v":{},"id":"{}","key":"{}","index":"{}"}}"#,
            self.version.wire_version(),
            hex::encode(self.id),
            BASE64_STANDARD.encode(&self.sealed_key),
            BASE64_STANDARD.encode(&self.index),
        )
        .into_bytes()
    }

    /// Decode a head, refusing it when it is longer than
    /// [`MAX_BACKUP_HEAD_BYTES`] or breaks the format: a missing, extra or
    /// repeated member, an unsupported version, an id that is not 32 lowercase
    /// hexadecimal characters, or a `key` or `index` that is not non-empty
    /// base64.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, AppError> {
        let invalid = || backup_error("backup_format");
        if bytes.len() > MAX_BACKUP_HEAD_BYTES {
            return Err(backup_error("backup_too_large"));
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            v: u64,
            id: String,
            key: String,
            index: String,
        }
        let wire: Wire = serde_json::from_slice(bytes).map_err(|_| invalid())?;
        let version = match wire.v {
            1 => RecoveryKeyVersion::V1,
            2 => RecoveryKeyVersion::V2,
            _ => return Err(invalid()),
        };
        let mut id = [0_u8; BACKUP_ID_LEN];
        if !is_lower_hex(&wire.id) || hex::decode_to_slice(&wire.id, &mut id).is_err() {
            return Err(invalid());
        }
        let base64 = |value: &str| {
            BASE64_STANDARD
                .decode(value)
                .ok()
                .filter(|bytes| !bytes.is_empty())
                .ok_or_else(invalid)
        };
        Ok(Self {
            version,
            id,
            sealed_key: base64(&wire.key)?,
            index: base64(&wire.index)?,
        })
    }

    /// The index, opened with the recovery key's public half. Refused when
    /// the key's version mismatches `self.version`, it does not open with
    /// that key, or the index breaks the format.
    pub(crate) fn open_index(&self, recovery_public_key: &[u8]) -> Result<BackupIndex, AppError> {
        let version = recovery_key_version(recovery_public_key)
            .ok_or_else(|| backup_error("backup_recovery_key"))?;
        if self.version != version {
            return Err(backup_error("backup_format"));
        }
        let plaintext = cipher(&index_key(version, recovery_public_key, &self.id))
            .decrypt(
                &Nonce::default(),
                Payload {
                    msg: &self.index,
                    aad: INDEX_AAD,
                },
            )
            .map_err(|_| backup_error("backup_decrypt"))?;
        BackupIndex::decode(&plaintext)
    }

    /// The context and the sealed value the archive key opens from, with
    /// the private half the recovery words derive.
    pub(crate) fn sealed_archive_key(&self) -> (Vec<u8>, &[u8]) {
        (
            seal_context(self.version, &self.id, &self.index),
            &self.sealed_key,
        )
    }
}

/// One backup a pointer lists: its id, when it was written and where its
/// head is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PointerEntry {
    pub(crate) id: String,
    pub(crate) written_at: u64,
    pub(crate) head: BlobLocator,
}

impl PointerEntry {
    pub(crate) fn new(id: &[u8; BACKUP_ID_LEN], written_at: u64, head: BlobLocator) -> Self {
        Self {
            id: hex::encode(id),
            written_at,
            head,
        }
    }
}

/// The backups an account keeps under one recovery key, newest first:
/// the content of its backup pointer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BackupPointer {
    pub(crate) v: u64,
    pub(crate) backups: Vec<PointerEntry>,
}

impl BackupPointer {
    /// A pointer listing `backups`, newest first, for `version`.
    pub(crate) fn new(version: RecoveryKeyVersion, mut backups: Vec<PointerEntry>) -> Self {
        backups.sort_by(|a, b| b.written_at.cmp(&a.written_at).then(b.id.cmp(&a.id)));
        Self {
            v: version.wire_version(),
            backups,
        }
    }

    /// The pointer's content, encrypted under a fresh key the recovery
    /// key's public half derives. Refused with `backup_too_large` past
    /// [`MAX_POINTER_BACKUPS`] or [`MAX_POINTER_CONTENT_BYTES`].
    pub(crate) fn seal(&self, recovery_public_key: &[u8]) -> Result<String, AppError> {
        let version = recovery_key_version(recovery_public_key)
            .ok_or_else(|| backup_error("backup_recovery_key"))?;
        if self.v != version.wire_version() {
            return Err(backup_error("backup_format"));
        }
        if self.backups.len() > MAX_POINTER_BACKUPS {
            return Err(backup_error("backup_too_large"));
        }
        let plaintext = serde_json::to_vec(self).map_err(|_| backup_error("backup_format"))?;
        let mut nonce = [0_u8; POINTER_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        let ciphertext = cipher(&pointer_key(version, recovery_public_key, &nonce))
            .encrypt(
                &Nonce::default(),
                Payload {
                    msg: &plaintext,
                    aad: pointer_aad(version),
                },
            )
            .map_err(|_| backup_error("backup_seal"))?;
        let mut sealed = nonce.to_vec();
        sealed.extend_from_slice(&ciphertext);
        let content = BASE64_STANDARD.encode(sealed);
        if content.len() > MAX_POINTER_CONTENT_BYTES {
            return Err(backup_error("backup_too_large"));
        }
        Ok(content)
    }

    /// Open a pointer's content with the recovery key's public half,
    /// refusing it whole when it does not open or breaks the format: a
    /// missing, extra or repeated member, another version, more than
    /// [`MAX_POINTER_BACKUPS`] backups, an id that is not 32 lowercase
    /// hexadecimal characters or is listed twice, a backup listed before a
    /// newer one, or a head that is no blob a backup may name or is longer
    /// than [`MAX_BACKUP_HEAD_BYTES`].
    pub(crate) fn open(content: &str, recovery_public_key: &[u8]) -> Result<Self, AppError> {
        if content.len() > MAX_POINTER_CONTENT_BYTES {
            return Err(backup_error("backup_too_large"));
        }
        let version = recovery_key_version(recovery_public_key)
            .ok_or_else(|| backup_error("backup_recovery_key"))?;
        let sealed = BASE64_STANDARD
            .decode(content)
            .map_err(|_| backup_error("backup_format"))?;
        if sealed.len() < POINTER_NONCE_LEN {
            return Err(backup_error("backup_format"));
        }
        let (nonce, ciphertext) = sealed.split_at(POINTER_NONCE_LEN);
        let plaintext = cipher(&pointer_key(version, recovery_public_key, nonce))
            .decrypt(
                &Nonce::default(),
                Payload {
                    msg: ciphertext,
                    aad: pointer_aad(version),
                },
            )
            .map_err(|_| backup_error("backup_decrypt"))?;
        let pointer: Self =
            serde_json::from_slice(&plaintext).map_err(|_| backup_error("backup_format"))?;
        let mut ids = std::collections::BTreeSet::new();
        let well_formed = pointer.v == version.wire_version()
            && pointer.backups.len() <= MAX_POINTER_BACKUPS
            && pointer.backups.iter().all(|entry| {
                entry.id.len() == BACKUP_ID_LEN * 2
                    && is_lower_hex(&entry.id)
                    && ids.insert(entry.id.as_str())
                    && entry.written_at <= MAX_INTEGER
                    && entry.head.is_well_formed()
                    && entry.head.size <= MAX_BACKUP_HEAD_BYTES as u64
            })
            && pointer
                .backups
                .windows(2)
                .all(|pair| pair[0].written_at >= pair[1].written_at);
        if !well_formed {
            return Err(backup_error("backup_format"));
        }
        Ok(pointer)
    }
}

/// The `d` tag of the account's backup pointer under a recovery key:
/// anyone with the key's public half derives it.
pub(crate) fn backup_address(recovery_public_key: &[u8]) -> Result<String, AppError> {
    let version = recovery_key_version(recovery_public_key)
        .ok_or_else(|| backup_error("backup_recovery_key"))?;
    Ok(hex::encode(hkdf_expand_32(
        version,
        pointer_salt(version),
        recovery_public_key,
        ADDRESS_INFO,
    )))
}

/// A listed backup, with its index when its head was read and opened.
#[derive(Clone, Debug)]
pub(crate) struct ListedBackup {
    pub(crate) entry: PointerEntry,
    pub(crate) index: Option<BackupIndex>,
}

impl ListedBackup {
    /// Every blob of the backup this device knows: its head, and with an
    /// index, its small state and bundles.
    pub(crate) fn locators(&self) -> Vec<BlobLocator> {
        let mut locators = vec![self.entry.head.clone()];
        if let Some(index) = &self.index {
            locators.extend(index.small_state.clone());
            locators.extend(index.blobs().map(|(_, _, blob)| blob.locator()));
        }
        locators
    }
}

/// Split `listed` into the backups a pointer keeps, newest first, and the
/// ones it drops, at `now`. Kept are the newest two; any older one whose
/// head was not read; and any older one that holds, for some chat, an
/// unexpired stretch starting before every newer kept backup's earliest
/// unexpired one for that chat, if they hold any. A newer backup whose
/// head was not read counts as holding none. At most
/// [`MAX_POINTER_BACKUPS`] are kept, the newest.
pub(crate) fn retain(
    mut listed: Vec<ListedBackup>,
    now: u64,
) -> (Vec<ListedBackup>, Vec<ListedBackup>) {
    listed.sort_by(|a, b| {
        b.entry
            .written_at
            .cmp(&a.entry.written_at)
            .then(b.entry.id.cmp(&a.entry.id))
    });
    let mut kept: Vec<ListedBackup> = Vec::new();
    let mut dropped = Vec::new();
    for backup in listed {
        let keep = kept.len() < 2
            || backup
                .index
                .as_ref()
                .is_none_or(|index| holds_an_older_stretch(index, &kept, now));
        if keep && kept.len() < MAX_POINTER_BACKUPS {
            kept.push(backup);
        } else {
            dropped.push(backup);
        }
    }
    (kept, dropped)
}

/// Whether `index` holds, for some chat, an unexpired stretch that starts
/// before every one of `newer`'s for that chat.
fn holds_an_older_stretch(index: &BackupIndex, newer: &[ListedBackup], now: u64) -> bool {
    index.chats.iter().any(|chat| {
        let Some(from) = earliest_unexpired(chat, now) else {
            return false;
        };
        newer
            .iter()
            .filter_map(|backup| backup.index.as_ref())
            .flat_map(|index| index.chats.iter())
            .filter(|held| held.chat == chat.chat)
            .filter_map(|held| earliest_unexpired(held, now))
            .all(|newer_from| from < newer_from)
    })
}

/// Where `chat`'s earliest stretch not yet expired at `now` starts.
fn earliest_unexpired(chat: &IndexChat, now: u64) -> Option<&ChatPosition> {
    chat.blobs
        .iter()
        .filter(|blob| blob.expires.is_none_or(|at| at > now))
        .map(|blob| &blob.from)
        .min()
}

/// The key a pointer's content is encrypted under, for its `nonce`.
fn pointer_key(
    version: RecoveryKeyVersion,
    recovery_public_key: &[u8],
    nonce: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut info = POINTER_KEY_INFO.to_vec();
    info.extend_from_slice(nonce);
    hkdf_expand_32(version, pointer_salt(version), recovery_public_key, &info)
}

/// The context the archive key is sealed with: the purpose, the backup id
/// and the index ciphertext's SHA-256, each a length-prefixed vector.
fn seal_context(
    version: RecoveryKeyVersion,
    id: &[u8; BACKUP_ID_LEN],
    index_ciphertext: &[u8],
) -> Vec<u8> {
    encode_component_vectors(&[seal_purpose(version), id, &Sha256::digest(index_ciphertext)])
}

/// The key a backup's index is encrypted under: anyone with the recovery
/// key's public half derives it.
fn index_key(
    version: RecoveryKeyVersion,
    recovery_public_key: &[u8],
    id: &[u8; BACKUP_ID_LEN],
) -> Zeroizing<[u8; 32]> {
    hkdf_expand_32(version, index_salt(version), recovery_public_key, id)
}

fn cipher(key: &[u8; 32]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(key.into())
}

fn backup_error(reason: &'static str) -> AppError {
    AppError::DeviceGroupRefused(reason)
}

#[cfg(test)]
mod tests;
