//! History bundles (mdk#2628 4.2a, decision D60): one stretch of one chat's
//! history, packed for one sibling device.
//!
//! A bundle is one UTF-8 JSON object written without whitespace, members in
//! the order below, no member repeated, and every integer a decimal from 0 to
//! 2^53 - 1:
//!
//! ```text
//! {"v":1,"chat":"<MLS group id hex>","from":P,"to":P,"events":[E,...]}
//! {"v":2,"chat":"<MLS group id hex>","from":P,"to":P,"events":[E,...],"lineage":[R,...]}
//! P = {"epoch":e,"at":t,"id":"<64 hex>"}
//! E = {"event":<inner app event>,"epoch":e,"retention":s?,"grant":b?,"keys":[K,...]?}
//! K = {"ciphertext_sha256":"<64 hex>","key":"<64 hex>"}
//! R = {"predecessor":"<MLS group id hex>","successor":"<MLS group id hex>","old_epoch":e,"ciphersuite":n}
//! ```
//!
//! A `v: 2` bundle holds the history of a group an MLS `ReInit` replaced
//! (mdk#3976). Its `lineage` is the `ReInit`s, oldest first, that lead from
//! `chat` to the chat the bundle is delivered for, so a device that joined
//! only the newest group imports it into the same conversation. Every other
//! bundle is `v: 1` and has no `lineage`.
//!
//! `from` and `to` are the ends of the stretch the sender vouches for, both
//! included, in chat order (epoch, `created_at`, id). `retention` appears when
//! the sender holds a retention decision, and `grant` only on the two
//! moderation kinds that need authority. `keys` holds per-file attachment
//! keys, never an epoch's media exporter secret. A bundle's plaintext is at
//! most [`HISTORY_BUNDLE_MAX_PLAINTEXT`] bytes. It is encrypted with
//! ChaCha20-Poly1305 under a fresh one-use key, an all-zero nonce, and
//! [`HISTORY_BUNDLE_AAD`].
//!
//! `history_delivery.rs` carries bundles to a sibling through the device
//! group.

use std::fmt;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use rand::Rng as _;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use cgka_traits::MarmotAppEvent;
use cgka_traits::app_event::AppMessageRetentionDecision;
use cgka_traits::reporting::requires_source_authority;
use storage_sqlite::{HistoryExportEvent, HistoryExportRow, ImportedAppEvent, ImportedFileKey};

use crate::AppError;

/// The most plaintext one bundle holds; a longer history is several bundles
/// over consecutive stretches. It matches the Blossom chunk size, so a bundle
/// too large to send inline is one blob.
pub(crate) const HISTORY_BUNDLE_MAX_PLAINTEXT: usize = 8 * 1024 * 1024;
/// The AEAD's associated data.
pub(crate) const HISTORY_BUNDLE_AAD: &[u8] = b"marmot history bundle v1";
const HISTORY_BUNDLE_VERSION: u64 = 1;
/// A bundle of a `ReInit` predecessor's history, which carries `lineage`.
const HISTORY_BUNDLE_LINEAGE_VERSION: u64 = 2;
/// The most `ReInit`s one bundle's lineage crosses.
pub(crate) const MAX_REINIT_LINKS: usize = 64;
/// The largest integer a bundle carries, as in spec A's messages.
pub(crate) const MAX_INTEGER: u64 = 9_007_199_254_740_991;
/// The longest MLS group id a bundle names, as for small state.
const MAX_CHAT_ID_BYTES: usize = 256;
const TAG_LEN: usize = 16;
const TRACE_TARGET: &str = "marmot_app::history_bundle";

/// A message's place in chat order: its epoch, its `created_at`, then its id.
/// Field order is the comparison order.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChatPosition {
    pub(crate) epoch: u64,
    pub(crate) at: u64,
    pub(crate) id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HistoryBundle {
    pub(crate) v: u64,
    pub(crate) chat: String,
    pub(crate) from: ChatPosition,
    pub(crate) to: ChatPosition,
    pub(crate) events: Vec<BundledEvent>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub(crate) lineage: Option<Vec<ReInitLink>>,
}

/// One MLS `ReInit` of a chat: the group it replaced, the group that
/// replaced it, the replaced group's last epoch and the new ciphersuite.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReInitLink {
    pub(crate) predecessor: String,
    pub(crate) successor: String,
    pub(crate) old_epoch: u64,
    pub(crate) ciphersuite: u16,
}

impl From<storage_sqlite::AppReInitContinuityEdge> for ReInitLink {
    fn from(edge: storage_sqlite::AppReInitContinuityEdge) -> Self {
        Self {
            predecessor: edge.predecessor_group_id_hex,
            successor: edge.successor_group_id_hex,
            old_epoch: edge.old_group_epoch,
            ciphersuite: edge.new_ciphersuite,
        }
    }
}

impl ReInitLink {
    fn is_well_formed(&self) -> bool {
        is_chat_hex(&self.predecessor)
            && is_chat_hex(&self.successor)
            && self.predecessor != self.successor
            && self.old_epoch <= MAX_INTEGER
    }
}

/// Whether `links` lead from the group `from` to the group `to` one `ReInit`
/// at a time, oldest first, at most [`MAX_REINIT_LINKS`] of them and no group
/// twice. No links lead from a group to itself.
pub(crate) fn links_lead(from: &str, links: &[ReInitLink], to: &str) -> bool {
    if links.len() > MAX_REINIT_LINKS {
        return false;
    }
    let mut seen = std::collections::BTreeSet::from([from]);
    let mut at = from;
    for link in links {
        if !link.is_well_formed() || link.predecessor != at || !seen.insert(&link.successor) {
            return false;
        }
        at = &link.successor;
    }
    at == to
}

/// Whether `links` are well-formed chains of `ReInit`s: none empty, no group
/// replaced twice or replacing two, and no cycle.
pub(crate) fn links_form_chains(links: &[ReInitLink]) -> bool {
    let mut successors = std::collections::BTreeMap::new();
    let mut replaced = std::collections::BTreeSet::new();
    for link in links {
        if !link.is_well_formed()
            || successors
                .insert(link.predecessor.as_str(), link.successor.as_str())
                .is_some()
            || !replaced.insert(link.successor.as_str())
        {
            return false;
        }
    }
    // Every group replaces and is replaced at most once, so each link lies
    // on one path or one cycle; walking from the paths' first groups reaches
    // every link only when there is no cycle.
    let mut reached = 0;
    for first in successors.keys().filter(|group| !replaced.contains(*group)) {
        let mut at = *first;
        while let Some(next) = successors.get(at) {
            reached += 1;
            at = next;
        }
    }
    reached == links.len()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BundledEvent {
    pub(crate) event: MarmotAppEvent,
    pub(crate) epoch: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub(crate) retention: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub(crate) grant: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub(crate) keys: Option<Vec<FileKey>>,
}

/// One attachment's `file_key`, named by the `ciphertext_sha256` of the media
/// reference it opens. The key depends on the file's type and name as well as
/// its content, so the plaintext hash alone cannot name it.
///
/// `key` is secret symmetric key material: it is redacted in [`fmt::Debug`]
/// and erased on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileKey {
    pub(crate) ciphertext_sha256: String,
    pub(crate) key: String,
}

impl fmt::Debug for FileKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileKey")
            .field("ciphertext_sha256", &self.ciphertext_sha256)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl Drop for FileKey {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl ZeroizeOnDrop for FileKey {}

/// An optional member is absent or holds a value, never `null`.
pub(crate) fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

impl HistoryBundle {
    /// A bundle of `chat`'s history, delivered for the chat `lineage` leads
    /// to; empty when that is `chat` itself.
    pub(crate) fn new(
        chat: &[u8],
        lineage: &[ReInitLink],
        from: ChatPosition,
        to: ChatPosition,
    ) -> Self {
        Self {
            v: if lineage.is_empty() {
                HISTORY_BUNDLE_VERSION
            } else {
                HISTORY_BUNDLE_LINEAGE_VERSION
            },
            chat: hex::encode(chat),
            from,
            to,
            events: Vec::new(),
            lineage: (!lineage.is_empty()).then(|| lineage.to_vec()),
        }
    }

    /// The most bytes this bundle's encoding can take before any event is
    /// added, whatever its ends turn out to be.
    pub(crate) fn header_bound(chat: &[u8], lineage: &[ReInitLink]) -> usize {
        let widest = ChatPosition {
            epoch: MAX_INTEGER,
            at: MAX_INTEGER,
            id: "0".repeat(64),
        };
        encoded_len(&Self::new(chat, lineage, widest.clone(), widest))
    }

    /// The `ReInit`s from this bundle's chat to the chat it is delivered for.
    pub(crate) fn lineage(&self) -> &[ReInitLink] {
        self.lineage.as_deref().unwrap_or_default()
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>, AppError> {
        serde_json::to_vec(self).map_err(|_| bundle_error("history_bundle_encoding"))
    }

    /// Decode a bundle, refusing it whole when anything in it breaks the
    /// format, its version is not 1 without `lineage` or 2 with a `lineage`
    /// leading on from its chat, or its `from` is after its `to`. An event
    /// that keeps the format can still be dropped on its own by
    /// [`BundledEvent::in_stretch`].
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, AppError> {
        if bytes.len() > HISTORY_BUNDLE_MAX_PLAINTEXT {
            return Err(bundle_error("history_bundle_too_large"));
        }
        let bundle: Self =
            serde_json::from_slice(bytes).map_err(|_| bundle_error("history_bundle_encoding"))?;
        let version_holds = match bundle.lineage.as_deref() {
            None => bundle.v == HISTORY_BUNDLE_VERSION,
            Some(links) => bundle.v == HISTORY_BUNDLE_LINEAGE_VERSION && !links.is_empty(),
        };
        if !version_holds {
            return Err(bundle_error("history_bundle_version"));
        }
        let delivered_for = bundle
            .lineage()
            .last()
            .map_or(bundle.chat.as_str(), |link| link.successor.as_str());
        if !is_chat_hex(&bundle.chat)
            || !links_lead(&bundle.chat, bundle.lineage(), delivered_for)
            || !bundle.from.is_well_formed()
            || !bundle.to.is_well_formed()
            || !bundle.events.iter().all(BundledEvent::is_well_formed)
        {
            return Err(bundle_error("history_bundle_encoding"));
        }
        if bundle.from > bundle.to {
            return Err(bundle_error("history_bundle_stretch"));
        }
        Ok(bundle)
    }
}

impl ChatPosition {
    pub(crate) fn of(event: &MarmotAppEvent, epoch: u64) -> Self {
        Self {
            epoch,
            at: event.created_at,
            id: event.id.clone(),
        }
    }

    pub(crate) fn of_row(row: &HistoryExportRow) -> Self {
        Self {
            epoch: row.source_epoch,
            at: row.created_at,
            id: row.message_id_hex.clone(),
        }
    }

    pub(crate) fn is_well_formed(&self) -> bool {
        self.epoch <= MAX_INTEGER && self.at <= MAX_INTEGER && is_hash_hex(&self.id)
    }
}

/// Fills one bundle with a chat's rows in chat order, closing it before the
/// next event would take its plaintext past the budget.
pub(crate) struct HistoryBundleBuilder {
    bundle: HistoryBundle,
    started: bool,
    taken: bool,
    capacity: usize,
    used: usize,
    oversized: bool,
}

impl HistoryBundleBuilder {
    /// A bundle for `chat`, delivered for the chat `lineage` leads to, whose
    /// stretch starts at `after`, the previous bundle's `to`, or else at the
    /// first row it takes.
    pub(crate) fn new(
        chat: &[u8],
        lineage: &[ReInitLink],
        after: Option<ChatPosition>,
        budget: usize,
    ) -> Self {
        let started = after.is_some();
        let start = after.unwrap_or(ChatPosition {
            epoch: 0,
            at: 0,
            id: String::new(),
        });
        Self {
            bundle: HistoryBundle::new(chat, lineage, start.clone(), start),
            started,
            taken: false,
            capacity: budget.saturating_sub(HistoryBundle::header_bound(chat, lineage)),
            used: 0,
            oversized: false,
        }
    }

    /// Takes the next row after the last one taken, with what the bundle
    /// carries for it, or none for a row that stays out but still lies in the
    /// stretch. Returns false, taking nothing, when the event does not fit.
    /// An event no bundle can carry, too large or outside the format, stays
    /// out, so a receiver never refuses a whole bundle for it. The size check
    /// reserves room for the widest ends, so an event within that reserve of
    /// the budget stays out too; none comes close, as relays cap an event at
    /// 2 MiB.
    pub(crate) fn take(&mut self, position: ChatPosition, event: Option<BundledEvent>) -> bool {
        if !position.is_well_formed() {
            return true;
        }
        if let Some(event) = event {
            let len = event.encoded_len();
            let valid = event.is_well_formed();
            if !valid || len > self.capacity {
                self.oversized |= valid;
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = "take",
                    "leaving out an event no history bundle can carry",
                );
            } else if self.used + len > self.capacity {
                return false;
            } else {
                self.used += len;
                self.bundle.events.push(event);
            }
        }
        if !self.started {
            self.bundle.from = position.clone();
            self.started = true;
        }
        self.bundle.to = position;
        self.taken = true;
        true
    }

    /// Whether it left out a well-formed event too large for its budget,
    /// which a bundle with a larger budget could carry.
    pub(crate) fn left_out_oversized(&self) -> bool {
        self.oversized
    }

    /// The bundle, or none when it took no row.
    pub(crate) fn finish(self) -> Option<HistoryBundle> {
        self.taken.then_some(self.bundle)
    }
}

impl BundledEvent {
    /// `event` as a bundle carries it, with a key for each attachment the
    /// sender can open.
    pub(crate) fn exported(event: HistoryExportEvent, epoch: u64, keys: Vec<FileKey>) -> Self {
        Self {
            event: event.event,
            epoch,
            retention: event.retention_seconds,
            grant: event.moderation_grant,
            keys: (!keys.is_empty()).then_some(keys),
        }
    }

    pub(crate) fn imported(self) -> ImportedAppEvent {
        let event = self.event;
        ImportedAppEvent {
            message_id_hex: event.id,
            source_epoch: self.epoch,
            sender: event.pubkey,
            plaintext: event.content,
            kind: event.kind,
            tags: event.tags,
            created_at: event.created_at,
            retention: self
                .retention
                .map(|seconds| AppMessageRetentionDecision::new(event.created_at, seconds)),
            moderation_grant: self.grant,
            file_keys: self
                .keys
                .unwrap_or_default()
                .into_iter()
                .filter_map(|mut key| {
                    let mut bytes = Zeroizing::new([0_u8; 32]);
                    hex::decode_to_slice(&key.key, bytes.as_mut_slice()).ok()?;
                    Some(ImportedFileKey {
                        ciphertext_sha256: std::mem::take(&mut key.ciphertext_sha256),
                        key: bytes,
                    })
                })
                .collect(),
        }
    }

    /// The encoded size this event adds to a bundle, its separating comma
    /// included.
    pub(crate) fn encoded_len(&self) -> usize {
        encoded_len(self) + 1
    }

    /// Whether this event lies in `bundle`'s stretch and carries `grant` only
    /// on a kind that needs authority. An event that does not is dropped on
    /// its own; its id and content are the importer's to check.
    pub(crate) fn in_stretch(&self, bundle: &HistoryBundle) -> bool {
        let position = ChatPosition::of(&self.event, self.epoch);
        (self.grant.is_none() || requires_source_authority(self.event.kind))
            && bundle.from <= position
            && position <= bundle.to
    }

    fn is_well_formed(&self) -> bool {
        let event = &self.event;
        is_hash_hex(&event.id)
            && is_hash_hex(&event.pubkey)
            && event.created_at <= MAX_INTEGER
            && event.kind <= MAX_INTEGER
            && self.epoch <= MAX_INTEGER
            && self.retention.is_none_or(|seconds| seconds <= MAX_INTEGER)
            && self.keys.as_ref().is_none_or(|keys| {
                !keys.is_empty()
                    && keys
                        .iter()
                        .all(|key| is_hash_hex(&key.ciphertext_sha256) && is_hash_hex(&key.key))
            })
    }
}

/// A bundle encrypted under its own key. `key` and `ciphertext_sha256` are
/// what the carrying message seals to the receiving device.
pub(crate) struct SealedHistoryBundle {
    pub(crate) key: Zeroizing<[u8; 32]>,
    pub(crate) ciphertext: Vec<u8>,
    pub(crate) ciphertext_sha256: [u8; 32],
}

pub(crate) fn seal_history_bundle(bundle: &HistoryBundle) -> Result<SealedHistoryBundle, AppError> {
    let mut key = Zeroizing::new([0_u8; 32]);
    UnwrapErr(SysRng).fill_bytes(key.as_mut());
    seal_history_bundle_with_key(bundle, key)
}

/// A bundle encrypted under `key`, which the caller uses for this bundle
/// only, so the all-zero nonce never repeats under it: a backup derives one
/// per blob (`backup_archive.rs`).
pub(crate) fn seal_history_bundle_with_key(
    bundle: &HistoryBundle,
    key: Zeroizing<[u8; 32]>,
) -> Result<SealedHistoryBundle, AppError> {
    let plaintext = Zeroizing::new(bundle.encode()?);
    if plaintext.len() > HISTORY_BUNDLE_MAX_PLAINTEXT {
        return Err(bundle_error("history_bundle_too_large"));
    }
    let ciphertext = cipher(&key)?
        .encrypt(
            &Nonce::default(),
            Payload {
                msg: &plaintext,
                aad: HISTORY_BUNDLE_AAD,
            },
        )
        .map_err(|_| bundle_error("history_bundle_seal"))?;
    let ciphertext_sha256 = Sha256::digest(&ciphertext).into();
    Ok(SealedHistoryBundle {
        key,
        ciphertext,
        ciphertext_sha256,
    })
}

/// Open a bundle the carrying message vouched for with `key` and
/// `ciphertext_sha256`.
pub(crate) fn open_history_bundle(
    key: &[u8; 32],
    ciphertext_sha256: &[u8; 32],
    ciphertext: &[u8],
) -> Result<HistoryBundle, AppError> {
    if ciphertext.len() > HISTORY_BUNDLE_MAX_PLAINTEXT + TAG_LEN {
        return Err(bundle_error("history_bundle_too_large"));
    }
    if Sha256::digest(ciphertext).as_slice() != ciphertext_sha256 {
        return Err(bundle_error("history_bundle_hash"));
    }
    let plaintext = Zeroizing::new(
        cipher(key)?
            .decrypt(
                &Nonce::default(),
                Payload {
                    msg: ciphertext,
                    aad: HISTORY_BUNDLE_AAD,
                },
            )
            .map_err(|_| bundle_error("history_bundle_decrypt"))?,
    );
    HistoryBundle::decode(&plaintext)
}

fn cipher(key: &[u8; 32]) -> Result<ChaCha20Poly1305, AppError> {
    ChaCha20Poly1305::new_from_slice(key).map_err(|_| bundle_error("history_bundle_decrypt"))
}

fn encoded_len<T: Serialize>(value: &T) -> usize {
    serde_json::to_vec(value).map_or(usize::MAX, |bytes| bytes.len())
}

/// Whether `chat` names an MLS group id as a bundle does: one to
/// [`MAX_CHAT_ID_BYTES`] bytes in lowercase hexadecimal.
pub(crate) fn is_chat_hex(chat: &str) -> bool {
    chat.len() <= 2 * MAX_CHAT_ID_BYTES
        && !chat.is_empty()
        && chat.len().is_multiple_of(2)
        && is_lower_hex(chat)
}

pub(crate) fn is_hash_hex(value: &str) -> bool {
    value.len() == 64 && is_lower_hex(value)
}

pub(crate) fn is_lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn bundle_error(reason: &'static str) -> AppError {
    AppError::DeviceGroupRefused(reason)
}

#[cfg(test)]
mod tests;
