//! Records other accounts publish: relay lists and KeyPackages.
//!
//! Typed relay-list status, the directory's freshness and selection primitives,
//! and stateless KeyPackage handling: parsing and tag validation, cached-entry
//! checks, ranking, selection and revocation evidence. They hold no
//! `MarmotApp` state. The account's own KeyPackage inventory stays in
//! `crate::key_package_records`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;
use std::time::{Duration, SystemTime};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use cgka_engine::key_package::{KeyPackageMetadata, KeyPackageRequirements, key_package_metadata};
use cgka_traits::DEFAULT_CIPHERSUITE_ID;
use cgka_traits::app_components::{
    ACCOUNT_IDENTITY_PROOF_COMPONENT_ID, ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID, DeviceSlotId,
    PRIVATE_USE_APP_COMPONENT_ID_START,
};
use cgka_traits::engine::KeyPackage;
use cgka_traits::group::ProtocolProfile;
use cgka_traits::{MessageId, TransportEndpoint, derive_suite_slot, parse_canonical_slot_id};
use serde::{Deserialize, Serialize};
use transport_nostr_adapter::parse_nip65_relay_set;
use transport_nostr_adapter::{
    KIND_MARMOT_INBOX_RELAY_LIST, KIND_MARMOT_KEY_PACKAGE, KIND_NIP65_RELAY_LIST,
    RELAY_REPLAY_PAGE_LIMIT,
};
use transport_nostr_peeler::NostrTransportEvent;

use super::unix_now_seconds;
use crate::error::{DirectoryError, MissingKeyPackageReason};
use crate::{DirectoryKeyPackage, UserDirectoryRecord};
use storage_sqlite::{
    PublicKeyPackageBarrierKind, PublicKeyPackageBarrierRecord, PublicKeyPackageEvidenceSnapshot,
    PublicKeyPackageReplacementRecord, public_key_package_evidence_retained,
};
use transport_nostr::{DirectoryEventQuery, DirectoryRelayEventRecord as RelayEventRecord};

/// Maximum number of raw tags retained in cached [`AccountRelayListState`]
/// for lossless post-onboarding relay-list repair.
pub const MAX_CACHED_RELAY_LIST_RAW_TAGS: usize = 256;
/// Maximum total number of string fields across all retained raw tags.
pub const MAX_CACHED_RELAY_LIST_RAW_FIELDS: usize = 1_024;
/// Maximum estimated serialized byte budget across all retained raw tags.
pub const MAX_CACHED_RELAY_LIST_RAW_TAG_BYTES: usize = 32 * 1024;
/// Maximum UTF-8 byte length retained for cached relay-list event `content`.
pub const MAX_CACHED_RELAY_LIST_CONTENT_BYTES: usize = 16 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountRelayListStatus {
    pub complete: bool,
    pub missing: Vec<MissingRelayListKind>,
    pub default_relays: Vec<String>,
    pub bootstrap_relays: Vec<String>,
    pub nip65: AccountRelayListState,
    pub inbox: AccountRelayListState,
}

impl AccountRelayListStatus {
    pub fn empty() -> Self {
        let mut status = Self {
            complete: false,
            missing: Vec::new(),
            default_relays: Vec::new(),
            bootstrap_relays: Vec::new(),
            nip65: AccountRelayListState::empty_for_kind(KIND_NIP65_RELAY_LIST),
            inbox: AccountRelayListState::empty_for_kind(KIND_MARMOT_INBOX_RELAY_LIST),
        };
        status.refresh();
        status
    }

    pub fn refresh(&mut self) {
        self.default_relays = self.nip65.relays.clone();
        self.missing = Vec::new();
        if self.nip65.relays.is_empty() {
            self.missing.push(MissingRelayListKind::Nip65);
        }
        if self.inbox.relays.is_empty() {
            self.missing.push(MissingRelayListKind::Inbox);
        }
        self.complete = self.missing.is_empty();
    }
}

/// A relay list the account is missing. Typed so FFI clients can localize
/// each kind without parsing protocol-jargon strings (mdk#565).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum MissingRelayListKind {
    /// NIP-65 relay list (kind 10002) — where this account publishes
    /// ("outbox"/write-side). Missing when the account has no NIP-65 relays.
    #[serde(rename = "nip65")]
    Nip65,
    /// Marmot inbox relay list (kind 10050) — where this account receives
    /// ("inbox"/read-side). Missing when the account has no inbox relays.
    #[serde(rename = "inbox")]
    Inbox,
}

impl MissingRelayListKind {
    /// Stable lowercase token, kept for the existing CLI `--json` / plain
    /// output contract (`"missing": ["nip65","inbox"]`). NOT a localization
    /// key — clients localize from the enum variant, not this string.
    pub fn token(self) -> &'static str {
        match self {
            Self::Nip65 => "nip65",
            Self::Inbox => "inbox",
        }
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountRelayListState {
    pub kind: u64,
    /// Timestamp of the replaceable event that produced this cached state.
    ///
    /// Zero denotes a legacy or caller-constructed state with unknown recency.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub created_at: u64,
    /// Direction-appropriate relay targets for this list.
    ///
    /// For NIP-65 kind 10002 this is specifically the write-capable set:
    /// unmarked and `write` entries, excluding `read`-only entries. For the
    /// Marmot inbox list this is the declared inbox relay set.
    pub relays: Vec<String>,
    /// NIP-65 read-capable relays, including unmarked entries.
    ///
    /// Empty for non-NIP-65 lists and for cache records written before
    /// directional roles were persisted.
    #[serde(default)]
    pub read_relays: Vec<String>,
    /// NIP-65 write-capable relays, including unmarked entries.
    ///
    /// This is the explicit directional counterpart of the compatibility
    /// `relays` field. Empty for non-NIP-65 lists and for legacy cache records.
    #[serde(default)]
    pub write_relays: Vec<String>,
    /// Event id of the replaceable event that produced this cached state, when
    /// known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    /// Bounded raw Nostr tag vector from the cached event in exact order,
    /// enabling lossless post-onboarding repair that preserves unknown tags and
    /// original URL/marker spellings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_tags: Option<Vec<Vec<String>>>,
    /// Bounded raw event `content` from the cached event when non-empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// `true` when the cached event exceeded safe raw-tag or content retention
    /// bounds so automatic repair must fall back to manual review rather than
    /// risk dropping unknown tags or content.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub raw_event_truncated: bool,
}

impl std::fmt::Debug for AccountRelayListState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountRelayListState")
            .field("kind", &self.kind)
            .field("created_at", &self.created_at)
            .field("relay_count", &self.relays.len())
            .field("read_relay_count", &self.read_relays.len())
            .field("write_relay_count", &self.write_relays.len())
            .field("has_event_id", &self.event_id.is_some())
            .field("raw_tag_count", &self.raw_tags.as_ref().map(Vec::len))
            .field("has_content", &self.content.is_some())
            .field("raw_event_truncated", &self.raw_event_truncated)
            .finish()
    }
}

impl AccountRelayListState {
    pub fn empty_for_kind(kind: u64) -> Self {
        Self {
            kind,
            created_at: 0,
            relays: Vec::new(),
            read_relays: Vec::new(),
            write_relays: Vec::new(),
            event_id: None,
            raw_tags: None,
            content: None,
            raw_event_truncated: false,
        }
    }

    /// Compare only the parsed relay-list declaration fields (`kind`,
    /// `created_at`, `relays`, `read_relays`, `write_relays`), ignoring
    /// optional raw-event metadata so pre-upgrade cache rows compare equal to
    /// freshly parsed copies of the same event.
    pub fn same_declarations(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.created_at == other.created_at
            && self.relays == other.relays
            && self.read_relays == other.read_relays
            && self.write_relays == other.write_relays
    }

    /// Attach bounded event metadata (`event_id`, `raw_tags`, `content`, and
    /// truncation guard) from `event` without changing parsed relay lists.
    pub fn with_event_metadata(mut self, event: &NostrTransportEvent) -> Self {
        let trimmed_id = event.id.trim();
        self.event_id = (!trimmed_id.is_empty()).then(|| trimmed_id.to_owned());
        let mut total_fields: usize = 0;
        let mut tag_bytes: usize = 0;
        let mut tags_fit = event.tags.len() <= MAX_CACHED_RELAY_LIST_RAW_TAGS;
        if tags_fit {
            for tag in &event.tags {
                total_fields = total_fields.saturating_add(tag.len());
                // Charge framing overhead per tag and per field so many empty
                // strings cannot bypass the byte budget.
                tag_bytes = tag_bytes.saturating_add(4);
                for field in tag {
                    tag_bytes = tag_bytes.saturating_add(field.len().saturating_add(4));
                }
                if total_fields > MAX_CACHED_RELAY_LIST_RAW_FIELDS
                    || tag_bytes > MAX_CACHED_RELAY_LIST_RAW_TAG_BYTES
                {
                    tags_fit = false;
                    break;
                }
            }
        }
        let content_fits = event.content.len() <= MAX_CACHED_RELAY_LIST_CONTENT_BYTES;
        if tags_fit && content_fits {
            self.raw_tags = Some(event.tags.clone());
            self.content = (!event.content.is_empty()).then(|| event.content.clone());
            self.raw_event_truncated = false;
        } else {
            self.raw_tags = None;
            self.content = None;
            self.raw_event_truncated = true;
        }
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchedKeyPackage {
    pub account_id_hex: String,
    pub key_package: KeyPackage,
    pub key_package_id: String,
    pub key_package_ref_hex: String,
    pub key_package_event_id: String,
    pub created_at: u64,
    pub source_relays: Vec<String>,
    pub relay_lists: AccountRelayListStatus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectoryFreshness {
    /// The selection time, in Unix seconds.
    pub(crate) now: u64,
    pub(crate) max_created_at: u64,
}

impl DirectoryFreshness {
    pub(crate) fn from_now(max_future_skew: Duration) -> Self {
        Self::at(unix_now_seconds(), max_future_skew)
    }

    pub(crate) fn at(now: u64, max_future_skew: Duration) -> Self {
        Self {
            now,
            max_created_at: now.saturating_add(max_future_skew.as_secs()),
        }
    }

    pub(crate) fn accepts(self, record: &RelayEventRecord) -> bool {
        record.event.created_at <= self.max_created_at
    }

    /// Published no more than [`KEY_PACKAGE_FRESHNESS`] before selection.
    fn is_fresh_key_package(self, created_at: u64) -> bool {
        created_at.saturating_add(KEY_PACKAGE_FRESHNESS.as_secs()) >= self.now
    }
}

#[derive(Debug)]
pub(crate) struct DirectorySelection<T> {
    pub(crate) value: T,
    pub(crate) rejected_future: bool,
}

pub fn sort_directory_records(records: &mut [RelayEventRecord]) {
    records.sort_by(|a, b| {
        a.event
            .created_at
            .cmp(&b.event.created_at)
            .then_with(|| a.event.id.cmp(&b.event.id))
    });
}

#[cfg(any(test, feature = "test-support"))]
pub fn relays_from_relay_list_event(event: &NostrTransportEvent) -> Vec<String> {
    relay_list_state_from_event(event)
        .map(|state| state.relays)
        .unwrap_or_default()
}

pub fn relay_list_state_from_event(event: &NostrTransportEvent) -> Option<AccountRelayListState> {
    match event.kind {
        KIND_NIP65_RELAY_LIST => {
            let relay_set = parse_nip65_relay_set(event);
            let read_relays = relay_set
                .read_relays
                .into_iter()
                .map(|endpoint| endpoint.0)
                .collect::<Vec<_>>();
            let write_relays = relay_set
                .write_relays
                .into_iter()
                .map(|endpoint| endpoint.0)
                .collect::<Vec<_>>();
            Some(
                AccountRelayListState {
                    kind: KIND_NIP65_RELAY_LIST,
                    created_at: event.created_at,
                    relays: write_relays.clone(),
                    read_relays,
                    write_relays,
                    event_id: None,
                    raw_tags: None,
                    content: None,
                    raw_event_truncated: false,
                }
                .with_event_metadata(event),
            )
        }
        KIND_MARMOT_INBOX_RELAY_LIST => {
            let mut relays = Vec::new();
            for tag in &event.tags {
                if tag.first().is_some_and(|name| name == "relay")
                    && let Some(value) = tag.get(1).filter(|value| !value.trim().is_empty())
                {
                    push_unique_strings(&mut relays, [value.clone()]);
                }
            }
            Some(
                AccountRelayListState {
                    kind: KIND_MARMOT_INBOX_RELAY_LIST,
                    created_at: event.created_at,
                    relays,
                    read_relays: Vec::new(),
                    write_relays: Vec::new(),
                    event_id: None,
                    raw_tags: None,
                    content: None,
                    raw_event_truncated: false,
                }
                .with_event_metadata(event),
            )
        }
        _ => None,
    }
}

pub fn push_unique_strings(values: &mut Vec<String>, candidates: impl IntoIterator<Item = String>) {
    for candidate in candidates {
        if !values.contains(&candidate) {
            values.push(candidate);
        }
    }
}

/// Evidence from a complete supplementary lookup, used only to restrict the
/// direct diagnostic API's existing future-record cache fallback.
pub(crate) struct KeyPackageRecoveryEvidence {
    account: String,
    winners: Vec<NostrTransportEvent>,
    deletions: Vec<NostrTransportEvent>,
}

/// Public lookup target metadata; deliberately excludes KeyPackage bytes.
#[derive(Clone)]
pub(crate) struct KeyPackageRecoveryTarget {
    pub(crate) event_id: String,
    pub(crate) slot: String,
    pub(crate) created_at: u64,
}

impl KeyPackageRecoveryTarget {
    pub(crate) fn from_cached(cached: &DirectoryKeyPackage) -> Self {
        Self {
            event_id: cached.key_package_event_id.trim().to_ascii_lowercase(),
            slot: cached.key_package_id.clone(),
            created_at: cached.created_at,
        }
    }
}

impl KeyPackageRecoveryEvidence {
    pub(crate) fn allows_cached(&self, cached: &DirectoryKeyPackage) -> bool {
        self.allows_target(&KeyPackageRecoveryTarget::from_cached(cached))
            && !derived_secondary_deleted_with(
                &self.account,
                &cached.key_package_id,
                cached.created_at,
                &self.deletions,
                || cached_key_package_ciphersuite(cached),
            )
    }
    pub(crate) fn allows_target(&self, target: &KeyPackageRecoveryTarget) -> bool {
        !package_is_deleted(
            &self.account,
            &target.event_id,
            &target.slot,
            target.created_at,
            &self.deletions,
        ) && !self.winners.iter().any(|winner| {
            winner.tag_value("d") == Some(target.slot.as_str())
                && newest_publication_first(winner, target.created_at, &target.event_id).is_lt()
        })
    }
}

/// Slot order: the later `created_at` first and, on a tie, the lower event id,
/// which NIP-01 keeps as the slot's current publication.
pub(crate) fn newest_publication_first(
    event: &NostrTransportEvent,
    created_at: u64,
    event_id: &str,
) -> std::cmp::Ordering {
    created_at
        .cmp(&event.created_at)
        .then_with(|| event.id.as_str().cmp(event_id))
}

/// Collapse fresh slot winners before applying deletions, retaining invalid,
/// obsolete and incompatible replacements as barriers against older material.
pub(crate) fn without_revoked_slot_winners(
    account: &str,
    mut records: Vec<RelayEventRecord>,
    deletions: &[RelayEventRecord],
    freshness: DirectoryFreshness,
) -> (Vec<RelayEventRecord>, KeyPackageRecoveryEvidence) {
    records.sort_by(|a, b| newest_publication_first(&a.event, b.event.created_at, &b.event.id));
    let deletions = verified_deletions(account, deletions);
    let mut slots = BTreeSet::new();
    let mut winners = Vec::new();
    records.retain(|record| {
        let event = &record.event;
        if event.kind != KIND_MARMOT_KEY_PACKAGE || event.pubkey != account {
            return false;
        }
        if freshness.accepts(record) {
            if let Some(slot) = event.tag_value("d").filter(|slot| !slot.is_empty())
                && !slots.insert(slot.to_owned())
            {
                return false;
            }
            winners.push(event.clone());
        }
        let slot = event.tag_value("d").unwrap_or_default();
        !package_is_deleted(account, &event.id, slot, event.created_at, &deletions)
            && !event_is_deleted_as_derived_secondary(account, event, &deletions)
    });
    (
        records,
        KeyPackageRecoveryEvidence {
            account: account.to_owned(),
            winners,
            deletions,
        },
    )
}

/// The account's signed kind 5 requests among `records`.
pub(crate) fn verified_deletions(
    account: &str,
    records: &[RelayEventRecord],
) -> Vec<NostrTransportEvent> {
    records
        .iter()
        .filter(|record| {
            record.event.kind == 5
                && record.event.pubkey == account
                && record.event.to_verified_nostr_event().is_ok()
        })
        .map(|record| record.event.clone())
        .collect()
}

pub(crate) fn key_package_a_tag_slot<'a>(reference: &'a str, account: &str) -> Option<&'a str> {
    let mut parts = reference.splitn(3, ':');
    let kind = parts.next()?.parse::<u16>().ok()?;
    let author = parts.next()?;
    let slot = parts.next()?;
    (kind == KIND_MARMOT_KEY_PACKAGE as u16 && author.eq_ignore_ascii_case(account)).then_some(slot)
}

pub(crate) fn package_is_deleted(
    account: &str,
    event_id: &str,
    slot: &str,
    created_at: u64,
    deletions: &[NostrTransportEvent],
) -> bool {
    deletions.iter().any(|deletion| {
        deletion
            .tag_values("e")
            .iter()
            .any(|reference| !event_id.is_empty() && reference.eq_ignore_ascii_case(event_id))
            || (created_at <= deletion.created_at
                && deletion
                    .tag_values("a")
                    .iter()
                    .any(|reference| key_package_a_tag_slot(reference, account) == Some(slot)))
    })
}

/// Whether a derived secondary suite slot `d_s = derive_suite_slot(d_p, cs)`
/// (`cs != 0x0001`) is covered by a NIP-09 `a`-tag deletion targeting `d_p` at
/// or after `created_at` (`transports/nostr.md`, "Slot deletion").
pub(crate) fn derived_secondary_is_deleted(
    account: &str,
    slot: &str,
    ciphersuite: u16,
    created_at: u64,
    deletions: &[NostrTransportEvent],
) -> bool {
    if ciphersuite == DEFAULT_CIPHERSUITE_ID {
        return false;
    }
    let Some(secondary_slot) = parse_canonical_slot_id(slot) else {
        return false;
    };
    deletions.iter().any(|deletion| {
        created_at <= deletion.created_at
            && deletion.tag_values("a").iter().any(|reference| {
                key_package_a_tag_slot(reference, account)
                    .and_then(parse_canonical_slot_id)
                    .is_some_and(|primary_slot| {
                        primary_slot != secondary_slot
                            && derive_suite_slot(&primary_slot, ciphersuite) == secondary_slot
                    })
            })
    })
}

fn event_mls_ciphersuite_tag(event: &NostrTransportEvent) -> Option<u16> {
    let raw = event.tag_value("mls_ciphersuite")?;
    let hex_digits = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X"))?;
    u16::from_str_radix(hex_digits, 16).ok()
}

/// Read the authoritative ciphersuite of a cached KeyPackage. Undecodable bytes
/// fail validation independently at selection/use time, so callers fail open.
pub(crate) fn cached_key_package_ciphersuite(cached: &DirectoryKeyPackage) -> Option<u16> {
    let kp = key_package_from_hex_with_optional_source(
        &cached.key_package_hex,
        &cached.key_package_event_id,
    )
    .ok()?;
    Some(key_package_metadata(&kp).ok()?.ciphersuite)
}

fn has_canonical_primary_deletion_for_other_slot(
    account: &str,
    slot: &str,
    created_at: u64,
    deletions: &[NostrTransportEvent],
) -> bool {
    let Some(secondary_slot) = parse_canonical_slot_id(slot) else {
        return false;
    };
    deletions.iter().any(|deletion| {
        created_at <= deletion.created_at
            && deletion.tag_values("a").iter().any(|reference| {
                key_package_a_tag_slot(reference, account)
                    .and_then(parse_canonical_slot_id)
                    .is_some_and(|primary_slot| primary_slot != secondary_slot)
            })
    })
}

fn derived_secondary_deleted_with(
    account: &str,
    slot: &str,
    created_at: u64,
    deletions: &[NostrTransportEvent],
    ciphersuite: impl FnOnce() -> Option<u16>,
) -> bool {
    if !has_canonical_primary_deletion_for_other_slot(account, slot, created_at, deletions) {
        return false;
    }
    // Undecodable KeyPackages fail validation independently elsewhere.
    let Some(ciphersuite) = ciphersuite() else {
        return false;
    };
    derived_secondary_is_deleted(account, slot, ciphersuite, created_at, deletions)
}

pub(crate) fn event_is_deleted_as_derived_secondary(
    account: &str,
    event: &NostrTransportEvent,
    deletions: &[NostrTransportEvent],
) -> bool {
    let slot = event.tag_value("d").unwrap_or_default();
    if let Some(tag_cs) = event_mls_ciphersuite_tag(event)
        && !derived_secondary_is_deleted(account, slot, tag_cs, event.created_at, deletions)
    {
        return false;
    }
    derived_secondary_deleted_with(account, slot, event.created_at, deletions, || {
        key_package_and_metadata(event)
            .ok()
            .map(|(_, metadata)| metadata.ciphersuite)
    })
}

fn should_replace_relay_list_state(
    current: &AccountRelayListState,
    candidate: &AccountRelayListState,
) -> bool {
    if candidate.created_at > current.created_at {
        return true;
    }
    if candidate.created_at == 0
        && current.created_at == 0
        && current.relays.is_empty()
        && !candidate.relays.is_empty()
    {
        return true;
    }
    // Enrich pre-upgrade cache rows that lack raw-event metadata when the same
    // replaceable event (matching timestamp and declarations) is re-fetched.
    let current_lacks_metadata = current.raw_tags.is_none() && !current.raw_event_truncated;
    let candidate_has_metadata = candidate.raw_tags.is_some() || candidate.raw_event_truncated;
    let declarations_match = current.same_declarations(candidate)
        || (current.kind == KIND_NIP65_RELAY_LIST
            && candidate.kind == KIND_NIP65_RELAY_LIST
            && current.created_at == candidate.created_at
            && current.read_relays.is_empty()
            && current.write_relays.is_empty()
            && current.relays == candidate.relays);
    candidate.created_at == current.created_at
        && candidate.created_at > 0
        && current_lacks_metadata
        && candidate_has_metadata
        && declarations_match
}

pub(crate) fn merge_relay_list_status(
    mut current: AccountRelayListStatus,
    candidate: AccountRelayListStatus,
) -> AccountRelayListStatus {
    if should_replace_relay_list_state(&current.nip65, &candidate.nip65) {
        current.nip65 = candidate.nip65;
    }
    if should_replace_relay_list_state(&current.inbox, &candidate.inbox) {
        current.inbox = candidate.inbox;
    }
    push_unique_strings(&mut current.bootstrap_relays, candidate.bootstrap_relays);
    current.refresh();
    current
}

pub fn relay_list_status_from_records(
    account_id_hex: &str,
    mut records: Vec<RelayEventRecord>,
) -> AccountRelayListStatus {
    sort_directory_records(&mut records);
    let mut status = AccountRelayListStatus::empty();
    let mut seen_nip65 = false;
    let mut seen_inbox = false;
    for record in records {
        if record.event.pubkey != account_id_hex {
            continue;
        }
        let Some(state) = relay_list_state_from_event(&record.event) else {
            continue;
        };
        match record.event.kind {
            KIND_NIP65_RELAY_LIST if !seen_nip65 || state.created_at > status.nip65.created_at => {
                status.nip65 = state;
                seen_nip65 = true;
            }
            KIND_MARMOT_INBOX_RELAY_LIST
                if !seen_inbox || state.created_at > status.inbox.created_at =>
            {
                status.inbox = state;
                seen_inbox = true;
            }
            KIND_NIP65_RELAY_LIST | KIND_MARMOT_INBOX_RELAY_LIST => {}
            _ => continue,
        }
        push_unique_strings(
            &mut status.bootstrap_relays,
            record
                .endpoints
                .iter()
                .map(|endpoint| endpoint.0.clone())
                .collect::<Vec<_>>(),
        );
    }
    status.refresh();
    status
}

pub(crate) fn fresh_relay_list_status_from_records(
    account_id_hex: &str,
    mut records: Vec<RelayEventRecord>,
    freshness: DirectoryFreshness,
) -> DirectorySelection<AccountRelayListStatus> {
    let mut rejected_future = false;
    records.retain(|record| {
        if record.event.pubkey != account_id_hex
            || !matches!(
                record.event.kind,
                KIND_NIP65_RELAY_LIST | KIND_MARMOT_INBOX_RELAY_LIST
            )
        {
            return true;
        }
        let accepted = freshness.accepts(record);
        rejected_future |= !accepted;
        accepted
    });
    DirectorySelection {
        value: relay_list_status_from_records(account_id_hex, records),
        rejected_future,
    }
}

pub fn relay_list_queries(account_id_hex: String) -> Vec<DirectoryEventQuery> {
    [KIND_NIP65_RELAY_LIST, KIND_MARMOT_INBOX_RELAY_LIST]
        .into_iter()
        .map(|kind| DirectoryEventQuery::new(kind, vec![account_id_hex.clone()], 12))
        .collect()
}

/// The most KeyPackages one account contributes to one Commit
/// (`foundation/key-packages.md`, "Selection and lifecycle").
pub const MAX_KEY_PACKAGES_PER_ACCOUNT: usize = 20;
/// A KeyPackage published no longer than this before selection is fresh.
pub const KEY_PACKAGE_FRESHNESS: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// KeyPackage events, and separately deletion requests, read in one lookup:
/// one relay page each. Relays keep one event per slot and each slot is one
/// device, so every slot of a normal account fits, along with its deletion
/// requests. A page that comes back full fails the lookup instead of ranking
/// without what lies past it ([`key_package_read_page_full`]). Only the
/// account's own key can publish into its slots or delete them, so only the
/// account itself can make itself uninvitable this way.
pub(crate) const KEY_PACKAGE_READ_PAGE: usize = RELAY_REPLAY_PAGE_LIMIT;

/// The KeyPackage events and the deletion requests read alongside them.
pub(crate) fn key_package_queries(authors: Vec<String>) -> Vec<DirectoryEventQuery> {
    vec![
        DirectoryEventQuery::new(
            KIND_MARMOT_KEY_PACKAGE,
            authors.clone(),
            KEY_PACKAGE_READ_PAGE,
        ),
        DirectoryEventQuery::key_package_deletions(authors, KEY_PACKAGE_READ_PAGE),
    ]
}

/// Whether some relay returned a full page of `account`'s KeyPackages or of
/// its deletion requests. Nothing past the page was read: an older slot may
/// outrank every one read, and an older request may cover a slot that still
/// selects.
pub(crate) fn key_package_read_page_full(account: &str, records: &[RelayEventRecord]) -> bool {
    let mut pages = std::collections::BTreeMap::<_, BTreeSet<_>>::new();
    for record in records.iter().filter(|record| {
        record.event.pubkey == account
            && (record.event.kind == KIND_MARMOT_KEY_PACKAGE || record.event.kind == 5)
    }) {
        for endpoint in &record.endpoints {
            pages
                .entry((endpoint.as_str(), record.event.kind))
                .or_default()
                .insert(record.event.id.as_str());
        }
    }
    pages.values().any(|ids| ids.len() >= KEY_PACKAGE_READ_PAGE)
}

/// One account's selected KeyPackages, best first. `legacy_slots` only
/// explains an empty selection; it never makes a legacy publication a join
/// candidate.
pub struct KeyPackageSelection {
    pub value: Vec<FetchedKeyPackage>,
    pub(crate) rejected_future: bool,
    pub legacy_slots: bool,
}

impl KeyPackageSelection {
    /// Call only after the lookup that produced these records completed: an
    /// incomplete search can explain neither absence nor obsolescence.
    pub fn into_value_or_missing(
        self,
        account_id_hex: &str,
    ) -> Result<Vec<FetchedKeyPackage>, DirectoryError> {
        if !self.value.is_empty() {
            return Ok(self.value);
        }
        // A future-dated slot may be a clock-skewed current publication.
        let reason = if self.legacy_slots && !self.rejected_future {
            MissingKeyPackageReason::ObsoleteOnly
        } else {
            MissingKeyPackageReason::NotFound
        };
        Err(DirectoryError::MissingKeyPackage {
            account: account_id_hex.to_owned(),
            reason,
        })
    }
}

struct CheckedKeyPackage {
    fetched: FetchedKeyPackage,
    last_resort: bool,
    ciphersuite: u16,
    advertised_ciphersuites: Vec<u16>,
    carries_v2: bool,
    carries_v3: bool,
    signature_key: Vec<u8>,
    key_package_ref: Vec<u8>,
    lifetime: Range<u64>,
}

struct MemoEntry {
    event: NostrTransportEvent,
    checked: CheckedKeyPackage,
}

struct Candidate<'a> {
    record: &'a RelayEventRecord,
    // None means the decoded bytes are in this lookup's memo.
    owned: Option<CheckedKeyPackage>,
}

/// Only successful checks of exact events, for one lookup and its fixed
/// requirements. Relay provenance and the selection verdict are not cached.
pub(crate) struct KeyPackageValidation<'r> {
    requirements: Option<&'r KeyPackageRequirements>,
    allowed_ciphersuites: Option<&'r [u16]>,
    checked: HashMap<String, MemoEntry>,
}

impl<'r> KeyPackageValidation<'r> {
    #[cfg(test)]
    pub(crate) fn new(requirements: Option<&'r KeyPackageRequirements>) -> Self {
        Self::for_ciphersuites(requirements, None)
    }

    pub(crate) fn for_ciphersuites(
        requirements: Option<&'r KeyPackageRequirements>,
        allowed_ciphersuites: Option<&'r [u16]>,
    ) -> Self {
        Self {
            requirements,
            allowed_ciphersuites,
            checked: HashMap::new(),
        }
    }
}

pub(crate) enum KeyPackageChecks<'a, 'r> {
    Direct(Option<&'r KeyPackageRequirements>),
    DirectWithCiphersuites(Option<&'r KeyPackageRequirements>, &'r [u16]),
    Recovery(&'a mut KeyPackageValidation<'r>),
    Final(&'a mut KeyPackageValidation<'r>),
}

impl KeyPackageChecks<'_, '_> {
    fn candidate<'a>(
        &mut self,
        account: &str,
        slot: &str,
        record: &'a RelayEventRecord,
        deletions: &[NostrTransportEvent],
        fence: Option<&KeyPackageJournalFence>,
    ) -> Result<Option<Candidate<'a>>, DirectoryError> {
        let event = &record.event;
        let (requirements, allowed_ciphersuites) = match self {
            Self::Direct(requirements) => (*requirements, None),
            Self::DirectWithCiphersuites(requirements, allowed) => (*requirements, Some(*allowed)),
            Self::Recovery(memo) | Self::Final(memo) => {
                if let Some(entry) = memo.checked.get(&event.id)
                    && entry.event == *event
                    && SystemTime::UNIX_EPOCH
                        .elapsed()
                        .is_ok_and(|now| entry.checked.lifetime.contains(&now.as_secs()))
                {
                    if derived_secondary_is_deleted(
                        account,
                        slot,
                        entry.checked.ciphersuite,
                        event.created_at,
                        deletions,
                    ) || fence.is_some_and(|fence| {
                        !fence.allows_derived_secondary(
                            slot,
                            entry.checked.ciphersuite,
                            event.created_at,
                        )
                    }) {
                        return Ok(None);
                    }
                    return Ok(Some(Candidate {
                        record,
                        owned: None,
                    }));
                }
                (memo.requirements, memo.allowed_ciphersuites)
            }
        };
        let Some(checked) = validate_candidate(
            account,
            slot,
            event,
            requirements,
            allowed_ciphersuites,
            deletions,
            fence,
        )?
        else {
            return Ok(None);
        };
        let owned = match self {
            // A conflicting DTO must not replace an entry an earlier
            // candidate in this selection can still refer to.
            Self::Recovery(memo) if !memo.checked.contains_key(&event.id) => {
                memo.checked.insert(
                    event.id.clone(),
                    MemoEntry {
                        event: event.clone(),
                        checked,
                    },
                );
                None
            }
            _ => Some(checked),
        };
        Ok(Some(Candidate { record, owned }))
    }

    fn get<'a>(&'a self, candidate: &'a Candidate<'_>) -> &'a CheckedKeyPackage {
        if let Some(checked) = &candidate.owned {
            return checked;
        }
        match self {
            Self::Recovery(memo) | Self::Final(memo) => {
                &memo.checked[&candidate.record.event.id].checked
            }
            Self::Direct(_) | Self::DirectWithCiphersuites(_, _) => {
                unreachable!("direct candidates own validation")
            }
        }
    }

    fn fetch(&mut self, candidate: Candidate<'_>) -> FetchedKeyPackage {
        let mut fetched = match candidate.owned {
            Some(checked) => checked.fetched,
            None => match self {
                Self::Final(memo) => {
                    memo.checked
                        .remove(&candidate.record.event.id)
                        .unwrap()
                        .checked
                        .fetched
                }
                _ => unreachable!("only final selection consumes memoized packages"),
            },
        };
        fetched.source_relays = key_package_source_relays(candidate.record);
        fetched
    }
}

fn validate_candidate(
    account: &str,
    slot: &str,
    event: &NostrTransportEvent,
    requirements: Option<&KeyPackageRequirements>,
    allowed_ciphersuites: Option<&[u16]>,
    deletions: &[NostrTransportEvent],
    fence: Option<&KeyPackageJournalFence>,
) -> Result<Option<CheckedKeyPackage>, DirectoryError> {
    let (fetched, metadata) = key_package_and_metadata(event)?;
    if fetched.key_package.protocol_profile != ProtocolProfile::Current {
        return Ok(None);
    }
    if derived_secondary_is_deleted(
        account,
        slot,
        metadata.ciphersuite,
        event.created_at,
        deletions,
    ) || fence.is_some_and(|fence| {
        !fence.allows_derived_secondary(slot, metadata.ciphersuite, event.created_at)
    }) {
        return Ok(None);
    }
    if let Some(requirements) = requirements {
        match allowed_ciphersuites {
            Some(allowed) => requirements
                .validate_for_ciphersuite_ids(&fetched.key_package, allowed)
                .map_err(DirectoryError::KeyPackageRequirements)?,
            None => requirements
                .validate(&fetched.key_package)
                .map_err(DirectoryError::KeyPackageRequirements)?,
        }
    }
    let Ok(key_package_ref) = hex::decode(&metadata.key_package_ref_hex) else {
        return Ok(None);
    };
    Ok(Some(CheckedKeyPackage {
        fetched,
        last_resort: metadata.last_resort,
        ciphersuite: metadata.ciphersuite,
        advertised_ciphersuites: metadata.advertised_ciphersuites,
        carries_v2: metadata
            .app_components
            .contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID),
        carries_v3: metadata
            .app_components
            .contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID),
        signature_key: metadata.leaf_signature_key,
        key_package_ref,
        lifetime: metadata.not_before..metadata.not_after,
    }))
}

/// What the shared KeyPackage journal knows about an account's slot
/// replacements and deletions. Selection applies it to every candidate, so a
/// relay that no longer serves a replacement or deletion cannot revive what it
/// barred. A selection that finds no candidate also checks that the lookup
/// accounted for every publication the journal still keeps
/// ([`FencedLookup`]).
///
/// Past the journal's size limits an account keeps one eviction marker. While
/// it names an evicted replacement, or an evicted deletion of a slot's
/// address, it is that barrier still, for its slot. A marker for an evicted
/// deletion of one event has lost its target, and the marker with no account
/// names none: they only say evidence is missing, so they bar nothing.
pub(crate) struct KeyPackageJournalFence {
    replacements: Vec<PublicKeyPackageReplacementRecord>,
    barriers: Vec<PublicKeyPackageBarrierRecord>,
}

/// A journal fence with everything one lookup observed: the account's
/// KeyPackages and deletion requests from every read, used or not.
#[derive(Clone, Copy)]
pub(crate) struct FencedLookup<'a> {
    fence: &'a KeyPackageJournalFence,
    seen: &'a [RelayEventRecord],
}

fn network_marker_has_target(marker: &PublicKeyPackageBarrierRecord) -> bool {
    marker.kind != PublicKeyPackageBarrierKind::ExactDeletion
}

impl KeyPackageJournalFence {
    pub(crate) fn new(snapshot: PublicKeyPackageEvidenceSnapshot) -> Self {
        let mut barriers = snapshot.barriers;
        barriers.extend(snapshot.watermark.filter(network_marker_has_target));
        Self {
            replacements: snapshot.replacements,
            barriers,
        }
    }

    /// This fence beside what a lookup observed.
    pub(crate) fn over<'a>(&'a self, seen: &'a [RelayEventRecord]) -> FencedLookup<'a> {
        FencedLookup { fence: self, seen }
    }

    /// Whether the journal knows neither a replacement nor a deletion of this
    /// publication.
    pub(crate) fn allows(&self, event_id: &str, slot: &str, created_at: u64) -> bool {
        journal_entries_allow(
            &self.replacements,
            self.barriers.iter(),
            Some(slot),
            event_id,
            created_at,
        )
    }

    /// Whether journal deletion barriers on a primary slot `d_p` permit a
    /// derived secondary slot `d_s = derive_suite_slot(d_p, ciphersuite)` at
    /// `created_at`.
    pub(crate) fn allows_derived_secondary(
        &self,
        slot: &str,
        ciphersuite: u16,
        created_at: u64,
    ) -> bool {
        barriers_allow_derived_secondary(self.barriers.iter(), slot, ciphersuite, created_at)
    }

    /// Event-level convenience wrapper over [`Self::allows_derived_secondary`]
    /// that only decodes the KeyPackage when its `mls_ciphersuite` tag (or
    /// fallback when absent) matches a canonical primary-slot deletion barrier.
    pub(crate) fn allows_event_derived_secondary(&self, event: &NostrTransportEvent) -> bool {
        let slot = event.tag_value("d").unwrap_or_default();
        if let Some(tag_cs) = event_mls_ciphersuite_tag(event)
            && self.allows_derived_secondary(slot, tag_cs, event.created_at)
        {
            return true;
        }
        derived_secondary_allowed_by_barriers(self.barriers.iter(), slot, event.created_at, || {
            key_package_and_metadata(event)
                .ok()
                .map(|(_, metadata)| metadata.ciphersuite)
        })
    }
}

impl FencedLookup<'_> {
    /// Whether the journal keeps a publication the lookup did not account
    /// for. A publication is accounted for when what the lookup observed
    /// holds it, a replacement of it or a deletion request covering it, or
    /// when the journal knows it deleted. A lookup that missed one cannot say
    /// what the account publishes in that slot.
    ///
    /// A package past selection's freshness window can still be the one
    /// selected, so a row counts for as long as the journal retains it. Only
    /// a write prunes the journal, so that bound is applied here too.
    ///
    /// The journal's memory is bounded. Past its size limits it keeps one
    /// evicted barrier per account, which the fence still holds: an evicted
    /// publication counts, and an evicted address deletion still accounts
    /// for what it covers. Beyond that only markers without a target remain,
    /// which can do neither. A publication with no `d` slot is never a
    /// candidate, so it does not count either.
    fn misses_a_journaled_publication(self, account: &str, freshness: DirectoryFreshness) -> bool {
        let Self { fence, seen } = self;
        let replacements = fence.replacements.iter().map(|replacement| {
            (
                replacement.key_package_id.as_str(),
                replacement.event_id_hex.as_str(),
                replacement.event_created_at,
            )
        });
        // A replacement pruned from the journal's table stays as a barrier.
        let pruned = fence
            .barriers
            .iter()
            .filter(|barrier| barrier.kind == PublicKeyPackageBarrierKind::Replacement)
            .map(|barrier| {
                (
                    barrier.key_package_id.as_str(),
                    barrier.event_id_hex.as_str(),
                    barrier.event_created_at,
                )
            });
        let deletions = verified_deletions(account, seen);
        replacements.chain(pruned).any(|(slot, event_id, at)| {
            !slot.is_empty()
                && public_key_package_evidence_retained(at, freshness.now)
                && fence.allows(event_id, slot, at)
                && !package_is_deleted(account, event_id, slot, at, &deletions)
                && !seen.iter().any(|record| {
                    let read = &record.event;
                    read.kind == KIND_MARMOT_KEY_PACKAGE
                        && read.pubkey == account
                        && freshness.accepts(record)
                        && read.tag_value("d").unwrap_or_default() == slot
                        && (read.id == event_id
                            || read.created_at > at
                            || (read.created_at == at && read.id.as_str() < event_id))
                })
        })
    }
}

/// Select the account's KeyPackages to add (`foundation/key-packages.md`,
/// "Selection and lifecycle"; `transports/nostr.md`, "KeyPackage
/// publication" and "Slot deletion").
///
/// - Each `d` slot's current publication is its newest fresh event. It
///   supersedes the slot even when it is invalid or deleted: falling back
///   within that slot could invite a package whose private material has
///   already been retired.
/// - A candidate a deletion request among `records` covers, by the slot's
///   address or by the event's id, is skipped.
/// - Malformed, legacy, expired and, with `requirements`, incompatible
///   candidates are rejected before ranking.
/// - Ranking: non-last-resort first, then the most recently published, then
///   the lower KeyPackageRef. Of candidates sharing a leaf signature key, one
///   device publishing in several slots, only the highest-ranked stays: a
///   Commit cannot add two leaves with one key.
/// - Every fresh candidate is selected, at most
///   [`MAX_KEY_PACKAGES_PER_ACCOUNT`]; with none fresh, the single
///   highest-ranked one.
///
/// With no candidate left, the newest rejection is the error.
#[cfg(any(test, feature = "test-support"))]
pub fn select_key_packages_from_records(
    account_id_hex: &str,
    records: &[RelayEventRecord],
    freshness: DirectoryFreshness,
    requirements: Option<&cgka_engine::key_package::KeyPackageRequirements>,
) -> Result<KeyPackageSelection, DirectoryError> {
    select_fenced_key_packages(account_id_hex, records, freshness, requirements, None)
}

/// Selects KeyPackages from records, skipping every publication the
/// journal knows was replaced or deleted. When that leaves no candidate and
/// the journal keeps a publication the lookup did not account for, the lookup
/// is incomplete.
pub(crate) fn select_fenced_key_packages(
    account_id_hex: &str,
    records: &[RelayEventRecord],
    freshness: DirectoryFreshness,
    requirements: Option<&cgka_engine::key_package::KeyPackageRequirements>,
    fence: Option<FencedLookup<'_>>,
) -> Result<KeyPackageSelection, DirectoryError> {
    select_fenced_or_reject(
        account_id_hex,
        records,
        freshness,
        KeyPackageChecks::Direct(requirements),
        fence,
    )
    .map_err(|(error, _)| error)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum LogicalDeviceDeduplication {
    OnePerDevice,
    KeepDeviceSiblings,
}

/// [`select_fenced_key_packages`]. An error that is the newest rejection
/// comes with the publication rejected.
pub(crate) fn select_fenced_or_reject(
    account_id_hex: &str,
    records: &[RelayEventRecord],
    freshness: DirectoryFreshness,
    checks: KeyPackageChecks<'_, '_>,
    fence: Option<FencedLookup<'_>>,
) -> Result<KeyPackageSelection, (DirectoryError, Option<KeyPackageRecoveryTarget>)> {
    select_ranked_or_reject(
        account_id_hex,
        records,
        freshness,
        checks,
        fence,
        LogicalDeviceDeduplication::OnePerDevice,
    )
}

/// Like [`select_fenced_key_packages`] with `requirements = None` and no
/// journal fence, retaining distinct-slot siblings of a logical device so
/// post-ranking journal admission in follow-availability lookup can fall back
/// when the newest slot is deleted.
pub(crate) fn select_availability_key_packages_from_records(
    account_id_hex: &str,
    records: &[RelayEventRecord],
    freshness: DirectoryFreshness,
) -> Result<KeyPackageSelection, DirectoryError> {
    select_availability_or_reject(
        account_id_hex,
        records,
        freshness,
        KeyPackageChecks::Direct(None),
    )
    .map_err(|(error, _)| error)
}

pub(crate) fn select_availability_or_reject(
    account_id_hex: &str,
    records: &[RelayEventRecord],
    freshness: DirectoryFreshness,
    checks: KeyPackageChecks<'_, '_>,
) -> Result<KeyPackageSelection, (DirectoryError, Option<KeyPackageRecoveryTarget>)> {
    select_ranked_or_reject(
        account_id_hex,
        records,
        freshness,
        checks,
        None,
        LogicalDeviceDeduplication::KeepDeviceSiblings,
    )
}

fn select_ranked_or_reject(
    account_id_hex: &str,
    records: &[RelayEventRecord],
    freshness: DirectoryFreshness,
    mut checks: KeyPackageChecks<'_, '_>,
    fence: Option<FencedLookup<'_>>,
    dedup: LogicalDeviceDeduplication,
) -> Result<KeyPackageSelection, (DirectoryError, Option<KeyPackageRecoveryTarget>)> {
    let ranked = rank_key_packages(
        account_id_hex,
        records,
        freshness,
        &mut checks,
        fence,
        dedup,
    )?;
    Ok(KeyPackageSelection {
        value: ranked
            .candidates
            .into_iter()
            .map(|candidate| checks.fetch(candidate))
            .collect(),
        rejected_future: ranked.rejected_future,
        legacy_slots: ranked.legacy_slots,
    })
}

pub(crate) fn recover_package_targets(
    account: &str,
    records: &[RelayEventRecord],
    freshness: DirectoryFreshness,
    memo: &mut KeyPackageValidation<'_>,
    fence: Option<FencedLookup<'_>>,
    wanted: usize,
) -> Result<(Vec<KeyPackageRecoveryTarget>, bool), (DirectoryError, Option<KeyPackageRecoveryTarget>)>
{
    let ranked = rank_key_packages(
        account,
        records,
        freshness,
        &mut KeyPackageChecks::Recovery(memo),
        fence,
        LogicalDeviceDeduplication::OnePerDevice,
    )?;
    let targets = ranked
        .candidates
        .into_iter()
        .take(wanted)
        .map(|candidate| lookup_target(candidate.record))
        .collect();
    Ok((targets, ranked.rejected_future))
}

pub(crate) fn has_recovery_package(
    account: &str,
    records: &[RelayEventRecord],
    freshness: DirectoryFreshness,
    memo: &mut KeyPackageValidation<'_>,
    fence: Option<FencedLookup<'_>>,
) -> bool {
    rank_key_packages(
        account,
        records,
        freshness,
        &mut KeyPackageChecks::Recovery(memo),
        fence,
        LogicalDeviceDeduplication::OnePerDevice,
    )
    .is_ok_and(|ranked| !ranked.candidates.is_empty())
}

#[derive(Clone, Debug)]
pub(crate) struct FoundingCandidate {
    pub(crate) fetched: FetchedKeyPackage,
    pub(crate) ciphersuite: u16,
    pub(crate) carries_v2: bool,
    pub(crate) carries_v3: bool,
    pub(crate) logical_device_key: String,
    pub(crate) fresh: bool,
}

pub(crate) struct FoundingCandidateSelection {
    pub(crate) candidates: Vec<FoundingCandidate>,
    pub(crate) rejected_future: bool,
    pub(crate) legacy_slots: bool,
}

struct FoundingCandidateMeta {
    ciphersuite: u16,
    carries_v2: bool,
    carries_v3: bool,
    logical_device_key: String,
    fresh: bool,
}

struct RankedFoundingSelection<'a> {
    kept: Vec<(Candidate<'a>, FoundingCandidateMeta)>,
    rejected_future: bool,
    legacy_slots: bool,
}

fn founding_device_key_label(key: LogicalDeviceKey<'_>) -> String {
    match key {
        LogicalDeviceKey::Primary(slot) => format!("p:{}", hex::encode(slot)),
        LogicalDeviceKey::StandaloneSlot(slot) => format!("s:{slot}"),
        LogicalDeviceKey::EventId(id) => format!("e:{id}"),
    }
}

fn rank_founding_candidates<'a>(
    account_id_hex: &str,
    records: &'a [RelayEventRecord],
    freshness: DirectoryFreshness,
    checks: &mut KeyPackageChecks<'_, '_>,
    fence: Option<FencedLookup<'_>>,
) -> Result<RankedFoundingSelection<'a>, (DirectoryError, Option<KeyPackageRecoveryTarget>)> {
    let SlotCandidates {
        mut candidates,
        newest_rejection,
        rejected_future,
        legacy_slots,
        unread_publication,
    } = slot_candidates(account_id_hex, records, freshness, checks, fence);
    if unread_publication {
        return Err((
            DirectoryError::DirectoryLookupIncomplete(account_id_hex.to_owned()),
            None,
        ));
    }
    if candidates.is_empty()
        && let Some((rejected, error)) = newest_rejection
    {
        return Err((error, Some(rejected)));
    }
    candidates.sort_by(|a, b| {
        let (a_checked, b_checked) = (checks.get(a), checks.get(b));
        let a_stale = !freshness.is_fresh_key_package(a.record.event.created_at);
        let b_stale = !freshness.is_fresh_key_package(b.record.event.created_at);
        a_stale
            .cmp(&b_stale)
            .then_with(|| a_checked.last_resort.cmp(&b_checked.last_resort))
            .then_with(|| b.record.event.created_at.cmp(&a.record.event.created_at))
            .then_with(|| a_checked.key_package_ref.cmp(&b_checked.key_package_ref))
    });
    // Pair derived secondary slots with primary slots BEFORE freshness or suite
    // filtering so stale `0x0001` primary slots still link fresh secondary slots.
    let derived_to_primary = derived_primary_map(&candidates, checks);
    // One leaf signing key is one device in that suite, whatever slots it was
    // published in: packages sharing it map to the first one's device, so the
    // founding selection can never add the same signing key twice. Its
    // packages with different proof sets stay as alternatives for that device.
    let mut device_of_suite_sig: BTreeMap<(u16, Vec<u8>), String> = BTreeMap::new();
    let mut seen_device_proofs = BTreeSet::new();
    let mut kept = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        let checked = checks.get(&candidate);
        let ciphersuite = checked.ciphersuite;
        let carries_v2 = checked.carries_v2;
        let carries_v3 = checked.carries_v3;
        let logical_device_key = device_of_suite_sig
            .entry((ciphersuite, checked.signature_key.clone()))
            .or_insert_with(|| {
                founding_device_key_label(logical_device_key(
                    &candidate,
                    checked,
                    &derived_to_primary,
                ))
            })
            .clone();
        if !seen_device_proofs.insert((
            ciphersuite,
            carries_v2,
            carries_v3,
            logical_device_key.clone(),
        )) {
            continue;
        }
        let meta = FoundingCandidateMeta {
            ciphersuite,
            carries_v2,
            carries_v3,
            logical_device_key,
            fresh: freshness.is_fresh_key_package(candidate.record.event.created_at),
        };
        kept.push((candidate, meta));
    }
    Ok(RankedFoundingSelection {
        kept,
        rejected_future,
        legacy_slots,
    })
}

pub(crate) fn select_fenced_founding_candidates(
    account_id_hex: &str,
    records: &[RelayEventRecord],
    freshness: DirectoryFreshness,
    requirements: Option<&cgka_engine::key_package::KeyPackageRequirements>,
    allowed_ciphersuites: &[u16],
    fence: Option<FencedLookup<'_>>,
) -> Result<FoundingCandidateSelection, DirectoryError> {
    select_fenced_founding_candidates_or_reject(
        account_id_hex,
        records,
        freshness,
        KeyPackageChecks::DirectWithCiphersuites(requirements, allowed_ciphersuites),
        fence,
    )
    .map_err(|(error, _)| error)
}

pub(crate) fn select_fenced_founding_candidates_or_reject(
    account_id_hex: &str,
    records: &[RelayEventRecord],
    freshness: DirectoryFreshness,
    mut checks: KeyPackageChecks<'_, '_>,
    fence: Option<FencedLookup<'_>>,
) -> Result<FoundingCandidateSelection, (DirectoryError, Option<KeyPackageRecoveryTarget>)> {
    let ranked = rank_founding_candidates(account_id_hex, records, freshness, &mut checks, fence)?;
    let candidates = ranked
        .kept
        .into_iter()
        .map(|(candidate, meta)| FoundingCandidate {
            fetched: checks.fetch(candidate),
            ciphersuite: meta.ciphersuite,
            carries_v2: meta.carries_v2,
            carries_v3: meta.carries_v3,
            logical_device_key: meta.logical_device_key,
            fresh: meta.fresh,
        })
        .collect();
    Ok(FoundingCandidateSelection {
        candidates,
        rejected_future: ranked.rejected_future,
        legacy_slots: ranked.legacy_slots,
    })
}

pub(crate) fn recover_founding_package_targets(
    account: &str,
    records: &[RelayEventRecord],
    freshness: DirectoryFreshness,
    memo: &mut KeyPackageValidation<'_>,
    fence: Option<FencedLookup<'_>>,
    wanted: usize,
) -> Result<(Vec<KeyPackageRecoveryTarget>, bool), (DirectoryError, Option<KeyPackageRecoveryTarget>)>
{
    let ranked = rank_founding_candidates(
        account,
        records,
        freshness,
        &mut KeyPackageChecks::Recovery(memo),
        fence,
    )?;
    if ranked.kept.is_empty() {
        return Ok((Vec::new(), ranked.rejected_future));
    }
    let mut seen_event_ids = BTreeSet::new();
    let mut targets = Vec::new();
    let mut push_target = |candidate: &Candidate<'_>| {
        if seen_event_ids.insert(candidate.record.event.id.clone()) {
            targets.push(lookup_target(candidate.record));
        }
    };

    // Cover every allowed-suite candidate (including valid stale fallback
    // packages needed when another suite is only present on a subset of
    // devices) for the overall top `wanted` logical devices.
    let overall_has_fresh = ranked.kept.iter().any(|(_, meta)| meta.fresh);
    let overall_cap = if overall_has_fresh { wanted } else { 1 };
    let mut overall_devices = BTreeSet::new();
    for (_, meta) in &ranked.kept {
        if overall_has_fresh && !meta.fresh {
            continue;
        }
        overall_devices.insert(meta.logical_device_key.clone());
        if overall_devices.len() >= overall_cap {
            break;
        }
    }
    for (candidate, meta) in &ranked.kept {
        if overall_devices.contains(&meta.logical_device_key) {
            push_target(candidate);
        }
    }

    Ok((targets, ranked.rejected_future))
}

pub(crate) fn has_founding_recovery_package(
    account: &str,
    records: &[RelayEventRecord],
    freshness: DirectoryFreshness,
    memo: &mut KeyPackageValidation<'_>,
    fence: Option<FencedLookup<'_>>,
) -> bool {
    rank_founding_candidates(
        account,
        records,
        freshness,
        &mut KeyPackageChecks::Recovery(memo),
        fence,
    )
    .is_ok_and(|ranked| !ranked.kept.is_empty())
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum LogicalDeviceKey<'a> {
    Primary(DeviceSlotId),
    StandaloneSlot(&'a str),
    EventId(&'a str),
}

fn derived_primary_map(
    candidates: &[Candidate<'_>],
    checks: &KeyPackageChecks<'_, '_>,
) -> BTreeMap<(DeviceSlotId, u16), DeviceSlotId> {
    let mut map = BTreeMap::new();
    for candidate in candidates {
        let checked = checks.get(candidate);
        if checked.ciphersuite != DEFAULT_CIPHERSUITE_ID {
            continue;
        }
        let slot = candidate.record.event.tag_value("d").unwrap_or_default();
        let Some(primary_slot) = parse_canonical_slot_id(slot) else {
            continue;
        };
        for &cs in &checked.advertised_ciphersuites {
            if cs == DEFAULT_CIPHERSUITE_ID {
                continue;
            }
            let derived = derive_suite_slot(&primary_slot, cs);
            if derived != primary_slot {
                map.entry((derived, cs)).or_insert(primary_slot);
            }
        }
    }
    map
}

fn logical_device_key<'a>(
    candidate: &Candidate<'a>,
    checked: &CheckedKeyPackage,
    derived_to_primary: &BTreeMap<(DeviceSlotId, u16), DeviceSlotId>,
) -> LogicalDeviceKey<'a> {
    let slot = candidate.record.event.tag_value("d").unwrap_or_default();
    if checked.ciphersuite == DEFAULT_CIPHERSUITE_ID {
        if let Some(primary_slot) = parse_canonical_slot_id(slot) {
            return LogicalDeviceKey::Primary(primary_slot);
        }
    } else if let Some(secondary_slot) = parse_canonical_slot_id(slot)
        && let Some(&primary_slot) = derived_to_primary.get(&(secondary_slot, checked.ciphersuite))
    {
        return LogicalDeviceKey::Primary(primary_slot);
    }
    if !slot.is_empty() {
        LogicalDeviceKey::StandaloneSlot(slot)
    } else {
        LogicalDeviceKey::EventId(candidate.record.event.id.as_str())
    }
}

fn rank_key_packages<'a>(
    account_id_hex: &str,
    records: &'a [RelayEventRecord],
    freshness: DirectoryFreshness,
    checks: &mut KeyPackageChecks<'_, '_>,
    fence: Option<FencedLookup<'_>>,
    dedup: LogicalDeviceDeduplication,
) -> Result<RankedSelection<'a>, (DirectoryError, Option<KeyPackageRecoveryTarget>)> {
    let SlotCandidates {
        mut candidates,
        newest_rejection,
        rejected_future,
        legacy_slots,
        unread_publication,
    } = slot_candidates(account_id_hex, records, freshness, checks, fence);
    // Finding no candidate, by rejection or by absence, describes the
    // account's packages only when the lookup accounted for every
    // publication the journal keeps.
    if unread_publication {
        return Err((
            DirectoryError::DirectoryLookupIncomplete(account_id_hex.to_owned()),
            None,
        ));
    }
    if candidates.is_empty()
        && let Some((rejected, error)) = newest_rejection
    {
        return Err((error, Some(rejected)));
    }
    candidates.sort_by(|a, b| {
        let (a_checked, b_checked) = (checks.get(a), checks.get(b));
        a_checked
            .last_resort
            .cmp(&b_checked.last_resort)
            .then_with(|| b.record.event.created_at.cmp(&a.record.event.created_at))
            .then_with(|| a_checked.key_package_ref.cmp(&b_checked.key_package_ref))
    });
    let derived_to_primary = derived_primary_map(&candidates, checks);
    let has_fresh = candidates
        .iter()
        .any(|candidate| freshness.is_fresh_key_package(candidate.record.event.created_at));
    let mut logical_devices = BTreeSet::new();
    let mut signature_keys = BTreeSet::new();
    let device_cap = if has_fresh {
        MAX_KEY_PACKAGES_PER_ACCOUNT
    } else {
        1
    };
    candidates.retain(|candidate| {
        if has_fresh && !freshness.is_fresh_key_package(candidate.record.event.created_at) {
            return false;
        }
        let checked = checks.get(candidate);
        if signature_keys.contains(&checked.signature_key) {
            return false;
        }
        let device_key = logical_device_key(candidate, checked, &derived_to_primary);
        let seen_device = logical_devices.contains(&device_key);
        if seen_device && dedup == LogicalDeviceDeduplication::OnePerDevice {
            return false;
        }
        if !seen_device && logical_devices.len() >= device_cap {
            return false;
        }
        logical_devices.insert(device_key);
        signature_keys.insert(checked.signature_key.clone());
        true
    });
    Ok(RankedSelection {
        candidates,
        rejected_future,
        legacy_slots,
    })
}

struct RankedSelection<'a> {
    candidates: Vec<Candidate<'a>>,
    rejected_future: bool,
    legacy_slots: bool,
}

/// Every slot's candidate, before ranking: its newest publication that is
/// not deleted, valid, current profile and, with `requirements`, compatible.
struct SlotCandidates<'a> {
    candidates: Vec<Candidate<'a>>,
    /// The newest rejected publication, of every slot rejected, and its
    /// rejection.
    newest_rejection: Option<(KeyPackageRecoveryTarget, DirectoryError)>,
    rejected_future: bool,
    legacy_slots: bool,
    /// No candidate was found, and the journal keeps a publication the
    /// lookup did not account for.
    unread_publication: bool,
}

fn lookup_target(record: &RelayEventRecord) -> KeyPackageRecoveryTarget {
    KeyPackageRecoveryTarget {
        event_id: record.event.id.clone(),
        slot: record.event.tag_value("d").unwrap_or_default().to_owned(),
        created_at: record.event.created_at,
    }
}

fn slot_candidates<'a>(
    account_id_hex: &str,
    records: &'a [RelayEventRecord],
    freshness: DirectoryFreshness,
    checks: &mut KeyPackageChecks<'_, '_>,
    fence: Option<FencedLookup<'_>>,
) -> SlotCandidates<'a> {
    let deletions = verified_deletions(account_id_hex, records);
    let mut records = records
        .iter()
        .filter(|record| {
            record.event.kind == KIND_MARMOT_KEY_PACKAGE && record.event.pubkey == account_id_hex
        })
        .collect::<Vec<_>>();
    records.sort_by(|a, b| newest_publication_first(&a.event, b.event.created_at, &b.event.id));
    let mut rejected_future = false;
    let mut newest_rejection = None;
    let mut slots = BTreeSet::new();
    let mut legacy_slots = false;
    let mut candidates = Vec::new();
    for record in records {
        if !freshness.accepts(record) {
            rejected_future = true;
            continue;
        }
        let slot = record.event.tag_value("d").unwrap_or_default();
        if !slot.is_empty() && !slots.insert(slot.to_owned()) {
            continue;
        }
        if package_is_deleted(
            account_id_hex,
            &record.event.id,
            slot,
            record.event.created_at,
            &deletions,
        ) || fence.is_some_and(|lookup| {
            !lookup
                .fence
                .allows(&record.event.id, slot, record.event.created_at)
        }) {
            continue;
        }
        match checks.candidate(
            account_id_hex,
            slot,
            record,
            &deletions,
            fence.map(|lookup| lookup.fence),
        ) {
            Ok(Some(candidate)) => candidates.push(candidate),
            Ok(None) => {}
            // A legacy slot still supersedes its older publications, but is
            // neither a candidate nor a validation error: it cannot mask a
            // current slot's rejection, and only a completed lookup reports it.
            Err(error)
                if !matches!(error, DirectoryError::KeyPackageRequirements(_))
                    && is_legacy_key_package_record(record) =>
            {
                legacy_slots = true;
            }
            Err(error) => {
                newest_rejection.get_or_insert_with(|| (lookup_target(record), error));
            }
        }
    }
    let unread_publication = candidates.is_empty()
        && fence
            .is_some_and(|lookup| lookup.misses_a_journaled_publication(account_id_hex, freshness));
    SlotCandidates {
        candidates,
        newest_rejection,
        rejected_future,
        legacy_slots,
        unread_publication,
    }
}

/// One read of every KeyPackage slot of one account, for its own devices'
/// new-sign-in check (mdk#2628 item 3.2).
#[derive(Clone, Debug)]
pub struct AccountKeyPackageSlots {
    /// Each slot's newest publication that is fresh and valid by the
    /// inviter's rules, with its
    /// self-reported client name. Unlike an inviter's selection, every such
    /// slot is here: none is capped, or dropped for sharing a signature key
    /// with another.
    pub key_packages: Vec<SlotKeyPackage>,
    /// All valid, non-deleted current-profile slot winners (fresh and stale)
    /// so `sign_ins` can suppress known secondary slots and group logical
    /// devices before evaluating freshness (`features/device-group.md`,
    /// "Evidence").
    pub all_valid_key_packages: Vec<SlotKeyPackage>,
    /// Every slot whose newest publication is a valid KeyPackage by the
    /// inviter's rules, fresh or not: the slots still signed in. Freshness
    /// is a publication time, so it never signs a slot out.
    pub current_slots: BTreeSet<String>,
    /// The `d` of every KeyPackage publication of the account the read
    /// returned, whether or not it counts: which slots exist, whatever their
    /// publications' times.
    pub returned_slots: BTreeSet<String>,
    /// Every relay reached its end of stored events and no page came back
    /// full, so a slot missing here is not signed in.
    pub complete: bool,
    /// The read is complete or returned some of the account's publications.
    /// A read that reached no relay proves nothing.
    pub reached: bool,
    /// The reading device's own slot, read on its own (mdk#2628 item 3.4),
    /// when the read was asked for it.
    pub own_slot: Option<OwnSlotRead>,
    /// Each active derived secondary slot of the reading device that was
    /// asked for its own read (`features/device-group.md`, "Slot announcements").
    pub own_secondary_slots: BTreeMap<String, OwnSlotRead>,
    /// Derived secondary slots of this device's primary slot observed among the
    /// account read's publications that are not among `own_secondary_slots`
    /// (`features/device-group.md`, "A KeyPackage the device did not make").
    pub observed_own_derived_slots: BTreeMap<String, Vec<SlotPublication>>,
    /// Ciphersuites observed per returned `d` slot from decoded, validated
    /// KeyPackages.
    pub observed_slot_ciphersuites: BTreeMap<String, BTreeSet<u16>>,
}

/// One device's own KeyPackage slot, read by its `d` alone so that the
/// account's other slots cannot page it out.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnSlotRead {
    /// What each relay serves as the slot's current publication: its newest
    /// there, the lowest event id on a tie, as relays keep a replaceable
    /// event. Each publication once, however many relays serve it. A signed
    /// publication of the account counts whether or not it holds a valid
    /// KeyPackage, a future-dated or deleted one included.
    pub current: Vec<SlotPublication>,
    /// Every relay reached its end of stored events and no page came back
    /// full, so no relay serves a current publication the read missed.
    pub complete: bool,
    /// Each relay whose own read finished that way and returned no
    /// publication in the slot: it serves nothing there. A relay whose read
    /// failed or did not finish is never here.
    pub empty: Vec<TransportEndpoint>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotPublication {
    /// Lowercase hex event id.
    pub event_id: String,
    pub created_at: u64,
    /// Relays that returned this winner and completed their read.
    pub complete_endpoints: Vec<TransportEndpoint>,
    /// The KeyPackage it holds, when it holds a valid one of the account
    /// with the current profile (mdk#2628 item 3.7b).
    pub key_package: Option<SlotPublicationKeyPackage>,
}

/// What a device's own-slot check needs of a valid KeyPackage there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotPublicationKeyPackage {
    /// Lowercase hex `KeyPackageRef`.
    pub key_package_ref_hex: String,
    /// Its LeafNode's signature key.
    pub leaf_signature_key: Vec<u8>,
    /// MLS ciphersuite id carried by the decoded KeyPackage.
    pub ciphersuite: u16,
}

#[derive(Clone, Debug)]
pub struct SlotKeyPackage {
    pub fetched: FetchedKeyPackage,
    /// The `client` tag, read as every MDK reader reads it.
    pub client: Option<String>,
    /// MLS ciphersuite id carried by the decoded KeyPackage.
    pub ciphersuite: u16,
    /// Ciphersuites advertised by `LeafNode.capabilities.ciphersuites`.
    pub advertised_ciphersuites: Vec<u16>,
    /// Its LeafNode's signature key.
    pub leaf_signature_key: Vec<u8>,
    /// Whether `fetched.created_at` passes the inviter freshness window.
    pub fresh: bool,
}

/// [`AccountKeyPackageSlots`] from one read of `account`'s KeyPackages and
/// deletion requests, and of `own_slot` when given. `complete_relays` are
/// the relays whose own read finished. It drops whatever an inviter would: a
/// deleted, invalid, legacy or future-dated publication, and every slot whose
/// newest publication is one of those. Only fresh KeyPackages count in
/// `key_packages`; `all_valid_key_packages` preserves valid stale ones as well
/// for pre-freshness secondary-slot classification. The own slot(s) are read
/// as relays serve them, none dropped.
#[cfg(any(test, feature = "test-support"))]
pub fn account_key_package_slots_from_records(
    account: &str,
    records: &[RelayEventRecord],
    complete: bool,
    complete_relays: &[TransportEndpoint],
    freshness: DirectoryFreshness,
    own_slot: Option<&str>,
) -> AccountKeyPackageSlots {
    account_key_package_slots_from_records_with_secondary(
        account,
        records,
        complete,
        complete_relays,
        freshness,
        own_slot,
        &[],
    )
}

/// [`AccountKeyPackageSlots`] from one read of `account`'s KeyPackages and
/// deletion requests, `own_slot`, and `own_secondary_slots` when given.
/// `complete_relays` are the relays whose own read finished. It drops whatever
/// an inviter would: a deleted, invalid, legacy or future-dated publication,
/// and every slot whose newest publication is one of those. Only fresh
/// KeyPackages count in `key_packages`; `all_valid_key_packages` preserves valid
/// stale ones as well for pre-freshness secondary-slot classification. The own
/// slot(s) are read as relays serve them, none dropped.
pub fn account_key_package_slots_from_records_with_secondary(
    account: &str,
    records: &[RelayEventRecord],
    complete: bool,
    complete_relays: &[TransportEndpoint],
    freshness: DirectoryFreshness,
    own_slot: Option<&str>,
    own_secondary_slots: &[String],
) -> AccountKeyPackageSlots {
    let build_own_read = |slot: &str| OwnSlotRead {
        current: current_slot_publications(account, slot, records, complete_relays),
        complete,
        empty: relays_serving_nothing(account, slot, records, complete_relays),
    };
    let own_slot_read = own_slot.map(build_own_read);
    let mut own_secondary_reads = BTreeMap::new();
    for slot in own_secondary_slots {
        if Some(slot.as_str()) != own_slot && !slot.is_empty() {
            own_secondary_reads
                .entry(slot.clone())
                .or_insert_with(|| build_own_read(slot));
        }
    }
    let complete = complete && !key_package_read_page_full(account, records);
    let reached = complete || records.iter().any(|record| record.event.pubkey == account);
    let mut checks = KeyPackageChecks::Direct(None);
    let candidates = slot_candidates(account, records, freshness, &mut checks, None).candidates;
    let current_slots = candidates
        .iter()
        .map(|candidate| checks.get(candidate).fetched.key_package_id.clone())
        .filter(|slot| !slot.is_empty())
        .collect();
    let mut observed_slot_ciphersuites: BTreeMap<String, BTreeSet<u16>> = BTreeMap::new();
    let mut all_valid_key_packages = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        let (ciphersuite, advertised_ciphersuites, leaf_signature_key) = {
            let checked = checks.get(&candidate);
            (
                checked.ciphersuite,
                checked.advertised_ciphersuites.clone(),
                checked.signature_key.clone(),
            )
        };
        let fetched = checks.fetch(candidate);
        let fresh = freshness.is_fresh_key_package(fetched.created_at);
        let client = records
            .iter()
            .find(|record| record.event.id == fetched.key_package_event_id)
            .and_then(|record| transport_nostr_adapter::key_package_client_name(&record.event))
            .map(str::to_owned);
        if !fetched.key_package_id.is_empty() {
            observed_slot_ciphersuites
                .entry(fetched.key_package_id.clone())
                .or_default()
                .insert(ciphersuite);
        }
        all_valid_key_packages.push(SlotKeyPackage {
            fetched,
            client,
            ciphersuite,
            advertised_ciphersuites,
            leaf_signature_key,
            fresh,
        });
    }
    let key_packages = all_valid_key_packages
        .iter()
        .filter(|slot_kp| slot_kp.fresh)
        .cloned()
        .collect();

    let mut returned_slots = BTreeSet::new();
    for record in records.iter().filter(|record| {
        record.event.kind == KIND_MARMOT_KEY_PACKAGE && record.event.pubkey == account
    }) {
        if let Some(slot) = record.event.tag_value("d").filter(|slot| !slot.is_empty()) {
            returned_slots.insert(slot.to_owned());
        }
    }

    let mut observed_own_derived_slots = BTreeMap::new();
    if let Some(primary_slot_hex) = own_slot
        && let Some(primary_slot_bytes) = parse_canonical_slot_id(primary_slot_hex)
    {
        let mut candidate_derived = BTreeSet::new();
        for record in records.iter().filter(|record| {
            record.event.kind == KIND_MARMOT_KEY_PACKAGE && record.event.pubkey == account
        }) {
            let Some(slot_hex) = record.event.tag_value("d").filter(|slot| !slot.is_empty()) else {
                continue;
            };
            if slot_hex == primary_slot_hex || own_secondary_reads.contains_key(slot_hex) {
                continue;
            }
            if parse_canonical_slot_id(slot_hex).is_none() {
                continue;
            }
            candidate_derived.insert(slot_hex.to_owned());
        }
        for slot_hex in candidate_derived {
            let Some(derived_bytes) = parse_canonical_slot_id(&slot_hex) else {
                continue;
            };
            let matched = current_slot_publications(account, &slot_hex, records, complete_relays)
                .into_iter()
                .filter(|publication| {
                    publication.key_package.as_ref().is_some_and(|kp| {
                        kp.ciphersuite != DEFAULT_CIPHERSUITE_ID
                            && derive_suite_slot(&primary_slot_bytes, kp.ciphersuite)
                                == derived_bytes
                    })
                })
                .collect::<Vec<_>>();
            if !matched.is_empty() {
                observed_own_derived_slots.insert(slot_hex, matched);
            }
        }
    }

    AccountKeyPackageSlots {
        key_packages,
        all_valid_key_packages,
        current_slots,
        returned_slots,
        complete,
        reached,
        own_slot: own_slot_read,
        own_secondary_slots: own_secondary_reads,
        observed_own_derived_slots,
        observed_slot_ciphersuites,
    }
}

/// What each relay serves as `slot`'s current publication, each one once.
fn current_slot_publications(
    account: &str,
    slot: &str,
    records: &[RelayEventRecord],
    complete_relays: &[TransportEndpoint],
) -> Vec<SlotPublication> {
    let mut newest_by_relay = std::collections::BTreeMap::new();
    for record in records.iter().filter(|record| {
        record.event.kind == KIND_MARMOT_KEY_PACKAGE
            && record.event.pubkey == account
            && record.event.tag_value("d") == Some(slot)
    }) {
        for endpoint in &record.endpoints {
            let newest = newest_by_relay.entry(endpoint).or_insert(record);
            if newest_publication_first(&record.event, newest.event.created_at, &newest.event.id)
                .is_lt()
            {
                *newest = record;
            }
        }
    }
    let mut current: Vec<SlotPublication> = Vec::new();
    for (endpoint, record) in newest_by_relay {
        let publication = if let Some(index) = current
            .iter()
            .position(|seen| seen.event_id == record.event.id)
        {
            &mut current[index]
        } else {
            let key_package = key_package_and_metadata_from_borrowed_record(record)
                .ok()
                .filter(|(fetched, _)| {
                    fetched.key_package.protocol_profile == ProtocolProfile::Current
                })
                .map(|(_, metadata)| SlotPublicationKeyPackage {
                    key_package_ref_hex: metadata.key_package_ref_hex,
                    leaf_signature_key: metadata.leaf_signature_key,
                    ciphersuite: metadata.ciphersuite,
                });
            current.push(SlotPublication {
                event_id: record.event.id.clone(),
                created_at: record.event.created_at,
                complete_endpoints: Vec::new(),
                key_package,
            });
            current.last_mut().expect("just pushed the publication")
        };
        if complete_relays.contains(endpoint) {
            publication.complete_endpoints.push(endpoint.clone());
        }
    }
    current
}

/// Each of `complete_relays` that returned no publication in `slot`, each
/// relay once.
fn relays_serving_nothing(
    account: &str,
    slot: &str,
    records: &[RelayEventRecord],
    complete_relays: &[TransportEndpoint],
) -> Vec<TransportEndpoint> {
    let serving = records
        .iter()
        .filter(|record| {
            record.event.kind == KIND_MARMOT_KEY_PACKAGE
                && record.event.pubkey == account
                && record.event.tag_value("d") == Some(slot)
        })
        .flat_map(|record| &record.endpoints)
        .collect::<BTreeSet<_>>();
    let mut empty = Vec::<TransportEndpoint>::new();
    for relay in complete_relays {
        if !serving.contains(relay) && !empty.contains(relay) {
            empty.push(relay.clone());
        }
    }
    empty
}

/// The author's MLS KeyPackage with a legacy-profile account proof. Current
/// transport tag checks are skipped on purpose: deployed legacy publishers
/// predate them (MDK 0.8 publishes no `app_components` tag).
pub(crate) fn is_legacy_key_package_record(record: &RelayEventRecord) -> bool {
    let Ok(bytes) = BASE64_STANDARD.decode(record.event.content.as_bytes()) else {
        return false;
    };
    // `KeyPackage::new` annotates Legacy, so metadata decoding succeeds only
    // when the decoded account proof is legacy too.
    key_package_metadata(&KeyPackage::new(bytes)).is_ok_and(|metadata| {
        metadata.protocol_profile == ProtocolProfile::Legacy
            && metadata.credential_identity_hex == record.event.pubkey
    })
}

pub(crate) fn cached_key_package_from_entry(
    entry: UserDirectoryRecord,
) -> Result<Option<FetchedKeyPackage>, DirectoryError> {
    let Some(key_package) = entry.key_package else {
        return Ok(None);
    };
    let (decoded, key_package_ref_hex) =
        validated_cached_key_package_with_ref(&entry.account_id_hex, &key_package)?;
    Ok(Some(FetchedKeyPackage {
        account_id_hex: entry.account_id_hex,
        key_package: decoded,
        key_package_id: key_package.key_package_id,
        key_package_ref_hex,
        key_package_event_id: key_package.key_package_event_id,
        created_at: key_package.created_at,
        source_relays: key_package.source_relays,
        relay_lists: entry.relay_lists,
    }))
}

#[cfg(any(test, feature = "test-support"))]
pub fn validated_cached_key_package(
    account_id_hex: &str,
    key_package: &DirectoryKeyPackage,
) -> Result<KeyPackage, DirectoryError> {
    validated_cached_key_package_with_ref(account_id_hex, key_package)
        .map(|(key_package, _)| key_package)
}

pub(crate) fn validated_cached_key_package_with_ref(
    account_id_hex: &str,
    key_package: &DirectoryKeyPackage,
) -> Result<(KeyPackage, String), DirectoryError> {
    let decoded = key_package_from_hex_with_optional_source(
        &key_package.key_package_hex,
        &key_package.key_package_event_id,
    )?;
    let metadata = key_package_metadata(&decoded)
        .map_err(|e| DirectoryError::InvalidKeyPackageEvent(e.to_string()))?;
    if metadata.protocol_profile != ProtocolProfile::Current {
        return Err(DirectoryError::InvalidKeyPackageEvent(
            "strict cutover rejects legacy KeyPackages for new joins".into(),
        ));
    }
    if metadata.credential_identity_hex != account_id_hex {
        return Err(DirectoryError::InvalidKeyPackageEvent(
            "cached KeyPackage credential identity does not match directory account".into(),
        ));
    }
    if !key_package.key_package_ref_hex.is_empty()
        && key_package.key_package_ref_hex != metadata.key_package_ref_hex
    {
        return Err(DirectoryError::InvalidKeyPackageEvent(
            "cached KeyPackage ref does not match decoded KeyPackageRef".into(),
        ));
    }
    Ok((
        decoded.with_protocol_profile(metadata.protocol_profile),
        metadata.key_package_ref_hex,
    ))
}

pub fn key_package_from_hex_with_optional_source(
    key_package_hex: &str,
    event_id_hex: &str,
) -> Result<KeyPackage, DirectoryError> {
    // After the strict cutover, unannotated local/directory cache records are
    // candidates only for the current profile. Mark them current before the
    // decoded proof/profile consistency check; legacy bytes then fail closed
    // and are replaced instead of being republished or selected for a join.
    let bytes = hex::decode(key_package_hex)?;
    if event_id_hex.is_empty() {
        return Ok(KeyPackage::new(bytes).with_protocol_profile(ProtocolProfile::Current));
    }
    Ok(
        KeyPackage::with_source_event_id(bytes, key_package_event_id_from_hex(event_id_hex)?)
            .with_protocol_profile(ProtocolProfile::Current),
    )
}

pub(crate) fn key_package_event_id_from_hex(
    event_id_hex: &str,
) -> Result<MessageId, DirectoryError> {
    let bytes = hex::decode(event_id_hex)?;
    if bytes.len() != 32 {
        return Err(DirectoryError::InvalidKeyPackageEvent(format!(
            "KeyPackage event id must be 32 bytes, got {}",
            bytes.len()
        )));
    }
    Ok(MessageId::new(bytes))
}

/// The selection's best KeyPackage or, when only future-dated slots hid it,
/// the cached one.
pub fn fresh_or_cached_key_package(
    account_id_hex: &str,
    selection: KeyPackageSelection,
    cached_entry: Option<UserDirectoryRecord>,
) -> Result<FetchedKeyPackage, DirectoryError> {
    if selection.value.is_empty()
        && selection.rejected_future
        && let Some(cached) = cached_entry
            .map(cached_key_package_from_entry)
            .transpose()?
            .flatten()
    {
        return Ok(cached);
    }
    Ok(selection
        .into_value_or_missing(account_id_hex)?
        .swap_remove(0))
}

pub fn key_package_from_record(
    record: RelayEventRecord,
) -> Result<FetchedKeyPackage, DirectoryError> {
    key_package_from_borrowed_record(&record)
}

pub(crate) fn key_package_from_borrowed_record(
    record: &RelayEventRecord,
) -> Result<FetchedKeyPackage, DirectoryError> {
    key_package_and_metadata_from_borrowed_record(record).map(|(fetched, _)| fetched)
}

fn key_package_and_metadata_from_borrowed_record(
    record: &RelayEventRecord,
) -> Result<(FetchedKeyPackage, KeyPackageMetadata), DirectoryError> {
    let (mut fetched, metadata) = key_package_and_metadata(&record.event)?;
    fetched.source_relays = key_package_source_relays(record);
    Ok((fetched, metadata))
}

fn key_package_source_relays(record: &RelayEventRecord) -> Vec<String> {
    let mut source_relays = Vec::new();
    push_unique_strings(
        &mut source_relays,
        record.endpoints.iter().map(|endpoint| endpoint.0.clone()),
    );
    source_relays
}

fn key_package_and_metadata(
    event: &NostrTransportEvent,
) -> Result<(FetchedKeyPackage, KeyPackageMetadata), DirectoryError> {
    require_key_package_tag(event, "mls_protocol_version", |value| value == "1.0")?;
    let key_package_id = event
        .tag_value("d")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| DirectoryError::InvalidKeyPackageEvent("missing d tag".into()))?
        .to_owned();
    let key_package_ref = event
        .tag_value("i")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| DirectoryError::InvalidKeyPackageEvent("missing i tag".into()))?
        .to_owned();
    let key_package_bytes = BASE64_STANDARD
        .decode(event.content.as_bytes())
        .map_err(|e| {
            DirectoryError::InvalidKeyPackageEvent(format!("invalid base64 content: {e}"))
        })?;
    if key_package_bytes.is_empty() {
        return Err(DirectoryError::InvalidKeyPackageEvent(
            "empty key package content".into(),
        ));
    }
    // Strict cutover only permits relay-fetched KeyPackages for new joins to
    // use the current profile. Annotate the transport DTO before decoding its
    // proof/profile metadata; the raw-byte constructor defaults to Legacy for
    // backward-compatible callers and would otherwise misclassify every
    // freshly published current KeyPackage.
    let key_package = KeyPackage::with_source_event_id(
        key_package_bytes,
        key_package_event_id_from_hex(&event.id)?,
    )
    .with_protocol_profile(ProtocolProfile::Current);
    let metadata = key_package_metadata(&key_package)
        .map_err(|e| DirectoryError::InvalidKeyPackageEvent(e.to_string()))?;
    require_key_package_tag(event, "mls_ciphersuite", |value| {
        value == format!("0x{:04x}", metadata.ciphersuite)
    })?;
    require_multi_value_key_package_tag_matches(
        event,
        "mls_extensions",
        metadata.mls_extensions.iter().copied(),
    )?;
    require_multi_value_key_package_tag_matches(
        event,
        "mls_proposals",
        metadata.mls_proposals.iter().copied(),
    )?;
    require_multi_value_key_package_tag_matches(
        event,
        "app_components",
        metadata
            .app_components
            .iter()
            .copied()
            .filter(|id| *id >= PRIVATE_USE_APP_COMPONENT_ID_START),
    )?;
    let key_package = key_package.with_protocol_profile(metadata.protocol_profile);
    if metadata.credential_identity_hex != event.pubkey {
        return Err(DirectoryError::InvalidKeyPackageEvent(
            "transport author does not match KeyPackage credential identity".into(),
        ));
    }
    if metadata.key_package_ref_hex != key_package_ref {
        return Err(DirectoryError::InvalidKeyPackageEvent(
            "i tag does not match decoded KeyPackageRef".into(),
        ));
    }
    Ok((
        FetchedKeyPackage {
            account_id_hex: event.pubkey.clone(),
            key_package,
            key_package_id,
            key_package_ref_hex: metadata.key_package_ref_hex.clone(),
            key_package_event_id: event.id.clone(),
            created_at: event.created_at,
            source_relays: Vec::new(),
            relay_lists: AccountRelayListStatus::empty(),
        },
        metadata,
    ))
}

/// Per spec/transports/nostr.md, each KeyPackage id-list tag is exactly one
/// tag. A consumer MUST reject an event that repeats an id-list tag name rather
/// than silently reading the first occurrence (two consumers could otherwise
/// pick different occurrences and disagree on advertised capabilities).
pub(crate) fn reject_duplicate_key_package_tag(
    event: &NostrTransportEvent,
    name: &str,
) -> Result<(), DirectoryError> {
    let count = event
        .tags
        .iter()
        .filter(|tag| tag.first().is_some_and(|tag_name| tag_name == name))
        .count();
    if count > 1 {
        return Err(DirectoryError::InvalidKeyPackageEvent(format!(
            "duplicate {name} tag"
        )));
    }
    Ok(())
}

pub fn require_key_package_tag(
    event: &NostrTransportEvent,
    name: &str,
    predicate: impl FnOnce(&str) -> bool,
) -> Result<(), DirectoryError> {
    reject_duplicate_key_package_tag(event, name)?;
    match event.tag_value(name) {
        Some(value) if predicate(value) => Ok(()),
        // Never echo the tag value: it is attacker-controlled kind:30443 event
        // content, and this error's Display reaches tracing at upper layers.
        Some(_) => Err(DirectoryError::InvalidKeyPackageEvent(format!(
            "invalid {name} tag"
        ))),
        None => Err(DirectoryError::InvalidKeyPackageEvent(format!(
            "missing {name} tag"
        ))),
    }
}

pub fn require_multi_value_key_package_tag_matches(
    event: &NostrTransportEvent,
    name: &str,
    expected_ids: impl IntoIterator<Item = u16>,
) -> Result<(), DirectoryError> {
    reject_duplicate_key_package_tag(event, name)?;
    let Some(tag) = event
        .tags
        .iter()
        .find(|tag| tag.first().is_some_and(|tag_name| tag_name == name))
    else {
        return Err(DirectoryError::InvalidKeyPackageEvent(format!(
            "missing {name} tag"
        )));
    };
    let values = tag.iter().skip(1).cloned().collect::<Vec<_>>();
    let actual = values.iter().cloned().collect::<BTreeSet<_>>();
    let expected = expected_ids
        .into_iter()
        .map(|id| format!("0x{id:04x}"))
        .collect::<BTreeSet<_>>();
    if values.len() != actual.len() || actual != expected {
        return Err(DirectoryError::InvalidKeyPackageEvent(format!(
            "{name} tag does not exactly match decoded KeyPackage metadata"
        )));
    }
    Ok(())
}

pub(crate) fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

pub(crate) fn replacement_allows(
    event_id: &str,
    created_at: u64,
    replacement: &PublicKeyPackageReplacementRecord,
) -> bool {
    event_id == replacement.event_id_hex
        || created_at > replacement.event_created_at
        || (created_at == replacement.event_created_at
            && event_id < replacement.event_id_hex.as_str())
}

pub(crate) fn barrier_allows(
    event_id: &str,
    created_at: u64,
    barrier: &PublicKeyPackageBarrierRecord,
) -> bool {
    match barrier.kind {
        PublicKeyPackageBarrierKind::Replacement => {
            event_id == barrier.event_id_hex
                || created_at > barrier.event_created_at
                || (created_at == barrier.event_created_at
                    && event_id < barrier.event_id_hex.as_str())
        }
        PublicKeyPackageBarrierKind::Deletion => {
            if barrier
                .deleted_event_id
                .as_deref()
                .is_some_and(|deleted| deleted.eq_ignore_ascii_case(event_id))
            {
                return false;
            }
            if barrier.deleted_event_id.is_some() {
                return true;
            }
            created_at > barrier.event_created_at
        }
        PublicKeyPackageBarrierKind::ExactDeletion => created_at > barrier.observed_at,
    }
}

pub(crate) fn watermark_allows(
    event_id: &str,
    created_at: u64,
    now: u64,
    future_skew_secs: u64,
    barrier: &PublicKeyPackageBarrierRecord,
) -> bool {
    if barrier
        .observed_at
        .saturating_add(KEY_PACKAGE_FRESHNESS.as_secs())
        .saturating_add(future_skew_secs)
        <= now
    {
        return true;
    }
    if barrier.kind == PublicKeyPackageBarrierKind::ExactDeletion {
        return created_at > barrier.observed_at.saturating_add(future_skew_secs);
    }
    barrier_allows(event_id, created_at, barrier)
}

fn journal_entries_allow<'a>(
    replacements: &[PublicKeyPackageReplacementRecord],
    barriers: impl Iterator<Item = &'a PublicKeyPackageBarrierRecord>,
    slot_id: Option<&str>,
    event_id: &str,
    created_at: u64,
) -> bool {
    barriers
        .filter(|barrier| {
            barrier.deleted_event_id.is_some() || slot_id == Some(barrier.key_package_id.as_str())
        })
        .all(|barrier| barrier_allows(event_id, created_at, barrier))
        && replacements
            .iter()
            .filter(|replacement| slot_id == Some(replacement.key_package_id.as_str()))
            .all(|replacement| replacement_allows(event_id, created_at, replacement))
}

pub(crate) fn has_candidate_primary_barrier<'a>(
    mut barriers: impl Iterator<Item = &'a PublicKeyPackageBarrierRecord>,
    slot: &str,
    created_at: u64,
) -> bool {
    let Some(secondary_slot) = parse_canonical_slot_id(slot) else {
        return false;
    };
    barriers.any(|barrier| {
        barrier.kind == PublicKeyPackageBarrierKind::Deletion
            && barrier.deleted_event_id.is_none()
            && created_at <= barrier.event_created_at
            && parse_canonical_slot_id(&barrier.key_package_id)
                .is_some_and(|primary_slot| primary_slot != secondary_slot)
    })
}

fn barriers_allow_derived_secondary<'a>(
    mut barriers: impl Iterator<Item = &'a PublicKeyPackageBarrierRecord>,
    slot: &str,
    ciphersuite: u16,
    created_at: u64,
) -> bool {
    if ciphersuite == DEFAULT_CIPHERSUITE_ID {
        return true;
    }
    let Some(secondary_slot) = parse_canonical_slot_id(slot) else {
        return true;
    };
    !barriers.any(|barrier| {
        barrier.kind == PublicKeyPackageBarrierKind::Deletion
            && barrier.deleted_event_id.is_none()
            && created_at <= barrier.event_created_at
            && parse_canonical_slot_id(&barrier.key_package_id).is_some_and(|primary_slot| {
                primary_slot != secondary_slot
                    && derive_suite_slot(&primary_slot, ciphersuite) == secondary_slot
            })
    })
}

/// Applies primary-slot address-deletion cascading when `ciphersuite` is known,
/// and fails closed when an unrecovered pre-v6 selection faces a candidate primary barrier.
pub(crate) fn derived_barriers_allow_slot<'a>(
    barriers: impl Iterator<Item = &'a PublicKeyPackageBarrierRecord> + Clone,
    slot: &str,
    ciphersuite: Option<u16>,
    created_at: u64,
) -> bool {
    match ciphersuite {
        Some(cs) => barriers_allow_derived_secondary(barriers, slot, cs, created_at),
        None => !has_candidate_primary_barrier(barriers, slot, created_at),
    }
}

fn derived_secondary_allowed_by_barriers<'a>(
    barriers: impl Iterator<Item = &'a PublicKeyPackageBarrierRecord> + Clone,
    slot: &str,
    created_at: u64,
    ciphersuite: impl FnOnce() -> Option<u16>,
) -> bool {
    if !has_candidate_primary_barrier(barriers.clone(), slot, created_at) {
        return true;
    }
    // Undecodable KeyPackages are rejected independently at validation/use time.
    let Some(ciphersuite) = ciphersuite() else {
        return true;
    };
    barriers_allow_derived_secondary(barriers, slot, ciphersuite, created_at)
}

/// A fresh relay result can only be fenced by evidence with a target.
pub(super) fn network_package_allows(
    evidence: &PublicKeyPackageEvidenceSnapshot,
    fetched: &FetchedKeyPackage,
) -> bool {
    let barriers = evidence.barriers.iter().chain(
        evidence
            .watermark
            .iter()
            .filter(|marker| network_marker_has_target(marker)),
    );
    journal_entries_allow(
        &evidence.replacements,
        barriers.clone(),
        Some(&fetched.key_package_id),
        &fetched.key_package_event_id,
        fetched.created_at,
    ) && derived_secondary_allowed_by_barriers(
        barriers,
        &fetched.key_package_id,
        fetched.created_at,
        || {
            key_package_metadata(&fetched.key_package)
                .ok()
                .map(|metadata| metadata.ciphersuite)
        },
    )
}

/// Cached packages must also outlive targetless eviction markers.
pub(super) fn cache_watermarks_allow(
    evidence: &PublicKeyPackageEvidenceSnapshot,
    event_id: &str,
    created_at: u64,
    freshness: DirectoryFreshness,
) -> bool {
    let future_skew_secs = freshness.max_created_at.saturating_sub(freshness.now);
    evidence.watermark.as_ref().is_none_or(|barrier| {
        watermark_allows(
            event_id,
            created_at,
            freshness.now,
            future_skew_secs,
            barrier,
        )
    }) && evidence.global_eviction.as_ref().is_none_or(|barrier| {
        watermark_allows(
            event_id,
            created_at,
            freshness.now,
            future_skew_secs,
            barrier,
        )
    })
}

/// Whether the shared journal permits a KeyPackage to remain cached.
pub(crate) fn evidence_allows_key_package(
    evidence: &PublicKeyPackageEvidenceSnapshot,
    slot_id: Option<&str>,
    event_id: &str,
    created_at: u64,
    freshness: DirectoryFreshness,
) -> bool {
    cache_watermarks_allow(evidence, event_id, created_at, freshness)
        && journal_entries_allow(
            &evidence.replacements,
            evidence.barriers.iter(),
            slot_id.filter(|slot| !slot.is_empty()),
            event_id,
            created_at,
        )
}

/// Whether the shared journal permits a cached [`DirectoryKeyPackage`],
/// including derived secondary suite slots whose primary slot has an active
/// address-deletion barrier.
pub(crate) fn evidence_allows_cached_key_package(
    evidence: &PublicKeyPackageEvidenceSnapshot,
    cached: &DirectoryKeyPackage,
    freshness: DirectoryFreshness,
) -> bool {
    evidence_allows_key_package(
        evidence,
        Some(cached.key_package_id.as_str()),
        &cached.key_package_event_id,
        cached.created_at,
        freshness,
    ) && derived_secondary_allowed_by_barriers(
        evidence.barriers.iter(),
        &cached.key_package_id,
        cached.created_at,
        || cached_key_package_ciphersuite(cached),
    )
}

/// Whether the shared journal permits a fetched [`FetchedKeyPackage`], including
/// derived secondary suite slots whose primary slot has an active
/// address-deletion barrier.
pub(crate) fn evidence_allows_fetched_key_package(
    evidence: &PublicKeyPackageEvidenceSnapshot,
    fetched: &FetchedKeyPackage,
    freshness: DirectoryFreshness,
) -> bool {
    evidence_allows_key_package(
        evidence,
        Some(fetched.key_package_id.as_str()),
        &fetched.key_package_event_id,
        fetched.created_at,
        freshness,
    ) && derived_secondary_allowed_by_barriers(
        evidence.barriers.iter(),
        &fetched.key_package_id,
        fetched.created_at,
        || {
            key_package_metadata(&fetched.key_package)
                .ok()
                .map(|metadata| metadata.ciphersuite)
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, Tag};

    fn package(account: &str, slot: &str, id: &str, created_at: u64) -> RelayEventRecord {
        let mut event = NostrTransportEvent::new_unsigned_at(
            account.to_owned(),
            KIND_MARMOT_KEY_PACKAGE,
            vec![vec!["d".into(), slot.into()]],
            String::new(),
            created_at,
        );
        event.id = id.to_owned();
        RelayEventRecord {
            endpoints: Vec::new(),
            event,
        }
    }

    /// The journal's publication counts against a lookup until the lookup
    /// reads it or a replacement of it, observes its deletion request, the
    /// journal knows it deleted, or the journal's retention bound passes. It
    /// still counts past selection's freshness window.
    #[test]
    fn a_journaled_publication_counts_until_the_lookup_accounts_for_it() {
        let keys = Keys::generate();
        let account = keys.public_key().to_hex();
        let (older, newer) = ("11".repeat(32), "22".repeat(32));
        let barrier = |kind, deleted_event_id| PublicKeyPackageBarrierRecord {
            account_id_hex: account.clone(),
            key_package_id: "slot".into(),
            event_id_hex: newer.clone(),
            deleted_event_id,
            event_created_at: 20,
            observed_at: 30,
            kind,
        };
        let fence = |replaced: bool, barriers| KeyPackageJournalFence {
            replacements: replaced
                .then(|| PublicKeyPackageReplacementRecord {
                    account_id_hex: account.clone(),
                    key_package_id: "slot".into(),
                    event_id_hex: newer.clone(),
                    event_created_at: 20,
                    observed_at: 30,
                })
                .into_iter()
                .collect(),
            barriers,
        };
        let pruned = barrier(PublicKeyPackageBarrierKind::Replacement, None);
        let deletion = PublicKeyPackageBarrierRecord {
            event_id_hex: "33".repeat(32),
            ..barrier(PublicKeyPackageBarrierKind::Deletion, Some(newer.clone()))
        };
        let observed_deletion = RelayEventRecord {
            endpoints: Vec::new(),
            event: NostrTransportEvent::from_nostr_event(
                &EventBuilder::new(Kind::from(5), "")
                    .tags([Tag::custom("e", [newer.clone()])])
                    .finalize(&keys)
                    .unwrap(),
            )
            .unwrap(),
        };
        let at = |now| DirectoryFreshness::at(now, Duration::ZERO);
        let fresh = at(40);
        // Past selection's freshness window, inside the journal's retention.
        let stale = at(20 + KEY_PACKAGE_FRESHNESS.as_secs() + 60);
        let expired = at(20 + KEY_PACKAGE_FRESHNESS.as_secs() + 5 * 60);
        // Evicted past the journal's size limits, a barrier survives as the
        // account's marker: a publication, or a deletion of the slot's
        // address at that time. A deletion of one event loses its target.
        let evicted = |replaced: bool, kind| {
            KeyPackageJournalFence::new(PublicKeyPackageEvidenceSnapshot {
                replacements: fence(replaced, Vec::new()).replacements,
                global_eviction: None,
                barriers: Vec::new(),
                watermark: Some(barrier(kind, None)),
                revision: 0,
            })
        };
        let marker = |kind| evicted(false, kind);
        // A publication with no slot is never a candidate.
        let slotless = KeyPackageJournalFence {
            replacements: vec![PublicKeyPackageReplacementRecord {
                account_id_hex: account.clone(),
                key_package_id: String::new(),
                event_id_hex: newer.clone(),
                event_created_at: 20,
                observed_at: 30,
            }],
            barriers: Vec::new(),
        };
        // An evicted replacement still bars an older copy of its slot, as
        // its barrier did, and nothing else. An evicted address deletion
        // still bars what it covered, the publication at its time included.
        let replacement = marker(PublicKeyPackageBarrierKind::Replacement);
        assert!(!replacement.allows(&older, "slot", 10));
        assert!(replacement.allows(&newer, "slot", 20));
        assert!(replacement.allows(&older, "other", 10));
        let address_deletion = marker(PublicKeyPackageBarrierKind::Deletion);
        assert!(!address_deletion.allows(&newer, "slot", 20));
        assert!(address_deletion.allows(&older, "slot", 21));
        assert!(address_deletion.allows(&newer, "other", 20));
        assert!(marker(PublicKeyPackageBarrierKind::ExactDeletion).allows(&older, "slot", 10));
        for (fence, journaled) in [
            (fence(true, vec![]), true),
            (fence(false, vec![pruned.clone()]), true),
            (marker(PublicKeyPackageBarrierKind::Replacement), true),
            (fence(true, vec![deletion]), false),
            (marker(PublicKeyPackageBarrierKind::Deletion), false),
            (marker(PublicKeyPackageBarrierKind::ExactDeletion), false),
            // The journal's row is covered by the evicted address deletion,
            // but not by a marker that lost its target.
            (evicted(true, PublicKeyPackageBarrierKind::Deletion), false),
            (
                evicted(true, PublicKeyPackageBarrierKind::ExactDeletion),
                true,
            ),
            (slotless, false),
            (fence(false, vec![]), false),
        ] {
            let misses = |seen: &[RelayEventRecord], freshness| {
                fence
                    .over(seen)
                    .misses_a_journaled_publication(&account, freshness)
            };
            // Missing the slot or holding only an older copy leaves it unread.
            assert_eq!(misses(&[], fresh), journaled);
            assert_eq!(
                misses(
                    &[
                        package(&account, "slot", &older, 10),
                        package(&account, "other", &newer, 30),
                    ],
                    fresh
                ),
                journaled
            );
            assert!(!misses(&[package(&account, "slot", &newer, 20)], fresh));
            assert!(!misses(&[package(&account, "slot", &older, 21)], fresh));
            assert!(!misses(std::slice::from_ref(&observed_deletion), fresh));
            assert_eq!(misses(&[], stale), journaled);
            assert!(!misses(&[], expired));
            // An empty selection is then incomplete, or the account having
            // no package.
            let empty = |freshness| {
                select_fenced_key_packages(&account, &[], freshness, None, Some(fence.over(&[])))
                    .map(|selection| selection.value.len())
            };
            for freshness in [fresh, stale] {
                assert_eq!(
                    matches!(
                        empty(freshness),
                        Err(DirectoryError::DirectoryLookupIncomplete(_))
                    ),
                    journaled
                );
            }
            assert!(matches!(empty(expired), Ok(0)));
        }
    }

    #[test]
    fn derived_secondary_is_deleted_propagates_canonical_primary_a_tags() {
        let keys = Keys::generate();
        let account = keys.public_key().to_hex();
        let primary: DeviceSlotId = [0x11; 32];
        let primary_hex = hex::encode(primary);
        let pq_suite: u16 = 0x0020;
        let other_suite: u16 = 0x0021;
        let secondary_hex = cgka_traits::derive_suite_slot_hex(&primary, pq_suite);
        let unrelated_hex = hex::encode([0x99; 32]);

        let deletion = NostrTransportEvent::from_nostr_event(
            &EventBuilder::new(Kind::from(5), "")
                .tags([Tag::custom(
                    "a",
                    [format!("{KIND_MARMOT_KEY_PACKAGE}:{account}:{primary_hex}")],
                )])
                .custom_created_at(nostr::prelude::Timestamp::from(100))
                .finalize(&keys)
                .unwrap(),
        )
        .unwrap();
        let deletions = [deletion];

        // Primary deletion covers derived secondary up to deletion timestamp.
        assert!(derived_secondary_is_deleted(
            &account,
            &secondary_hex,
            pq_suite,
            100,
            &deletions
        ));
        assert!(derived_secondary_is_deleted(
            &account,
            &secondary_hex,
            pq_suite,
            90,
            &deletions
        ));
        // Newer secondary publication survives.
        assert!(!derived_secondary_is_deleted(
            &account,
            &secondary_hex,
            pq_suite,
            101,
            &deletions
        ));
        // Wrong ciphersuite does not derive to the same slot; 0x0001 never derives.
        assert!(!derived_secondary_is_deleted(
            &account,
            &secondary_hex,
            other_suite,
            90,
            &deletions
        ));
        assert!(!derived_secondary_is_deleted(
            &account,
            &secondary_hex,
            DEFAULT_CIPHERSUITE_ID,
            90,
            &deletions
        ));
        // Non-canonical (uppercase or wrong-length) or unrelated slot is unaffected.
        assert!(!derived_secondary_is_deleted(
            &account,
            &secondary_hex.to_ascii_uppercase(),
            pq_suite,
            90,
            &deletions
        ));
        assert!(!derived_secondary_is_deleted(
            &account,
            &unrelated_hex,
            pq_suite,
            90,
            &deletions
        ));
    }

    #[test]
    fn journal_fence_allows_derived_secondary_respects_primary_address_deletion_barriers() {
        let keys = Keys::generate();
        let account = keys.public_key().to_hex();
        let primary: DeviceSlotId = [0x11; 32];
        let primary_hex = hex::encode(primary);
        let pq_suite: u16 = 0x0020;
        let secondary_hex = cgka_traits::derive_suite_slot_hex(&primary, pq_suite);

        let address_deletion_barrier = PublicKeyPackageBarrierRecord {
            account_id_hex: account.clone(),
            key_package_id: primary_hex.clone(),
            event_id_hex: "aa".repeat(32),
            deleted_event_id: None,
            event_created_at: 100,
            observed_at: 110,
            kind: PublicKeyPackageBarrierKind::Deletion,
        };
        let fence = KeyPackageJournalFence {
            replacements: Vec::new(),
            barriers: vec![address_deletion_barrier],
        };
        assert!(!fence.allows_derived_secondary(&secondary_hex, pq_suite, 100));
        assert!(fence.allows_derived_secondary(&secondary_hex, pq_suite, 101));
        assert!(fence.allows_derived_secondary(&secondary_hex, DEFAULT_CIPHERSUITE_ID, 100));
        assert!(fence.allows_derived_secondary(&secondary_hex, 0x0021, 100));

        // Single-event (`deleted_event_id: Some(...)`) deletions and Replacements do
        // not cascade to derived secondary slots.
        let event_only_and_replacement = KeyPackageJournalFence {
            replacements: vec![PublicKeyPackageReplacementRecord {
                account_id_hex: account.clone(),
                key_package_id: primary_hex.clone(),
                event_id_hex: "bb".repeat(32),
                event_created_at: 200,
                observed_at: 210,
            }],
            barriers: vec![PublicKeyPackageBarrierRecord {
                account_id_hex: account,
                key_package_id: primary_hex,
                event_id_hex: "cc".repeat(32),
                deleted_event_id: Some("dd".repeat(32)),
                event_created_at: 200,
                observed_at: 210,
                kind: PublicKeyPackageBarrierKind::Deletion,
            }],
        };
        assert!(event_only_and_replacement.allows_derived_secondary(&secondary_hex, pq_suite, 90));
    }

    #[test]
    fn select_fenced_founding_candidates_prefers_fresh_last_resort_over_stale_single_use() {
        use cgka_traits::CgkaEngine as _;
        use nostr::prelude::Timestamp as NostrTimestamp;
        use std::sync::Arc;
        use transport_nostr_adapter::NostrKeyPackagePublication;

        struct TestProofSigner(Keys);
        impl cgka_engine::account_identity_proof::AccountIdentityProofSigner for TestProofSigner {
            fn sign_account_identity_proof(
                &self,
                request: &cgka_engine::account_identity_proof::AccountIdentityProofRequest,
            ) -> Result<[u8; 64], String> {
                let event = request
                    .proof_event()
                    .and_then(|event| event.finalize(&self.0).map_err(|err| err.to_string()))?;
                request.signature_from_signed_event(event)
            }
        }

        let keys = Keys::generate();
        let account = keys.public_key().to_hex();
        let mut engine = cgka_engine::EngineBuilder::new(
            storage_sqlite::SqliteAccountStorage::in_memory().unwrap(),
        )
        .identity(hex::decode(&account).unwrap())
        .account_identity_proof_signer(Arc::new(TestProofSigner(keys.clone())))
        .peeler(Box::new(transport_nostr_peeler::NostrMlsPeeler::default()))
        .build()
        .unwrap();

        let now = 1_700_000_000u64;
        let fresh_ts = now - 60;
        let stale_ts = now - 40 * 24 * 60 * 60;

        // Build a single-use KeyPackage (`last_resort == false`) and a
        // last-resort KeyPackage (`last_resort == true`) sharing the device's
        // signature key.
        engine
            .issue_private_key_packages(&[0x11; 32], 1, None, now)
            .unwrap();
        let stale_single_use = KeyPackage::new(
            engine
                .issued_private_key_packages()
                .unwrap()
                .into_iter()
                .next()
                .expect("single-use private key package")
                .key_package,
        )
        .with_protocol_profile(ProtocolProfile::Current);
        let fresh_last_resort = engine.fresh_key_package().unwrap();

        let make_signed_kp =
            |key_package: cgka_traits::engine::KeyPackage, slot: &str, created_at| {
                let metadata = cgka_engine::key_package_metadata(&key_package).unwrap();
                let unsigned = NostrKeyPackagePublication {
                    client_name: None,
                    account_id: cgka_traits::MemberId::new(hex::decode(&account).unwrap()),
                    key_package,
                    key_package_slot_id: slot.to_owned(),
                    key_package_ref: metadata.key_package_ref_hex,
                    mls_ciphersuite: format!("0x{:04x}", metadata.ciphersuite),
                    mls_extensions: metadata
                        .mls_extensions
                        .iter()
                        .map(|id| format!("0x{id:04x}"))
                        .collect(),
                    mls_proposals: metadata
                        .mls_proposals
                        .iter()
                        .map(|id| format!("0x{id:04x}"))
                        .collect(),
                    app_components: metadata
                        .app_components
                        .iter()
                        .filter(|id| {
                            **id >= cgka_traits::app_components::PRIVATE_USE_APP_COMPONENT_ID_START
                        })
                        .map(|id| format!("0x{id:04x}"))
                        .collect(),
                    publish_endpoints: vec![cgka_traits::TransportEndpoint(
                        "wss://relay.example".into(),
                    )],
                }
                .to_event_at(created_at)
                .unwrap();
                let tags = unsigned
                    .tags
                    .iter()
                    .map(|tag| Tag::parse(tag.iter().map(String::as_str)).unwrap())
                    .collect::<Vec<_>>();
                let signed =
                    EventBuilder::new(Kind::from(KIND_MARMOT_KEY_PACKAGE as u16), unsigned.content)
                        .tags(tags)
                        .custom_created_at(NostrTimestamp::from_secs(created_at))
                        .finalize(&keys)
                        .unwrap();
                RelayEventRecord {
                    endpoints: vec![cgka_traits::TransportEndpoint("wss://relay.example".into())],
                    event: NostrTransportEvent::from_nostr_event(&signed).unwrap(),
                }
            };

        let fresh_slot = hex::encode([0x22u8; 32]);
        let stale_slot = hex::encode([0x33u8; 32]);
        let records = vec![
            make_signed_kp(stale_single_use, &stale_slot, stale_ts),
            make_signed_kp(fresh_last_resort.clone(), &fresh_slot, fresh_ts),
        ];
        let freshness = DirectoryFreshness::at(now, std::time::Duration::from_secs(300));

        let selection = select_fenced_founding_candidates(
            &account,
            &records,
            freshness,
            None,
            &[DEFAULT_CIPHERSUITE_ID],
            None,
        )
        .unwrap();
        assert_eq!(selection.candidates.len(), 1);
        assert!(selection.candidates[0].fresh);
        assert_eq!(
            selection.candidates[0].fetched.key_package.bytes.as_slice(),
            fresh_last_resort.bytes.as_slice()
        );
    }

    #[test]
    fn recover_founding_package_targets_preserves_all_suite_candidates_for_selected_devices() {
        use nostr::prelude::Timestamp as NostrTimestamp;

        let keys = Keys::generate();
        let account = keys.public_key().to_hex();
        let pq_suite: u16 = 0x0020;

        let make_signed_kp_record = |slot: &str, created_at: u64| {
            let signed = EventBuilder::new(Kind::from(KIND_MARMOT_KEY_PACKAGE as u16), "")
                .tags([Tag::parse(["d", slot]).unwrap()])
                .custom_created_at(NostrTimestamp::from_secs(created_at))
                .finalize(&keys)
                .unwrap();
            RelayEventRecord {
                endpoints: vec![TransportEndpoint("wss://relay.example".into())],
                event: NostrTransportEvent::from_nostr_event(&signed).unwrap(),
            }
        };

        let now = SystemTime::UNIX_EPOCH.elapsed().unwrap().as_secs();
        let fresh_ts_a = now - 60;
        let fresh_ts_b = now - 120;
        let stale_ts = now - 40 * 24 * 60 * 60;

        let slot_d1: DeviceSlotId = [0x41u8; 32];
        let slot_d1_hex = hex::encode(slot_d1);
        let slot_d1_pq = cgka_traits::derive_suite_slot_hex(&slot_d1, pq_suite);
        let slot_d2: DeviceSlotId = [0x42u8; 32];
        let slot_d2_hex = hex::encode(slot_d2);
        let slot_d3: DeviceSlotId = [0x43u8; 32];
        let slot_d3_hex = hex::encode(slot_d3);

        let allowed = [pq_suite, DEFAULT_CIPHERSUITE_ID];
        let mut memo = KeyPackageValidation::for_ciphersuites(None, Some(&allowed));
        let mut insert_memo = |slot: &str,
                               created_at: u64,
                               ciphersuite: u16,
                               advertised_ciphersuites: Vec<u16>,
                               tag: u8| {
            let record = make_signed_kp_record(slot, created_at);
            let key_package_ref = vec![tag; 32];
            memo.checked.insert(
                record.event.id.clone(),
                MemoEntry {
                    event: record.event.clone(),
                    checked: CheckedKeyPackage {
                        fetched: FetchedKeyPackage {
                            account_id_hex: account.clone(),
                            key_package: KeyPackage {
                                bytes: vec![tag; 32],
                                source: None,
                                protocol_profile: ProtocolProfile::Current,
                            },
                            key_package_id: slot.to_owned(),
                            key_package_ref_hex: hex::encode(&key_package_ref),
                            key_package_event_id: record.event.id.clone(),
                            created_at,
                            source_relays: vec!["wss://relay.example".to_owned()],
                            relay_lists: AccountRelayListStatus::empty(),
                        },
                        last_resort: false,
                        ciphersuite,
                        advertised_ciphersuites,
                        carries_v2: true,
                        carries_v3: false,
                        signature_key: vec![tag + 0x10; 32],
                        key_package_ref,
                        lifetime: 0..u64::MAX,
                    },
                },
            );
            record
        };

        // Feed stale records first to exercise ranking + cross-suite device linking:
        // - d1 has fresh 0x0020 on derived secondary slot + stale 0x0001 on primary slot
        // - d2 has fresh 0x0001 only
        // - d3 has stale 0x0001 only (must be omitted once fresh devices exist)
        let records = vec![
            insert_memo(
                &slot_d3_hex,
                stale_ts,
                DEFAULT_CIPHERSUITE_ID,
                vec![DEFAULT_CIPHERSUITE_ID],
                0x31,
            ),
            insert_memo(
                &slot_d1_hex,
                stale_ts,
                DEFAULT_CIPHERSUITE_ID,
                vec![DEFAULT_CIPHERSUITE_ID, pq_suite],
                0x13,
            ),
            insert_memo(
                &slot_d2_hex,
                fresh_ts_b,
                DEFAULT_CIPHERSUITE_ID,
                vec![DEFAULT_CIPHERSUITE_ID],
                0x21,
            ),
            insert_memo(
                &slot_d1_pq,
                fresh_ts_a,
                pq_suite,
                vec![DEFAULT_CIPHERSUITE_ID, pq_suite],
                0x11,
            ),
        ];
        let freshness = DirectoryFreshness::at(now, std::time::Duration::from_secs(300));

        assert!(has_founding_recovery_package(
            &account, &records, freshness, &mut memo, None,
        ));
        let Ok((all_targets, rejected_future)) = recover_founding_package_targets(
            &account,
            &records,
            freshness,
            &mut memo,
            None,
            MAX_KEY_PACKAGES_PER_ACCOUNT,
        ) else {
            panic!("recover_founding_package_targets failed");
        };
        assert!(!rejected_future);
        let recovered_slots: Vec<String> = all_targets.into_iter().map(|t| t.slot).collect();
        assert_eq!(
            recovered_slots,
            vec![slot_d1_pq.clone(), slot_d2_hex, slot_d1_hex.clone(),]
        );

        let Ok((top_device_targets, _)) =
            recover_founding_package_targets(&account, &records, freshness, &mut memo, None, 1)
        else {
            panic!("recover_founding_package_targets(wanted=1) failed");
        };
        let top_device_slots: Vec<String> =
            top_device_targets.into_iter().map(|t| t.slot).collect();
        assert_eq!(top_device_slots, vec![slot_d1_pq, slot_d1_hex]);
    }

    #[test]
    fn founding_ranking_treats_one_signing_key_in_two_slots_as_one_device() {
        use nostr::prelude::Timestamp as NostrTimestamp;

        let keys = Keys::generate();
        let account = keys.public_key().to_hex();
        let now = SystemTime::UNIX_EPOCH.elapsed().unwrap().as_secs();
        let mut memo =
            KeyPackageValidation::for_ciphersuites(None, Some(&[DEFAULT_CIPHERSUITE_ID]));
        // The same device's signing key, published V2-only in one slot and
        // dual-proof in another.
        let mut insert = |slot: &str, created_at: u64, carries_v3: bool, tag: u8| {
            let signed = EventBuilder::new(Kind::from(KIND_MARMOT_KEY_PACKAGE as u16), "")
                .tags([Tag::parse(["d", slot]).unwrap()])
                .custom_created_at(NostrTimestamp::from_secs(created_at))
                .finalize(&keys)
                .unwrap();
            let record = RelayEventRecord {
                endpoints: vec![TransportEndpoint("wss://relay.example".into())],
                event: NostrTransportEvent::from_nostr_event(&signed).unwrap(),
            };
            memo.checked.insert(
                record.event.id.clone(),
                MemoEntry {
                    event: record.event.clone(),
                    checked: CheckedKeyPackage {
                        fetched: FetchedKeyPackage {
                            account_id_hex: account.clone(),
                            key_package: KeyPackage {
                                bytes: vec![tag; 32],
                                source: None,
                                protocol_profile: ProtocolProfile::Current,
                            },
                            key_package_id: slot.to_owned(),
                            key_package_ref_hex: hex::encode([tag; 32]),
                            key_package_event_id: record.event.id.clone(),
                            created_at,
                            source_relays: vec!["wss://relay.example".to_owned()],
                            relay_lists: AccountRelayListStatus::empty(),
                        },
                        last_resort: false,
                        ciphersuite: DEFAULT_CIPHERSUITE_ID,
                        advertised_ciphersuites: vec![DEFAULT_CIPHERSUITE_ID],
                        carries_v2: true,
                        carries_v3,
                        signature_key: vec![0x77; 32],
                        key_package_ref: vec![tag; 32],
                        lifetime: 0..u64::MAX,
                    },
                },
            );
            record
        };
        let records = vec![
            insert(&hex::encode([0x51_u8; 32]), now - 60, false, 0x51),
            insert(&hex::encode([0x52_u8; 32]), now - 120, true, 0x52),
        ];
        let freshness = DirectoryFreshness::at(now, std::time::Duration::from_secs(300));

        let Ok(selection) = select_fenced_founding_candidates_or_reject(
            &account,
            &records,
            freshness,
            KeyPackageChecks::Final(&mut memo),
            None,
        ) else {
            panic!("founding selection failed");
        };
        assert_eq!(selection.candidates.len(), 2, "both proof variants stay");
        assert_eq!(
            selection.candidates[0].logical_device_key, selection.candidates[1].logical_device_key,
            "one signing key must be one device, or a V2 selection adds it twice"
        );
    }

    #[test]
    fn select_key_packages_enforces_0x8014_newest_slot_and_fail_closed_anti_downgrade() {
        use cgka_traits::CgkaEngine as _;
        use nostr::prelude::Timestamp as NostrTimestamp;
        use std::sync::Arc;
        use transport_nostr_adapter::NostrKeyPackagePublication;

        struct TestProofSigner(Keys);
        impl cgka_engine::account_identity_proof::AccountIdentityProofSigner for TestProofSigner {
            fn sign_account_identity_proof(
                &self,
                request: &cgka_engine::account_identity_proof::AccountIdentityProofRequest,
            ) -> Result<[u8; 64], String> {
                let event = request
                    .proof_event()
                    .and_then(|event| event.finalize(&self.0).map_err(|err| err.to_string()))?;
                request.signature_from_signed_event(event)
            }
        }

        let keys = Keys::generate();
        let account = keys.public_key().to_hex();
        let slot = hex::encode([0x71_u8; 32]);
        let now = 1_700_000_000_u64;
        let freshness = DirectoryFreshness::at(now, std::time::Duration::from_secs(300));

        let build_kp = |with_0x8014: bool| {
            let store = storage_sqlite::SqliteAccountStorage::in_memory().unwrap();
            let mut supported: Vec<u16> = cgka_traits::app_components::default_group_components()
                .into_iter()
                .collect();
            if with_0x8014 {
                supported.push(cgka_traits::app_components::NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID);
            }
            let mut engine = cgka_engine::EngineBuilder::new(store)
                .identity(keys.public_key().to_bytes().to_vec())
                .peeler(Box::new(transport_nostr_peeler::NostrMlsPeeler::default()))
                .account_identity_proof_signer(Arc::new(TestProofSigner(keys.clone())))
                .supported_app_components(supported)
                .build()
                .unwrap();
            engine.fresh_key_package().unwrap()
        };

        let sign_kp = |kp: KeyPackage, created_at: u64, strip_0x8014_tag: bool| {
            let metadata = key_package_metadata(&kp).unwrap();
            let mut app_components: Vec<String> = metadata
                .app_components
                .iter()
                .filter(|id| **id >= PRIVATE_USE_APP_COMPONENT_ID_START)
                .map(|id| format!("0x{id:04x}"))
                .collect();
            if strip_0x8014_tag {
                app_components.retain(|tag| tag != "0x8014");
            }
            let unsigned = NostrKeyPackagePublication {
                client_name: None,
                account_id: cgka_traits::MemberId::new(hex::decode(&account).unwrap()),
                key_package: kp,
                key_package_slot_id: slot.clone(),
                key_package_ref: metadata.key_package_ref_hex,
                mls_ciphersuite: format!("0x{:04x}", metadata.ciphersuite),
                mls_extensions: metadata
                    .mls_extensions
                    .iter()
                    .map(|id| format!("0x{id:04x}"))
                    .collect(),
                mls_proposals: metadata
                    .mls_proposals
                    .iter()
                    .map(|id| format!("0x{id:04x}"))
                    .collect(),
                app_components,
                publish_endpoints: vec![TransportEndpoint("wss://relay.example".into())],
            }
            .to_event_at(created_at)
            .unwrap();
            let signed = EventBuilder::new(
                Kind::from(KIND_MARMOT_KEY_PACKAGE as u16),
                unsigned.content.clone(),
            )
            .tags(
                unsigned
                    .tags
                    .into_iter()
                    .map(Tag::parse)
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap(),
            )
            .custom_created_at(NostrTimestamp::from_secs(created_at))
            .finalize(&keys)
            .unwrap();
            RelayEventRecord {
                endpoints: vec![TransportEndpoint("wss://relay.example".into())],
                event: NostrTransportEvent::from_nostr_event(&signed).unwrap(),
            }
        };

        let kp_legacy = build_kp(false);
        let kp_pq = build_kp(true);
        assert!(
            key_package_metadata(&kp_legacy)
                .unwrap()
                .welcome_wrap_key
                .is_none()
        );
        assert!(
            key_package_metadata(&kp_pq)
                .unwrap()
                .welcome_wrap_key
                .is_some()
        );

        // 1. Newer valid 0x8014 candidate in the slot supersedes an older non-0x8014 candidate.
        let old_record = sign_kp(kp_legacy.clone(), now - 120, false);
        let new_pq_record = sign_kp(kp_pq.clone(), now - 30, false);
        let selected = select_key_packages_from_records(
            &account,
            &[old_record.clone(), new_pq_record.clone()],
            freshness,
            None,
        )
        .unwrap();
        assert_eq!(selected.value.len(), 1);
        assert_eq!(selected.value[0].key_package.bytes, kp_pq.bytes);
        assert!(
            key_package_metadata(&selected.value[0].key_package)
                .unwrap()
                .welcome_wrap_key
                .is_some()
        );

        // 2. Downgraded tag (0x8014 stripped from app_components tag) or malformed 0x8014
        //    newer candidate fails closed and NEVER falls back to the older non-0x8014 candidate.
        let downgraded_tag_record = sign_kp(kp_pq.clone(), now - 10, true);
        assert!(
            select_key_packages_from_records(
                &account,
                &[old_record.clone(), downgraded_tag_record],
                freshness,
                None,
            )
            .is_err()
        );

        let mut app_components_with_0x8014: Vec<String> = key_package_metadata(&kp_legacy)
            .unwrap()
            .app_components
            .iter()
            .filter(|id| **id >= PRIVATE_USE_APP_COMPONENT_ID_START)
            .map(|id| format!("0x{id:04x}"))
            .collect();
        app_components_with_0x8014.push("0x8014".to_owned());
        let missing_ext_0x8014_record = {
            // Reuse a single event's content and matching `i` KeyPackageRef tag,
            // changing only `app_components` to claim `0x8014` without carrying the ext.
            let legacy_event = sign_kp(kp_legacy, now - 8, false).event;
            let mut tags: Vec<Vec<String>> = legacy_event
                .tags
                .into_iter()
                .filter(|tag| tag.first().map(String::as_str) != Some("app_components"))
                .collect();
            let mut ac_tag = vec!["app_components".to_owned()];
            ac_tag.extend(app_components_with_0x8014);
            tags.push(ac_tag);
            let signed = EventBuilder::new(
                Kind::from(KIND_MARMOT_KEY_PACKAGE as u16),
                legacy_event.content,
            )
            .tags(
                tags.into_iter()
                    .map(Tag::parse)
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap(),
            )
            .custom_created_at(NostrTimestamp::from_secs(now - 8))
            .finalize(&keys)
            .unwrap();
            RelayEventRecord {
                endpoints: vec![TransportEndpoint("wss://relay.example".into())],
                event: NostrTransportEvent::from_nostr_event(&signed).unwrap(),
            }
        };
        assert!(
            select_key_packages_from_records(
                &account,
                &[old_record, missing_ext_0x8014_record],
                freshness,
                None,
            )
            .is_err()
        );
        // Validly MLS-signed 0x8014 ML-KEM-768 modulus-violation anti-downgrade coverage
        // lives in `crates/marmot-app/src/tests/pq_welcome.rs`.
    }

    #[test]
    fn merge_relay_list_status_enriches_legacy_same_timestamp_metadata_and_rejects_mismatch() {
        let mut legacy = AccountRelayListStatus::empty();
        legacy.inbox.created_at = 500;
        legacy.inbox.relays = vec!["wss://a.example".into()];
        legacy.nip65.created_at = 600;
        legacy.nip65.relays = vec!["wss://w.example".into()];
        legacy.refresh();

        let mut enriched_candidate = AccountRelayListStatus::empty();
        enriched_candidate.inbox = AccountRelayListState {
            kind: KIND_MARMOT_INBOX_RELAY_LIST,
            created_at: 500,
            relays: vec!["wss://a.example".into()],
            read_relays: Vec::new(),
            write_relays: Vec::new(),
            event_id: Some("inbox-ev-500".into()),
            raw_tags: Some(vec![
                vec!["relay".into(), "wss://a.example".into()],
                vec!["client".into(), "whitenoise".into()],
            ]),
            content: Some("keep-inbox".into()),
            raw_event_truncated: false,
        };
        enriched_candidate.nip65 = AccountRelayListState {
            kind: KIND_NIP65_RELAY_LIST,
            created_at: 600,
            relays: vec!["wss://w.example".into()],
            read_relays: vec!["wss://r.example".into(), "wss://w.example".into()],
            write_relays: vec!["wss://w.example".into()],
            event_id: Some("nip65-ev-600".into()),
            raw_tags: Some(vec![
                vec!["r".into(), "wss://w.example".into()],
                vec!["r".into(), "wss://r.example".into(), "read".into()],
            ]),
            content: Some("keep-nip65".into()),
            raw_event_truncated: false,
        };

        let merged = merge_relay_list_status(legacy.clone(), enriched_candidate);
        assert_eq!(merged.inbox.event_id.as_deref(), Some("inbox-ev-500"));
        assert!(merged.inbox.raw_tags.is_some());
        assert_eq!(merged.inbox.content.as_deref(), Some("keep-inbox"));
        assert_eq!(merged.nip65.event_id.as_deref(), Some("nip65-ev-600"));
        assert_eq!(
            merged.nip65.read_relays,
            vec!["wss://r.example", "wss://w.example"]
        );

        // Mismatched declarations at the same timestamp must NOT overwrite legacy state.
        let mut mismatched = AccountRelayListStatus::empty();
        mismatched.inbox = AccountRelayListState {
            kind: KIND_MARMOT_INBOX_RELAY_LIST,
            created_at: 500,
            relays: vec!["wss://different.example".into()],
            read_relays: Vec::new(),
            write_relays: Vec::new(),
            event_id: Some("other-ev".into()),
            raw_tags: Some(vec![vec!["relay".into(), "wss://different.example".into()]]),
            content: None,
            raw_event_truncated: false,
        };
        let untouched = merge_relay_list_status(legacy, mismatched);
        assert_eq!(untouched.inbox.relays, vec!["wss://a.example"]);
        assert!(untouched.inbox.raw_tags.is_none());
    }

    #[test]
    fn with_event_metadata_truncates_excess_empty_fields_and_oversized_content() {
        let mut empty_fields_event = NostrTransportEvent::new_unsigned_at(
            "aa".repeat(32),
            KIND_MARMOT_INBOX_RELAY_LIST,
            vec![vec![String::new(); MAX_CACHED_RELAY_LIST_RAW_FIELDS + 1]],
            String::new(),
            100,
        );
        empty_fields_event.id = "ev-fields".into();
        let state = AccountRelayListState::empty_for_kind(KIND_MARMOT_INBOX_RELAY_LIST)
            .with_event_metadata(&empty_fields_event);
        assert!(state.raw_event_truncated);
        assert!(state.raw_tags.is_none());
        assert!(state.content.is_none());

        let mut big_content_event = NostrTransportEvent::new_unsigned_at(
            "aa".repeat(32),
            KIND_MARMOT_INBOX_RELAY_LIST,
            vec![vec!["relay".into(), "wss://a.example".into()]],
            "x".repeat(MAX_CACHED_RELAY_LIST_CONTENT_BYTES + 1),
            100,
        );
        big_content_event.id = "ev-content".into();
        let state = AccountRelayListState::empty_for_kind(KIND_MARMOT_INBOX_RELAY_LIST)
            .with_event_metadata(&big_content_event);
        assert!(state.raw_event_truncated);
        assert!(state.raw_tags.is_none());
        assert!(state.content.is_none());
    }

    #[test]
    fn account_relay_list_state_debug_redacts_urls_event_id_tags_and_content() {
        let mut event = NostrTransportEvent::new_unsigned_at(
            "aa".repeat(32),
            KIND_MARMOT_INBOX_RELAY_LIST,
            vec![
                vec!["relay".into(), "wss://secret-debug-relay.example".into()],
                vec!["x-secret".into(), "secret-tag-sentinel".into()],
            ],
            "secret-content-sentinel".into(),
            500,
        );
        event.id = "secret-event-id-sentinel".into();
        let state = relay_list_state_from_event(&event).expect("state");
        let rendered = format!("{state:?}");
        for sentinel in [
            "secret-debug-relay.example",
            "secret-tag-sentinel",
            "secret-event-id-sentinel",
            "secret-content-sentinel",
        ] {
            assert!(!rendered.contains(sentinel), "{rendered}");
        }
    }
}
