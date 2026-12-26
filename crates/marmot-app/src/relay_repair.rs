//! Pure, lossless, tag-preserving relay-list repair engine.
//!
//! Shared between onboarding (`runtime/onboarding/relay_repair.rs`) and the
//! post-onboarding repair planner (`propose_relay_repair`, #4637 Milestone 5).
//!
//! Internal tag/capability/disposition types live here rather than coupling to
//! `OnboardingRelay*`, which are public onboarding DTOs serialized in persisted
//! checkpoints and exposed across FFI bindings.
//!
//! Nothing here dials, signs, mutates storage, or publishes events. Every
//! operation works over exact Nostr tag vectors:
//!
//! - NIP-65 (kind `10002`): `"r"` tags with optional `"read"` / `"write"`
//!   markers (unmarked declares both read and write).
//! - Inbox (kind `10050`): `"relay"` tags.
//! - Unknown tags, foreign tag kinds, empty/malformed tags, and unrecognized
//!   NIP-65 markers are classified as [`RelayTagRole::Other`] and retained
//!   verbatim in their original order.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;

use cgka_traits::{MemberId, TransportEndpoint};
use nostr_directory::{AccountRelayListState, AccountRelayListStatus, relay_list_state_from_event};
use nostr_sdk::prelude::Tag;
use sha2::{Digest, Sha256};
use transport_nostr::{RelayEndpointPolicy, canonical_relay};
use transport_nostr_adapter::{
    KIND_MARMOT_INBOX_RELAY_LIST, KIND_NIP65_RELAY_LIST, NostrEventPublishRequest,
};
use transport_nostr_peeler::NostrTransportEvent;

use crate::relay_health::{
    CheckSnapshot, ProbeKind, RELAY_EVENT_LIMIT_NOTICE_EVENT_BYTES,
    RELAY_EVENT_LIMIT_WARNING_EVENT_BYTES, RELAY_NIP65_EVENT_LIMIT_WARNING_EVENT_BYTES,
    RELAY_POW_NOTICE_MIN_BITS, RELAY_POW_WARNING_MAX_BITS, RelayCapabilitiesSummary,
    is_persistently_unreachable, observation_is_persistently_unreachable,
};
use crate::{
    AccountRelayHealth, AppError, MarmotApp, PublicIndexerCopy, QuorumCancelledDelivery,
    RelayHealthFault, RelayHealthRow, RelayHealthState, RelayRole, push_unique_strings,
};

/// Default minimum number of healthy inbox relays enforced by post-onboarding
/// repair proposals (matches `SingleInboxRelay` notice below 2).
pub(crate) const DEFAULT_INBOX_MIN_HEALTHY: usize = 2;

/// Default target upper bound for inbox (kind 10050) relays.
pub(crate) const DEFAULT_INBOX_TARGET_MAX: usize = 4;

/// Default minimum number of healthy NIP-65 (kind 10002) relays.
pub(crate) const DEFAULT_NIP65_MIN_HEALTHY: usize = 1;

/// Default target upper bound for NIP-65 (kind 10002) relays.
pub(crate) const DEFAULT_NIP65_TARGET_MAX: usize = 8;

/// Hard relay cap enforced across MDK checks and fanout truncation.
pub(crate) const HARD_RELAY_CAP: usize = 16;

/// Maximum future clock skew tolerated on a cached relay-list event before
/// automatic repair defers to manual review (5 minutes).
const REPAIR_FUTURE_CLOCK_SKEW_SECS: u64 = 5 * 60;

/// Which account-owned Nostr relay list a tag vector belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum RelayListKind {
    /// NIP-65 general relay list (kind `10002`, `"r"` tags).
    Nip65,
    /// Marmot inbox relay list (kind `10050`, `"relay"` tags).
    Inbox,
}

impl RelayListKind {
    /// The Nostr tag name that carries relay endpoints for this list kind.
    pub(crate) fn tag_name(self) -> &'static str {
        match self {
            Self::Nip65 => "r",
            Self::Inbox => "relay",
        }
    }

    /// Construct a canonical tag vector for adding `endpoint` with `capability`.
    pub(crate) fn make_tag(self, endpoint: String, capability: RelayCapability) -> Vec<String> {
        match (self, capability) {
            (Self::Inbox, _) => vec!["relay".into(), endpoint],
            (Self::Nip65, RelayCapability::Read) => vec!["r".into(), endpoint, "read".into()],
            (Self::Nip65, RelayCapability::Write) => vec!["r".into(), endpoint, "write".into()],
            (Self::Nip65, RelayCapability::ReadAndWrite | RelayCapability::None) => {
                vec!["r".into(), endpoint]
            }
            (Self::Nip65, RelayCapability::Inbox) => vec!["r".into(), endpoint],
        }
    }
}

/// How one Nostr tag is interpreted within its relay list.
///
/// `Other` covers unrelated tags, foreign relay tag names (for example an `"r"`
/// tag inside a kind-10050 event), blank endpoints, and unrecognized NIP-65
/// markers. Callers keep `fields` verbatim rather than reconstructing from this
/// enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum RelayTagRole {
    Other,
    Unmarked,
    Read,
    Write,
    Inbox,
}

impl RelayTagRole {
    /// The routes this tag declares: `(read, write, inbox)`.
    pub(crate) fn declared_roles(self) -> (bool, bool, bool) {
        match self {
            Self::Unmarked => (true, true, false),
            Self::Read => (true, false, false),
            Self::Write => (false, true, false),
            Self::Inbox => (false, false, true),
            Self::Other => (false, false, false),
        }
    }
}

/// The route capability supplied by an added tag.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) enum RelayCapability {
    #[default]
    None,
    Read,
    Write,
    ReadAndWrite,
    Inbox,
}

/// Whether a lossless repair diff retains, removes, or adds a tag occurrence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum RelayTagDisposition {
    Retained,
    Removed,
    Added,
}

/// A single tag in its exact event order, preserving raw fields losslessly.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ParsedRelayTag {
    pub(crate) fields: Vec<String>,
    pub(crate) endpoint: Option<String>,
    pub(crate) role: RelayTagRole,
}

impl ParsedRelayTag {
    /// Canonical endpoint key when this tag declares a relevant relay route.
    pub(crate) fn canonical_endpoint(&self) -> Option<String> {
        (self.role != RelayTagRole::Other)
            .then(|| self.endpoint.as_deref().map(canonical_relay))
            .flatten()
    }
}

impl fmt::Debug for ParsedRelayTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedRelayTag")
            .field("field_count", &self.fields.len())
            .field("has_endpoint", &self.endpoint.is_some())
            .field("role", &self.role)
            .finish()
    }
}

/// One exact before/after tag occurrence in a lossless tag diff.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RelayTagChange<R> {
    pub(crate) disposition: RelayTagDisposition,
    pub(crate) before_index: Option<usize>,
    pub(crate) after_index: Option<usize>,
    pub(crate) tag: ParsedRelayTag,
    pub(crate) restores: RelayCapability,
    pub(crate) removal_reason: Option<R>,
}

impl<R: fmt::Debug> fmt::Debug for RelayTagChange<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayTagChange")
            .field("disposition", &self.disposition)
            .field("before_index", &self.before_index)
            .field("after_index", &self.after_index)
            .field("role", &self.tag.role)
            .field("restores", &self.restores)
            .field("removal_reason", &self.removal_reason)
            .finish()
    }
}

/// Parse one raw Nostr tag vector into a lossless [`ParsedRelayTag`].
pub(crate) fn parse_relay_tag(kind: RelayListKind, fields: Vec<String>) -> ParsedRelayTag {
    let relevant = fields.first().is_some_and(|name| name == kind.tag_name());
    let endpoint = relevant.then(|| fields.get(1).cloned()).flatten();
    let role = if !relevant
        || endpoint
            .as_deref()
            .is_none_or(|value| value.trim().is_empty())
    {
        RelayTagRole::Other
    } else if kind == RelayListKind::Inbox {
        RelayTagRole::Inbox
    } else {
        match fields.get(2).map(String::as_str) {
            None => RelayTagRole::Unmarked,
            Some(marker) if marker.eq_ignore_ascii_case("read") => RelayTagRole::Read,
            Some(marker) if marker.eq_ignore_ascii_case("write") => RelayTagRole::Write,
            _ => RelayTagRole::Other,
        }
    };
    ParsedRelayTag {
        fields,
        endpoint,
        role,
    }
}

/// Parse a slice of raw Nostr tags in order.
pub(crate) fn parse_relay_tags(kind: RelayListKind, tags: &[Vec<String>]) -> Vec<ParsedRelayTag> {
    tags.iter()
        .cloned()
        .map(|fields| parse_relay_tag(kind, fields))
        .collect()
}

/// Synthesize canonical kind-10050 `"relay"` tags from a list of inbox URLs.
pub(crate) fn tags_from_inbox_relays(relays: &[String]) -> Vec<Vec<String>> {
    let mut seen = HashSet::new();
    let mut tags = Vec::new();
    for relay in relays {
        let trimmed = relay.trim();
        if trimmed.is_empty() {
            continue;
        }
        let key = canonical_relay(trimmed);
        if seen.insert(key.clone()) {
            tags.push(vec!["relay".into(), key]);
        }
    }
    tags
}

/// Synthesize canonical kind-10002 `"r"` tags from separate read and write
/// relay lists, collapsing endpoints present in both into unmarked `"r"` tags.
pub(crate) fn tags_from_nip65_relays(
    read_relays: &[String],
    write_relays: &[String],
) -> Vec<Vec<String>> {
    let mut roles: HashMap<String, (bool, bool)> = HashMap::new();
    let mut order = Vec::new();
    for (relays, is_read) in [(read_relays, true), (write_relays, false)] {
        for relay in relays {
            let trimmed = relay.trim();
            if trimmed.is_empty() {
                continue;
            }
            let key = canonical_relay(trimmed);
            let entry = roles.entry(key.clone()).or_insert_with(|| {
                order.push(key);
                (false, false)
            });
            if is_read {
                entry.0 = true;
            } else {
                entry.1 = true;
            }
        }
    }
    order
        .into_iter()
        .filter_map(|key| {
            let (read, write) = roles.get(&key).copied()?;
            let capability = match (read, write) {
                (true, true) => RelayCapability::ReadAndWrite,
                (true, false) => RelayCapability::Read,
                (false, true) => RelayCapability::Write,
                (false, false) => return None,
            };
            Some(RelayListKind::Nip65.make_tag(key, capability))
        })
        .collect()
}

/// Lossless before/after diff over parsed Nostr relay-list tags.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct LosslessTagDiff<R> {
    pub(crate) before_tags: Vec<ParsedRelayTag>,
    pub(crate) after_tags: Vec<ParsedRelayTag>,
    pub(crate) changes: Vec<RelayTagChange<R>>,
    pub(crate) removed_count: usize,
    pub(crate) added_count: usize,
}

impl<R> LosslessTagDiff<R> {
    /// Build a no-op diff that retains every tag verbatim in original order.
    pub(crate) fn retain_all(before_tags: Vec<ParsedRelayTag>) -> Self {
        let changes = before_tags
            .iter()
            .enumerate()
            .map(|(index, tag)| RelayTagChange {
                disposition: RelayTagDisposition::Retained,
                before_index: Some(index),
                after_index: Some(index),
                tag: tag.clone(),
                restores: RelayCapability::None,
                removal_reason: None,
            })
            .collect();
        Self {
            after_tags: before_tags.clone(),
            before_tags,
            changes,
            removed_count: 0,
            added_count: 0,
        }
    }

    /// Raw resulting tag vectors in order.
    pub(crate) fn resulting_tags(&self) -> Vec<Vec<String>> {
        self.after_tags
            .iter()
            .map(|tag| tag.fields.clone())
            .collect()
    }

    /// Unknown / non-relay tags preserved verbatim from `before_tags`, in order.
    #[cfg(test)]
    pub(crate) fn preserved_unknown_tags(&self) -> Vec<Vec<String>> {
        self.after_tags
            .iter()
            .filter(|tag| tag.role == RelayTagRole::Other)
            .map(|tag| tag.fields.clone())
            .collect()
    }

    /// Deduplicated canonical relay endpoints present in `after_tags`, in order.
    pub(crate) fn canonical_endpoints(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut endpoints = Vec::new();
        for tag in &self.after_tags {
            let Some(key) = tag.canonical_endpoint() else {
                continue;
            };
            if seen.insert(key.clone()) {
                endpoints.push(key);
            }
        }
        endpoints
    }

    /// Extract deduplicated `(read_relays, write_relays)` from `after_tags`,
    /// preserving original tag endpoint spellings and skipping endpoints for
    /// which `skip_endpoint` returns `true` (for example invalid URLs retained
    /// during onboarding).
    pub(crate) fn extract_read_write_relays(
        &self,
        skip_endpoint: impl Fn(&str) -> bool,
    ) -> (Vec<String>, Vec<String>) {
        let mut read_relays = Vec::new();
        let mut write_relays = Vec::new();
        for tag in &self.after_tags {
            let Some(endpoint) = tag.endpoint.as_deref() else {
                continue;
            };
            if skip_endpoint(endpoint) {
                continue;
            }
            match tag.role {
                RelayTagRole::Unmarked => {
                    push_unique(&mut read_relays, endpoint);
                    push_unique(&mut write_relays, endpoint);
                }
                RelayTagRole::Read | RelayTagRole::Inbox => {
                    push_unique(&mut read_relays, endpoint);
                }
                RelayTagRole::Write => push_unique(&mut write_relays, endpoint),
                RelayTagRole::Other => {}
            }
        }
        (read_relays, write_relays)
    }
}

/// Step-by-step builder for a [`LosslessTagDiff`].
///
/// The removal pass runs once at construction ([`Self::with_removals`]), which
/// guarantees by construction that [`RelayTagRole::Other`] tags are never
/// removed, always stay in their original relative order, and cannot be
/// dropped or duplicated by out-of-order builder calls.
pub(crate) struct TagDiffBuilder<R> {
    kind: RelayListKind,
    before_tags: Vec<ParsedRelayTag>,
    after_tags: Vec<ParsedRelayTag>,
    changes: Vec<RelayTagChange<R>>,
    removed_count: usize,
    added_count: usize,
}

impl<R> TagDiffBuilder<R> {
    /// Construct a builder by running the lossless removal pass over
    /// `before_tags` in original order.
    ///
    /// Tags with [`RelayTagRole::Other`] bypass `decide` and are always
    /// retained verbatim. When `decide` returns `Some(reason)`, the tag is
    /// recorded as removed; otherwise it is retained verbatim.
    pub(crate) fn with_removals(
        kind: RelayListKind,
        before_tags: Vec<ParsedRelayTag>,
        mut decide: impl FnMut(&ParsedRelayTag) -> Option<R>,
    ) -> Self {
        let capacity = before_tags.len() + 2;
        let mut after_tags = Vec::with_capacity(capacity);
        let mut changes = Vec::with_capacity(capacity);
        let mut removed_count = 0;

        for (index, tag) in before_tags.iter().enumerate() {
            if tag.role != RelayTagRole::Other
                && let Some(reason) = decide(tag)
            {
                changes.push(RelayTagChange {
                    disposition: RelayTagDisposition::Removed,
                    before_index: Some(index),
                    after_index: None,
                    tag: tag.clone(),
                    restores: RelayCapability::None,
                    removal_reason: Some(reason),
                });
                removed_count += 1;
                continue;
            }
            changes.push(RelayTagChange {
                disposition: RelayTagDisposition::Retained,
                before_index: Some(index),
                after_index: Some(after_tags.len()),
                tag: tag.clone(),
                restores: RelayCapability::None,
                removal_reason: None,
            });
            after_tags.push(tag.clone());
        }

        Self {
            kind,
            before_tags,
            after_tags,
            changes,
            removed_count,
            added_count: 0,
        }
    }

    /// Append a new tag with its restored capability.
    pub(crate) fn push_added_tag(&mut self, fields: Vec<String>, restores: RelayCapability) {
        let tag = parse_relay_tag(self.kind, fields);
        self.changes.push(RelayTagChange {
            disposition: RelayTagDisposition::Added,
            before_index: None,
            after_index: Some(self.after_tags.len()),
            tag: tag.clone(),
            restores,
            removal_reason: None,
        });
        self.after_tags.push(tag);
        self.added_count += 1;
    }

    pub(crate) fn finish(self) -> LosslessTagDiff<R> {
        LosslessTagDiff {
            before_tags: self.before_tags,
            after_tags: self.after_tags,
            changes: self.changes,
            removed_count: self.removed_count,
            added_count: self.added_count,
        }
    }

    /// Discard in-progress edits and return a no-op retain-all diff over the
    /// original `before_tags`.
    pub(crate) fn into_retain_all(self) -> LosslessTagDiff<R> {
        LosslessTagDiff::retain_all(self.before_tags)
    }
}

fn push_unique(values: &mut Vec<String>, value: &str) {
    if !values.iter().any(|existing| existing == value) {
        values.push(value.to_owned());
    }
}

// ---------------------------------------------------------------------------
// Post-onboarding consent-gated repair planner (#4637 Milestone 5)
// ---------------------------------------------------------------------------

/// Which account-owned relay list(s) a repair proposal evaluates and modifies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RelayRepairScope {
    /// Evaluate and propose repairs for both Inbox (kind 10050) and NIP-65
    /// (kind 10002) relay lists.
    All,
    /// Evaluate and propose repairs for the Inbox (kind 10050) list only.
    InboxOnly,
    /// Evaluate and propose repairs for the NIP-65 (kind 10002) list only.
    Nip65Only,
}

/// Whether a computed relay repair proposal can be applied automatically.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RelayRepairMode {
    /// Safe concrete edits are ready for explicit user confirmation via
    /// `apply_relay_repair`.
    Applicable,
    /// Evaluated lists in scope need no automatic changes.
    NoChanges,
    /// Malformed/truncated tags or insufficient repair-eligible defaults
    /// prevent safe automatic repair; direct the user to edit relays manually.
    ManualReview,
}

/// Whether a lossless tag diff entry retains, removes, or adds a tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RelayRepairTagDisposition {
    Retained,
    Removed,
    Added,
}

impl From<RelayTagDisposition> for RelayRepairTagDisposition {
    fn from(value: RelayTagDisposition) -> Self {
        match value {
            RelayTagDisposition::Retained => Self::Retained,
            RelayTagDisposition::Removed => Self::Removed,
            RelayTagDisposition::Added => Self::Added,
        }
    }
}

/// Per-relay diagnosis / repair reason, ordered from highest to lowest removal
/// priority, followed by additive redundancy restoration.
///
/// Strict removal priority tiers:
/// 1. Policy-refused (`Retired`, `Invalid`, `Unsafe`)
/// 2. Check-confirmed `Failing` (inbox only)
/// 3. `PersistentlyUnreachable` (>= 12h, >= 2 corroborated checks)
/// 4. `EventLimitTooSmall` (< 128 KiB on inbox; < 64 KiB on NIP-65, framing-adjusted)
/// 5. `RestrictsSenders` (NIP-11 `auth_required` / `payment_required` / `restricted_writes`)
/// 6. `RequiresHighPow` (> 22 bits)
/// 7. `ExcessCount`
/// 8. `RestoresMinimumRedundancy` (added deployment default)
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RelayRepairReason {
    Retired,
    Invalid,
    Unsafe,
    Failing,
    PersistentlyUnreachable,
    EventLimitTooSmall,
    RestrictsSenders,
    RequiresHighPow,
    ExcessCount,
    RestoresMinimumRedundancy,
}

impl RelayRepairReason {
    /// Strict priority tier (1 = highest removal urgency, 7 = excess trim, 8 = additive backfill).
    #[cfg(test)]
    pub(crate) fn priority_tier(self) -> u8 {
        match self {
            Self::Retired | Self::Invalid | Self::Unsafe => 1,
            Self::Failing => 2,
            Self::PersistentlyUnreachable => 3,
            Self::EventLimitTooSmall => 4,
            Self::RestrictsSenders => 5,
            Self::RequiresHighPow => 6,
            Self::ExcessCount => 7,
            Self::RestoresMinimumRedundancy => 8,
        }
    }

    /// Whether MDK's dial policy refuses this relay unconditionally.
    pub(crate) fn is_policy_refused(self) -> bool {
        matches!(self, Self::Retired | Self::Invalid | Self::Unsafe)
    }

    /// Whether this reason is a per-relay health/policy fault (tiers 1..=6),
    /// as opposed to a list-level count trim (`ExcessCount`) or additive backfill.
    pub(crate) fn is_health_fault(self) -> bool {
        !matches!(self, Self::ExcessCount | Self::RestoresMinimumRedundancy)
    }
}

/// One exact tag entry in a per-list lossless repair diff.
#[derive(Clone, PartialEq, Eq)]
pub struct RelayRepairTagChange {
    pub disposition: RelayRepairTagDisposition,
    /// Canonical relay URL when this tag declares a relay route; `None` for
    /// preserved unknown / non-relay tags.
    pub url: Option<String>,
    /// Raw Nostr tag fields in exact event order, preserved losslessly.
    pub raw_fields: Vec<String>,
    /// Relay roles declared by this tag (ordered Inbox, Write, Read; empty for
    /// preserved unknown tags).
    pub roles: Vec<RelayRole>,
    /// Why this tag is removed or added; `None` for retained tags.
    pub reason: Option<RelayRepairReason>,
}

impl fmt::Debug for RelayRepairTagChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayRepairTagChange")
            .field("disposition", &self.disposition)
            .field("has_url", &self.url.is_some())
            .field("raw_field_count", &self.raw_fields.len())
            .field("roles", &self.roles)
            .field("reason", &self.reason)
            .finish()
    }
}

/// One deduplicated relay entry in a repair proposal's summary lists
/// (`adding`, `removing`, `retaining`) for direct host confirmation-sheet rendering.
#[derive(Clone, PartialEq, Eq)]
pub struct RelayRepairEntry {
    /// Canonical relay URL (or trimmed raw endpoint if unparseable).
    pub url: String,
    /// Relay roles affected by this entry (ordered Inbox, Write, Read).
    pub roles: Vec<RelayRole>,
    /// Why this relay is removed or added; `None` for retained entries.
    pub reason: Option<RelayRepairReason>,
}

impl fmt::Debug for RelayRepairEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayRepairEntry")
            .field("url", &"<redacted>")
            .field("roles", &self.roles)
            .field("reason", &self.reason)
            .finish()
    }
}

/// Consent-gated relay-list repair proposal computed purely from local cached
/// relay lists, dial policy, persisted health checks, and deployment defaults.
#[derive(Clone, PartialEq, Eq)]
pub struct RelayRepairProposal {
    pub scope: RelayRepairScope,
    pub mode: RelayRepairMode,
    /// Deterministic SHA-256 hex digest over scope, mode, staleness guards, and
    /// exact resulting tag lists and content.
    pub proposal_id: String,
    /// Cached kind-10050 event id when inbox is in scope and known.
    pub base_inbox_event_id: Option<String>,
    /// Cached kind-10002 event id when NIP-65 is in scope and known.
    pub base_nip65_event_id: Option<String>,
    /// Cached kind-10050 `created_at` when inbox is in scope and known.
    pub base_inbox_created_at: Option<u64>,
    /// Cached kind-10002 `created_at` when NIP-65 is in scope and known.
    pub base_nip65_created_at: Option<u64>,
    /// Per-tag lossless diff for kind 10050 (empty when out of scope or unknown).
    pub inbox_changes: Vec<RelayRepairTagChange>,
    /// Per-tag lossless diff for kind 10002 (empty when out of scope or unknown).
    pub nip65_changes: Vec<RelayRepairTagChange>,
    /// Direct summary of relays being added.
    pub adding: Vec<RelayRepairEntry>,
    /// Direct summary of relays being removed, ranked worst-first.
    pub removing: Vec<RelayRepairEntry>,
    /// Direct summary of relays being retained.
    pub retaining: Vec<RelayRepairEntry>,
}

impl fmt::Debug for RelayRepairProposal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayRepairProposal")
            .field("scope", &self.scope)
            .field("mode", &self.mode)
            .field("proposal_id", &self.proposal_id)
            .field(
                "has_base_inbox_event_id",
                &self.base_inbox_event_id.is_some(),
            )
            .field(
                "has_base_nip65_event_id",
                &self.base_nip65_event_id.is_some(),
            )
            .field("base_inbox_created_at", &self.base_inbox_created_at)
            .field("base_nip65_created_at", &self.base_nip65_created_at)
            .field("inbox_change_count", &self.inbox_changes.len())
            .field("nip65_change_count", &self.nip65_changes.len())
            .field("adding_count", &self.adding.len())
            .field("removing_count", &self.removing.len())
            .field("retaining_count", &self.retaining.len())
            .finish()
    }
}

/// Outcome of `apply_relay_repair`, reporting per-list publication truth and
/// updated account relay health without claiming unconfirmed work.
#[derive(Clone, PartialEq, Eq)]
pub struct RelayRepairApplyOutcome {
    /// Whether a kind-10050 inbox relay list event was acknowledged by at least
    /// one relay and committed to the local directory cache.
    pub inbox_published: bool,
    /// Whether a kind-10002 NIP-65 relay list event was acknowledged by at least
    /// one relay and committed to the local directory cache.
    pub nip65_published: bool,
    /// Signed kind-10050 event id when `inbox_published` is true.
    pub inbox_event_id: Option<String>,
    /// Signed kind-10002 event id when `nip65_published` is true.
    pub nip65_event_id: Option<String>,
    /// Privacy-safe error code if the inbox publish failed while the sibling
    /// NIP-65 publish succeeded.
    pub inbox_error: Option<String>,
    /// Privacy-safe error code if the NIP-65 publish failed while the sibling
    /// inbox publish succeeded.
    pub nip65_error: Option<String>,
    /// Updated account relay health after applying the confirmed edit(s).
    pub health: AccountRelayHealth,
}

impl fmt::Debug for RelayRepairApplyOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayRepairApplyOutcome")
            .field("inbox_published", &self.inbox_published)
            .field("nip65_published", &self.nip65_published)
            .field("has_inbox_event_id", &self.inbox_event_id.is_some())
            .field("has_nip65_event_id", &self.nip65_event_id.is_some())
            .field("inbox_error", &self.inbox_error)
            .field("nip65_error", &self.nip65_error)
            .field("health", &self.health)
            .finish()
    }
}

/// Target count bounds for post-onboarding repair planning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RelayRepairBounds {
    /// Minimum usable relays to preserve or backfill using deployment defaults.
    pub(crate) min_healthy: usize,
    /// Target maximum relays after trimming excess healthy entries.
    pub(crate) target_max: usize,
    /// Hard ceiling matching MDK's check/fanout truncation limit (16).
    pub(crate) hard_cap: usize,
}

impl RelayRepairBounds {
    pub(crate) fn inbox_default() -> Self {
        Self {
            min_healthy: DEFAULT_INBOX_MIN_HEALTHY,
            target_max: DEFAULT_INBOX_TARGET_MAX,
            hard_cap: HARD_RELAY_CAP,
        }
    }

    pub(crate) fn nip65_default() -> Self {
        Self {
            min_healthy: DEFAULT_NIP65_MIN_HEALTHY,
            target_max: DEFAULT_NIP65_TARGET_MAX,
            hard_cap: HARD_RELAY_CAP,
        }
    }

    pub(crate) fn for_kind(kind: RelayListKind) -> Self {
        match kind {
            RelayListKind::Inbox => Self::inbox_default(),
            RelayListKind::Nip65 => Self::nip65_default(),
        }
    }

    pub(crate) fn effective_max(self) -> usize {
        self.target_max.min(self.hard_cap).min(HARD_RELAY_CAP)
    }

    pub(crate) fn effective_min(self) -> usize {
        self.min_healthy.min(self.effective_max())
    }
}

/// Inputs to the pure post-onboarding relay-list repair planner.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RelayRepairInput {
    pub(crate) list_kind: RelayListKind,
    /// Raw signed/cached event tags, preserving unknown tags and exact order.
    pub(crate) tags: Vec<Vec<String>>,
    /// Per-relay diagnosed fault reasons (endpoint keys are canonicalized during
    /// planning; multiple faults on the same relay resolve to the highest-priority
    /// reason).
    pub(crate) diagnoses: BTreeMap<String, Vec<RelayRepairReason>>,
    /// Optional intra-tier tie-breaker score per canonical endpoint (lower sorts
    /// first for removal: e.g. PaymentRequired < Restricted < AuthenticationRequired,
    /// or `unhealthy_since_unix` ascending for longest outage first).
    pub(crate) fault_tiebreakers: BTreeMap<String, u64>,
    /// Optional set of canonical endpoints confirmed `Healthy` by a check (used
    /// during excess-count trimming so `Suspected`/`Unchecked` relays trim before
    /// confirmed `Healthy` ones).
    pub(crate) confirmed_healthy: BTreeSet<String>,
    /// Optional effective event limit in bytes for relays with limited headroom
    /// (`128 KiB <= effective_max_event_bytes < 512 KiB`), trimmed first during
    /// excess-count trimming (smallest limit first).
    pub(crate) limited_headroom_bytes: BTreeMap<String, u64>,
    /// Optional NIP-13 PoW difficulty for relays with moderate PoW (`16..=22`
    /// bits), trimmed next during excess-count trimming (highest difficulty first).
    pub(crate) moderate_pow_bits: BTreeMap<String, u8>,
    /// Count floor, target maximum, and hard cap.
    pub(crate) bounds: RelayRepairBounds,
    /// Deployment default relays (already dial-policy-safe), in preference order.
    pub(crate) default_relays: Vec<String>,
}

impl RelayRepairInput {
    pub(crate) fn from_signed_tags(
        list_kind: RelayListKind,
        tags: Vec<Vec<String>>,
        default_relays: Vec<String>,
    ) -> Self {
        Self {
            list_kind,
            tags,
            diagnoses: BTreeMap::new(),
            fault_tiebreakers: BTreeMap::new(),
            confirmed_healthy: BTreeSet::new(),
            limited_headroom_bytes: BTreeMap::new(),
            moderate_pow_bits: BTreeMap::new(),
            bounds: RelayRepairBounds::for_kind(list_kind),
            default_relays,
        }
    }

    #[cfg(test)]
    pub(crate) fn from_inbox_relays(relays: &[String], default_relays: Vec<String>) -> Self {
        Self::from_signed_tags(
            RelayListKind::Inbox,
            tags_from_inbox_relays(relays),
            default_relays,
        )
    }

    #[cfg(test)]
    pub(crate) fn from_nip65_relays(
        read_relays: &[String],
        write_relays: &[String],
        default_relays: Vec<String>,
    ) -> Self {
        Self::from_signed_tags(
            RelayListKind::Nip65,
            tags_from_nip65_relays(read_relays, write_relays),
            default_relays,
        )
    }

    #[cfg(test)]
    pub(crate) fn with_bounds(mut self, bounds: RelayRepairBounds) -> Self {
        self.bounds = bounds;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_diagnosis(
        mut self,
        endpoint: impl Into<String>,
        reason: RelayRepairReason,
    ) -> Self {
        self.diagnoses
            .entry(endpoint.into())
            .or_default()
            .push(reason);
        self
    }
}

impl fmt::Debug for RelayRepairInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayRepairInput")
            .field("list_kind", &self.list_kind)
            .field("tag_count", &self.tags.len())
            .field("diagnosis_count", &self.diagnoses.len())
            .field("bounds", &self.bounds)
            .field("default_relay_count", &self.default_relays.len())
            .finish()
    }
}

/// One relay nominated for removal, paired with its winning fault reason.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RelayRemoval {
    pub(crate) endpoint: String,
    pub(crate) reason: RelayRepairReason,
    /// Worst-first intra-tier tie-breaker from `EndpointSummary::fault_tiebreak`
    /// so cross-list summary aggregation preserves capability ordering.
    pub(crate) fault_tiebreak: u64,
}

impl fmt::Debug for RelayRemoval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayRemoval")
            .field("endpoint", &"<redacted>")
            .field("reason", &self.reason)
            .finish()
    }
}

/// One deployment default tag proposed for addition in the same atomic edit.
///
/// On NIP-65 lists, restoring a single missing marker (`Read` or `Write`) may
/// target an already-retained default endpoint so the missing role is covered
/// without adding a duplicate relay endpoint or discarding the original tag.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RelayAddition {
    pub(crate) endpoint: String,
    pub(crate) capability: RelayCapability,
}

impl fmt::Debug for RelayAddition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayAddition")
            .field("endpoint", &"<redacted>")
            .field("capability", &self.capability)
            .finish()
    }
}

/// Pure, inspectable single-list repair plan returned by [`plan_relay_repair`].
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ListRepairPlan {
    pub(crate) list_kind: RelayListKind,
    /// Relays selected for removal, sorted in strict priority order (worst first).
    pub(crate) relays_to_remove: Vec<RelayRemoval>,
    /// Deployment default relays proposed for addition in the same atomic update.
    pub(crate) relays_to_add: Vec<RelayAddition>,
    /// Full lossless resulting tag list in order.
    pub(crate) resulting_tags: Vec<Vec<String>>,
    /// Deduplicated canonical relay endpoints present in `resulting_tags`.
    pub(crate) resulting_endpoints: Vec<String>,
    /// Unknown / non-relay tags preserved verbatim from the input, in order.
    #[cfg(test)]
    pub(crate) preserved_unknown_tags: Vec<Vec<String>>,
    /// Per-tag lossless diff entries (`Retained`, `Removed`, `Added`).
    pub(crate) tag_changes: Vec<RelayTagChange<RelayRepairReason>>,
}

impl ListRepairPlan {
    pub(crate) fn has_changes(&self) -> bool {
        !self.relays_to_remove.is_empty() || !self.relays_to_add.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn is_no_op(&self) -> bool {
        !self.has_changes()
    }
}

impl fmt::Debug for ListRepairPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListRepairPlan")
            .field("list_kind", &self.list_kind)
            .field("relays_to_remove", &self.relays_to_remove)
            .field("relays_to_add", &self.relays_to_add)
            .field("resulting_tag_count", &self.resulting_tags.len())
            .field("resulting_endpoint_count", &self.resulting_endpoints.len())
            .field("tag_change_count", &self.tag_changes.len())
            .finish()
    }
}

#[derive(Clone)]
struct EndpointSummary {
    canonical_url: String,
    first_index: usize,
    has_read: bool,
    has_write: bool,
    health_fault: Option<RelayRepairReason>,
    fault_tiebreak: u64,
    confirmed_healthy: bool,
    limited_headroom_bytes: Option<u64>,
    moderate_pow_bits: Option<u8>,
    flagged_excess: bool,
    is_default: bool,
}

/// Plan a pure, lossless, consent-gated repair proposal for an account's
/// inbox (kind 10050) or NIP-65 (kind 10002) relay list.
///
/// - Ranks removal candidates in strict priority order:
///   1. Policy-refused (`Retired`, `Invalid`, `Unsafe`)
///   2. `Failing`
///   3. `PersistentlyUnreachable` (>= 12h)
///   4. `EventLimitTooSmall` (< 128 KiB on inbox; < 64 KiB on NIP-65, framing-adjusted)
///   5. `RestrictsSenders`
///   6. `RequiresHighPow`
///   7. `ExcessCount` (`Suspected`/`Unchecked` before confirmed `Healthy`,
///      breaking ties by reverse lexicographical canonical URL)
/// - Enforces the configured minimum healthy floor (default >= 2 for inbox) by
///   proposing deployment default additions in the same atomic proposal.
/// - Never proposes an empty resulting list from a non-empty input: when no
///   healthy relays or replacement defaults exist, spares the least-severe
///   non-policy-refused relay (or returns a no-op if every entry is
///   policy-refused).
/// - Preserves unknown/foreign tags and original tag order losslessly.
pub(crate) fn plan_relay_repair(input: &RelayRepairInput) -> ListRepairPlan {
    let before_tags = parse_relay_tags(input.list_kind, &input.tags);
    let effective_max = input.bounds.effective_max();
    if effective_max == 0 {
        return proposal_from_diff(
            input.list_kind,
            Vec::new(),
            Vec::new(),
            LosslessTagDiff::retain_all(before_tags),
        );
    }
    let effective_min = input.bounds.effective_min();

    // Canonicalize diagnoses, merging multiple entries that spell the same relay.
    let mut normalized_faults: BTreeMap<String, RelayRepairReason> = BTreeMap::new();
    let mut flagged_excess: BTreeSet<String> = BTreeSet::new();
    for (endpoint, reasons) in &input.diagnoses {
        let trimmed = endpoint.trim();
        if trimmed.is_empty() {
            continue;
        }
        let key = canonical_relay(trimmed);
        for &reason in reasons {
            if reason.is_health_fault() {
                normalized_faults
                    .entry(key.clone())
                    .and_modify(|existing| {
                        if reason < *existing {
                            *existing = reason;
                        }
                    })
                    .or_insert(reason);
            } else {
                flagged_excess.insert(key.clone());
            }
        }
    }

    // Filter deployment defaults: deduplicated, non-empty, and not themselves
    // diagnosed with a tier 1..=6 health fault.
    let mut clean_defaults: Vec<String> = Vec::new();
    let mut default_set: HashSet<String> = HashSet::new();
    for relay in &input.default_relays {
        let trimmed = relay.trim();
        if trimmed.is_empty() {
            continue;
        }
        let key = canonical_relay(trimmed);
        if normalized_faults.contains_key(&key) {
            continue;
        }
        if default_set.insert(key.clone()) {
            clean_defaults.push(key);
        }
    }

    // Summarize unique canonical endpoints in original tag order.
    let mut summaries: BTreeMap<String, EndpointSummary> = BTreeMap::new();
    for (index, tag) in before_tags.iter().enumerate() {
        let Some(key) = tag.canonical_endpoint() else {
            continue;
        };
        let (read, write, _inbox) = tag.role.declared_roles();
        let entry = summaries
            .entry(key.clone())
            .or_insert_with(|| EndpointSummary {
                health_fault: normalized_faults.get(&key).copied(),
                fault_tiebreak: input
                    .fault_tiebreakers
                    .get(&key)
                    .copied()
                    .unwrap_or(u64::MAX),
                confirmed_healthy: input.confirmed_healthy.contains(&key),
                limited_headroom_bytes: input.limited_headroom_bytes.get(&key).copied(),
                moderate_pow_bits: input.moderate_pow_bits.get(&key).copied(),
                flagged_excess: flagged_excess.contains(&key),
                is_default: default_set.contains(&key),
                canonical_url: key,
                first_index: index,
                has_read: false,
                has_write: false,
            });
        entry.has_read |= read;
        entry.has_write |= write;
    }

    let healthy_keys: HashSet<String> = summaries
        .values()
        .filter(|entry| entry.health_fault.is_none())
        .map(|entry| entry.canonical_url.clone())
        .collect();
    let available_defaults = clean_defaults
        .iter()
        .filter(|endpoint| !healthy_keys.contains(*endpoint))
        .count();

    // 1. Rank and select faulty (tiers 1..=6) removals.
    let mut faulty: Vec<&EndpointSummary> = summaries
        .values()
        .filter(|entry| entry.health_fault.is_some())
        .collect();
    faulty.sort_by(|left, right| {
        let left_reason = left.health_fault.expect("faulty entry has health fault");
        let right_reason = right.health_fault.expect("faulty entry has health fault");
        removal_rank(left, left_reason).cmp(&removal_rank(right, right_reason))
    });

    let mut spared_urls: HashSet<&str> = HashSet::new();
    let mut allow_fault_removals = true;
    if healthy_keys.is_empty() && available_defaults == 0 && !faulty.is_empty() {
        // Zero healthy relays and zero replacement defaults: never empty the
        // list. Spare the single least-severe non-policy-refused relay; if
        // every relay is policy-refused, emit a no-op rather than an empty list.
        if let Some(spared) = faulty
            .iter()
            .rev()
            .find(|entry| !entry.health_fault.unwrap().is_policy_refused())
        {
            spared_urls.insert(spared.canonical_url.as_str());
        } else {
            allow_fault_removals = false;
        }
    }

    // For NIP-65, fault removal must not drop the last usable read or write
    // route when no clean deployment default can restore that role.
    if allow_fault_removals && input.list_kind == RelayListKind::Nip65 && !faulty.is_empty() {
        let has_retained_default = clean_defaults
            .iter()
            .any(|default_url| healthy_keys.contains(default_url));
        let can_restore_role = has_retained_default
            || (available_defaults >= 1 && (healthy_keys.is_empty() || effective_max >= 2));

        if !can_restore_role {
            let has_read_source = summaries.values().any(|entry| {
                entry.has_read
                    && (entry.health_fault.is_none()
                        || spared_urls.contains(entry.canonical_url.as_str()))
            });
            if !has_read_source
                && let Some(spared) = faulty.iter().rev().find(|entry| {
                    entry.has_read && !entry.health_fault.unwrap().is_policy_refused()
                })
            {
                spared_urls.insert(spared.canonical_url.as_str());
            }

            let has_write_source = summaries.values().any(|entry| {
                entry.has_write
                    && (entry.health_fault.is_none()
                        || spared_urls.contains(entry.canonical_url.as_str()))
            });
            if !has_write_source
                && let Some(spared) = faulty.iter().rev().find(|entry| {
                    entry.has_write && !entry.health_fault.unwrap().is_policy_refused()
                })
            {
                spared_urls.insert(spared.canonical_url.as_str());
            }
        }
    }

    let mut selected_removals: HashMap<String, RelayRepairReason> = HashMap::new();
    if allow_fault_removals {
        for entry in &faulty {
            if !spared_urls.contains(entry.canonical_url.as_str()) {
                selected_removals.insert(
                    entry.canonical_url.clone(),
                    entry.health_fault.expect("faulty entry has health fault"),
                );
            }
        }
    }

    // 2. Trim excess healthy relays (tier 7: ExcessCount) down to effective_max.
    let mut retained: Vec<&EndpointSummary> = summaries
        .values()
        .filter(|entry| !selected_removals.contains_key(&entry.canonical_url))
        .collect();
    let mut retained_count = retained.len();
    let mut read_count = retained.iter().filter(|entry| entry.has_read).count();
    let mut write_count = retained.iter().filter(|entry| entry.has_write).count();

    if retained_count > effective_max {
        let mut excess_candidates: Vec<&EndpointSummary> = retained
            .iter()
            .copied()
            .filter(|entry| entry.health_fault.is_none())
            .collect();
        excess_candidates
            .sort_by(|left, right| excess_trim_rank(left).cmp(&excess_trim_rank(right)));

        for candidate in excess_candidates {
            if retained_count <= effective_max {
                break;
            }
            if input.list_kind == RelayListKind::Nip65
                && ((candidate.has_read && read_count <= 1)
                    || (candidate.has_write && write_count <= 1))
            {
                continue;
            }
            selected_removals.insert(
                candidate.canonical_url.clone(),
                RelayRepairReason::ExcessCount,
            );
            retained_count -= 1;
            if candidate.has_read {
                read_count = read_count.saturating_sub(1);
            }
            if candidate.has_write {
                write_count = write_count.saturating_sub(1);
            }
        }
        retained.retain(|entry| !selected_removals.contains_key(&entry.canonical_url));
    }

    // 3. Enforce floor & role coverage by adding deployment defaults atomically.
    // Never leave a previously non-empty list empty, even when a caller passes
    // `min_healthy: 0`.
    let backfill_floor = if summaries.is_empty() {
        effective_min
    } else {
        effective_min.max(1)
    };
    let mut retained_keys: HashSet<String> = retained
        .iter()
        .map(|entry| entry.canonical_url.clone())
        .collect();
    let mut has_read = retained.iter().any(|entry| entry.has_read);
    let mut has_write = retained.iter().any(|entry| entry.has_write);
    let mut relays_to_add: Vec<RelayAddition> = Vec::new();

    match input.list_kind {
        RelayListKind::Inbox => {
            for default_url in &clean_defaults {
                if retained_count >= backfill_floor {
                    break;
                }
                if retained_keys.insert(default_url.clone()) {
                    relays_to_add.push(RelayAddition {
                        endpoint: default_url.clone(),
                        capability: RelayCapability::Inbox,
                    });
                    retained_count += 1;
                }
            }
        }
        RelayListKind::Nip65 => {
            // First satisfy minimum healthy relay count using unmarked (read+write) defaults.
            for default_url in &clean_defaults {
                if retained_count >= backfill_floor {
                    break;
                }
                if retained_keys.insert(default_url.clone()) {
                    relays_to_add.push(RelayAddition {
                        endpoint: default_url.clone(),
                        capability: RelayCapability::ReadAndWrite,
                    });
                    retained_count += 1;
                    has_read = true;
                    has_write = true;
                }
            }
            // Ensure both read and write are covered when defaults exist and the
            // list is non-empty (or the caller asked for a non-zero floor).
            if (!summaries.is_empty() || effective_min > 0) && (!has_read || !has_write) {
                let needed_capability = match (has_read, has_write) {
                    (false, false) => RelayCapability::ReadAndWrite,
                    (false, true) => RelayCapability::Read,
                    (true, false) => RelayCapability::Write,
                    (true, true) => unreachable!(),
                };
                // Prefer upgrading an already-retained default when only one
                // marker is missing so we don't increase endpoint count.
                let reusable_default = (needed_capability != RelayCapability::ReadAndWrite)
                    .then(|| {
                        clean_defaults
                            .iter()
                            .find(|default_url| retained_keys.contains(*default_url))
                            .cloned()
                    })
                    .flatten();

                if let Some(default_url) = reusable_default {
                    relays_to_add.push(RelayAddition {
                        endpoint: default_url,
                        capability: needed_capability,
                    });
                } else if let Some(default_url) = clean_defaults
                    .iter()
                    .find(|default_url| !retained_keys.contains(*default_url))
                    .cloned()
                {
                    // If already at effective_max, trim one redundant healthy
                    // relay so adding the missing-role default stays bounded.
                    if retained_count >= effective_max && effective_max >= 2 {
                        let mut trim_pool: Vec<&EndpointSummary> = retained
                            .iter()
                            .copied()
                            .filter(|entry| entry.health_fault.is_none())
                            .filter(|entry| {
                                !(entry.has_read && read_count <= 1)
                                    && !(entry.has_write && write_count <= 1)
                            })
                            .collect();
                        trim_pool.sort_by(|left, right| {
                            excess_trim_rank(left).cmp(&excess_trim_rank(right))
                        });
                        if let Some(victim) = trim_pool.first() {
                            selected_removals.insert(
                                victim.canonical_url.clone(),
                                RelayRepairReason::ExcessCount,
                            );
                            retained_keys.remove(&victim.canonical_url);
                            retained_count -= 1;
                        }
                    }
                    if retained_count < effective_max {
                        retained_keys.insert(default_url.clone());
                        relays_to_add.push(RelayAddition {
                            endpoint: default_url,
                            capability: needed_capability,
                        });
                    }
                }
            }
        }
    }

    // 4. Produce deterministic, priority-ranked removal summary and lossless tag diff.
    let mut ranked_removals: Vec<(&EndpointSummary, RelayRepairReason)> = selected_removals
        .iter()
        .filter_map(|(url, &reason)| summaries.get(url).map(|entry| (entry, reason)))
        .collect();
    ranked_removals.sort_by(|(left, left_reason), (right, right_reason)| {
        removal_rank(left, *left_reason).cmp(&removal_rank(right, *right_reason))
    });
    let relays_to_remove: Vec<RelayRemoval> = ranked_removals
        .into_iter()
        .map(|(entry, reason)| RelayRemoval {
            endpoint: entry.canonical_url.clone(),
            reason,
            fault_tiebreak: entry.fault_tiebreak,
        })
        .collect();

    let mut builder = TagDiffBuilder::with_removals(input.list_kind, before_tags, |tag| {
        tag.canonical_endpoint()
            .and_then(|key| selected_removals.get(&key).copied())
    });
    for addition in &relays_to_add {
        builder.push_added_tag(
            input
                .list_kind
                .make_tag(addition.endpoint.clone(), addition.capability),
            addition.capability,
        );
    }
    let diff = builder.finish();

    proposal_from_diff(input.list_kind, relays_to_remove, relays_to_add, diff)
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct ExcessTrimRank<'a> {
    flagged_excess: Reverse<bool>,
    // Per account-relay-health.md §6:
    // 1. Relays with < 512 KiB headroom first (smallest limit first).
    no_limited_headroom: bool,
    limited_headroom_bytes: u64,
    // 2. Relays with moderate PoW (16..=22 bits) next (highest bits first).
    no_moderate_pow: bool,
    moderate_pow_bits: Reverse<u8>,
    // 3. Suspected/Unchecked before confirmed Healthy.
    confirmed_healthy: bool,
    // 4. Reverse lexicographical URL tie-breaking.
    reverse_url: Reverse<&'a str>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct RemovalRank<'a> {
    reason: RelayRepairReason,
    fault_tiebreak: u64,
    // Populated for `ExcessCount` so removal ordering shares `excess_trim_rank` exactly.
    excess_trim: Option<ExcessTrimRank<'a>>,
    // Non-defaults are removed before deployment defaults (tiers 1..=6).
    is_default: bool,
    // Later-declared relays are removed before earlier-declared relays (tiers 1..=6).
    first_index: Reverse<usize>,
    canonical_url: &'a str,
}

fn removal_rank(entry: &EndpointSummary, reason: RelayRepairReason) -> RemovalRank<'_> {
    let is_excess = reason == RelayRepairReason::ExcessCount;
    RemovalRank {
        reason,
        fault_tiebreak: entry.fault_tiebreak,
        excess_trim: is_excess.then(|| excess_trim_rank(entry)),
        is_default: !is_excess && entry.is_default,
        first_index: Reverse(if is_excess { 0 } else { entry.first_index }),
        canonical_url: entry.canonical_url.as_str(),
    }
}

fn excess_trim_rank(entry: &EndpointSummary) -> ExcessTrimRank<'_> {
    ExcessTrimRank {
        flagged_excess: Reverse(entry.flagged_excess),
        no_limited_headroom: entry.limited_headroom_bytes.is_none(),
        limited_headroom_bytes: entry.limited_headroom_bytes.unwrap_or(u64::MAX),
        no_moderate_pow: entry.moderate_pow_bits.is_none(),
        moderate_pow_bits: Reverse(entry.moderate_pow_bits.unwrap_or(0)),
        confirmed_healthy: entry.confirmed_healthy,
        reverse_url: Reverse(entry.canonical_url.as_str()),
    }
}

fn proposal_from_diff(
    list_kind: RelayListKind,
    relays_to_remove: Vec<RelayRemoval>,
    relays_to_add: Vec<RelayAddition>,
    diff: LosslessTagDiff<RelayRepairReason>,
) -> ListRepairPlan {
    let resulting_tags = diff.resulting_tags();
    let resulting_endpoints = diff.canonical_endpoints();
    #[cfg(test)]
    let preserved_unknown_tags = diff.preserved_unknown_tags();
    ListRepairPlan {
        list_kind,
        relays_to_remove,
        relays_to_add,
        resulting_tags,
        resulting_endpoints,
        #[cfg(test)]
        preserved_unknown_tags,
        tag_changes: diff.changes,
    }
}

/// Exact unsigned event payload planned for one modified relay list.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct PlannedListEvent {
    pub(crate) kind: u64,
    pub(crate) tags: Vec<Vec<String>>,
    pub(crate) content: String,
    pub(crate) resulting_endpoints: Vec<String>,
}

/// Complete local repair plan combining the host-facing [`RelayRepairProposal`]
/// with the exact unsigned tag/content payload(s) to sign on confirmation.
pub(crate) struct PlannedAccountRelayRepair {
    pub(crate) proposal: RelayRepairProposal,
    pub(crate) inbox_event: Option<PlannedListEvent>,
    pub(crate) nip65_event: Option<PlannedListEvent>,
}

enum SingleListOutcome {
    OutOfScope,
    Unknown,
    ManualReview {
        retained_changes: Vec<RelayRepairTagChange>,
    },
    Planned {
        plan: Box<ListRepairPlan>,
        content: String,
    },
}

fn list_is_known(state: &AccountRelayListState) -> bool {
    state.created_at > 0
        || !state.relays.is_empty()
        || !state.read_relays.is_empty()
        || !state.write_relays.is_empty()
        || state.event_id.is_some()
        || state.raw_tags.as_ref().is_some_and(|tags| !tags.is_empty())
        || state.raw_event_truncated
}

fn raw_tags_for_list(state: &AccountRelayListState) -> Option<Vec<Vec<String>>> {
    if state.raw_event_truncated {
        return None;
    }
    // Never synthesize tags from parsed URLs when raw event metadata is absent
    // (for example, pre-upgrade cache rows): doing so would silently discard
    // unknown tags, markers, and non-empty `content`. Require ManualReview
    // until a fresh event fetch populates `raw_tags`.
    let tags = state.raw_tags.as_ref()?;
    if tags
        .iter()
        .any(|fields| fields.is_empty() || Tag::parse(fields.clone()).is_err())
    {
        return None;
    }
    Some(tags.clone())
}

fn roles_for_tag(role: RelayTagRole) -> Vec<RelayRole> {
    match role {
        RelayTagRole::Inbox => vec![RelayRole::Inbox],
        RelayTagRole::Unmarked => vec![RelayRole::Write, RelayRole::Read],
        RelayTagRole::Write => vec![RelayRole::Write],
        RelayTagRole::Read => vec![RelayRole::Read],
        RelayTagRole::Other => Vec::new(),
    }
}

fn public_tag_change(change: RelayTagChange<RelayRepairReason>) -> RelayRepairTagChange {
    let disposition = RelayRepairTagDisposition::from(change.disposition);
    let url = change.tag.canonical_endpoint();
    let roles = roles_for_tag(change.tag.role);
    let reason = match disposition {
        RelayRepairTagDisposition::Retained => None,
        RelayRepairTagDisposition::Removed => change.removal_reason,
        RelayRepairTagDisposition::Added => Some(RelayRepairReason::RestoresMinimumRedundancy),
    };
    RelayRepairTagChange {
        disposition,
        url,
        raw_fields: change.tag.fields,
        roles,
        reason,
    }
}

fn retain_all_changes(
    kind: RelayListKind,
    state: &AccountRelayListState,
) -> Vec<RelayRepairTagChange> {
    let raw = state.raw_tags.clone().unwrap_or_else(|| match kind {
        RelayListKind::Inbox => tags_from_inbox_relays(&state.relays),
        RelayListKind::Nip65 => {
            if state.read_relays.is_empty() && state.write_relays.is_empty() {
                tags_from_nip65_relays(&state.relays, &state.relays)
            } else {
                tags_from_nip65_relays(&state.read_relays, &state.write_relays)
            }
        }
    });
    LosslessTagDiff::<RelayRepairReason>::retain_all(parse_relay_tags(kind, &raw))
        .changes
        .into_iter()
        .map(public_tag_change)
        .collect()
}

/// Role-specific NIP-11 / effective-limit fault diagnoses for a relay's
/// capabilities, ordered in strict §6 priority tiers:
/// - Tier 4: `EventLimitTooSmall` (`< 128 KiB - 10` on Inbox; `< 64 KiB - 10` on
///   NIP-65), smallest byte limit first
/// - Tier 5: `RestrictsSenders` (Inbox only), `payment_required` < `restricted_writes` < `auth_required`
/// - Tier 6: `RequiresHighPow` (`> 22` bits), highest difficulty first
fn diagnose_capabilities_for_list(
    capabilities: &RelayCapabilitiesSummary,
    list_kind: RelayListKind,
) -> Vec<(RelayRepairReason, u64)> {
    let mut faults = Vec::new();
    let event_limit_floor = match list_kind {
        RelayListKind::Inbox => RELAY_EVENT_LIMIT_WARNING_EVENT_BYTES,
        RelayListKind::Nip65 => RELAY_NIP65_EVENT_LIMIT_WARNING_EVENT_BYTES,
    };
    if let Some(limit) = capabilities.effective_max_event_bytes
        && limit < event_limit_floor
    {
        faults.push((RelayRepairReason::EventLimitTooSmall, limit));
    }
    if list_kind == RelayListKind::Inbox && capabilities.restricts_senders() {
        // Per account-relay-health.md §6: payment_required < restricted_writes < auth_required.
        let tiebreak = if capabilities.payment_required {
            0
        } else if capabilities.restricted_writes {
            1
        } else {
            2
        };
        faults.push((RelayRepairReason::RestrictsSenders, tiebreak));
    }
    if let Some(pow) = capabilities.min_pow_difficulty
        && pow > RELAY_POW_WARNING_MAX_BITS
    {
        // Highest difficulty first -> smaller `u8::MAX - pow` sorts first.
        faults.push((RelayRepairReason::RequiresHighPow, u64::from(u8::MAX - pow)));
    }
    faults
}

/// Derive per-relay repair fault diagnoses and intra-tier tie-breaker for
/// `list_kind` from an [`AccountRelayHealth`] row.
///
/// The returned tie-breaker always belongs to the highest-priority (minimum)
/// fault diagnosed on this row per `docs/marmot-architecture/account-relay-health.md` §6.
fn diagnose_row_for_list(
    row: &RelayHealthRow,
    list_kind: RelayListKind,
    now_unix: u64,
) -> (Vec<RelayRepairReason>, Option<u64>) {
    if row.state == RelayHealthState::NotAllowed {
        let reason = match row.fault {
            Some(RelayHealthFault::Retired) => RelayRepairReason::Retired,
            Some(RelayHealthFault::Invalid) => RelayRepairReason::Invalid,
            Some(RelayHealthFault::Unsafe) | None | Some(_) => RelayRepairReason::Unsafe,
        };
        return (vec![reason], None);
    }

    let mut ranked_faults: Vec<(RelayRepairReason, u64)> = Vec::new();
    match row.state {
        RelayHealthState::Failing if list_kind == RelayListKind::Inbox => {
            // PaymentRequired < Restricted < AuthenticationRequired per §6.
            let score = match row.fault {
                Some(RelayHealthFault::PaymentRequired) => 0,
                Some(RelayHealthFault::Restricted) => 1,
                Some(RelayHealthFault::AuthenticationRequired) => 2,
                _ => 3,
            };
            ranked_faults.push((RelayRepairReason::Failing, score));
        }
        RelayHealthState::Suspected if is_persistently_unreachable(row, now_unix) => {
            // Longest unhealthy duration first -> smallest `unhealthy_since_unix` first.
            ranked_faults.push((
                RelayRepairReason::PersistentlyUnreachable,
                row.unhealthy_since_unix.unwrap_or(u64::MAX),
            ));
        }
        RelayHealthState::Unchecked
        | RelayHealthState::Healthy
        | RelayHealthState::Suspected
        | RelayHealthState::Failing
        | RelayHealthState::NotAllowed => {}
    }

    ranked_faults.extend(diagnose_capabilities_for_list(&row.capabilities, list_kind));
    // `ranked_faults` is pushed in strict tier order (2 -> 3 -> 4 -> 5 -> 6),
    // so the first element is always the highest-priority fault.
    let tiebreak = ranked_faults.first().map(|&(_, score)| score);
    let reasons = ranked_faults
        .into_iter()
        .map(|(reason, _)| reason)
        .collect();
    (reasons, tiebreak)
}

fn default_is_eligible(
    canonical_url: &str,
    list_kind: RelayListKind,
    checks: &CheckSnapshot,
    health: &AccountRelayHealth,
    default_capabilities: &dyn Fn(&str) -> RelayCapabilitiesSummary,
    now_unix: u64,
) -> bool {
    if let Some(row) = health.rows.iter().find(|row| row.url == canonical_url) {
        let (reasons, _) = diagnose_row_for_list(row, list_kind, now_unix);
        if reasons.iter().any(|reason| reason.is_health_fault()) {
            return false;
        }
    }
    let caps = default_capabilities(canonical_url);
    if !diagnose_capabilities_for_list(&caps, list_kind).is_empty() {
        return false;
    }
    for probe_kind in [ProbeKind::Inbox, ProbeKind::Nip65] {
        if let Some(obs) = checks.results.get(&(canonical_url.to_owned(), probe_kind)) {
            if list_kind == RelayListKind::Inbox
                && probe_kind == ProbeKind::Inbox
                && obs.state == RelayHealthState::Failing
            {
                return false;
            }
            if observation_is_persistently_unreachable(obs, now_unix) {
                return false;
            }
        }
    }
    true
}

fn build_list_input(
    list_kind: RelayListKind,
    raw_tags: Vec<Vec<String>>,
    health: &AccountRelayHealth,
    checks: &CheckSnapshot,
    allowed_defaults: &[String],
    default_capabilities: &dyn Fn(&str) -> RelayCapabilitiesSummary,
    now_unix: u64,
) -> (RelayRepairInput, HashSet<String>) {
    let eligible_defaults: Vec<String> = allowed_defaults
        .iter()
        .map(|url| canonical_relay(url))
        .filter(|url| {
            default_is_eligible(
                url,
                list_kind,
                checks,
                health,
                default_capabilities,
                now_unix,
            )
        })
        .collect();
    let mut input = RelayRepairInput::from_signed_tags(list_kind, raw_tags, eligible_defaults);
    let mut fault_keys = HashSet::new();
    for row in &health.rows {
        let applies = match list_kind {
            RelayListKind::Inbox => row.roles.contains(&RelayRole::Inbox),
            RelayListKind::Nip65 => {
                row.roles.contains(&RelayRole::Write) || row.roles.contains(&RelayRole::Read)
            }
        };
        if !applies {
            continue;
        }
        let key = canonical_relay(&row.url);
        let (reasons, tiebreak) = diagnose_row_for_list(row, list_kind, now_unix);
        if !reasons.is_empty() {
            if reasons.iter().any(|reason| reason.is_health_fault()) {
                fault_keys.insert(key.clone());
            }
            input
                .diagnoses
                .entry(key.clone())
                .or_default()
                .extend(reasons);
            if let Some(score) = tiebreak {
                input.fault_tiebreakers.insert(key.clone(), score);
            }
        }
        if list_kind == RelayListKind::Inbox
            && let Some(limit) = row.capabilities.effective_max_event_bytes
            && (RELAY_EVENT_LIMIT_WARNING_EVENT_BYTES..RELAY_EVENT_LIMIT_NOTICE_EVENT_BYTES)
                .contains(&limit)
        {
            input.limited_headroom_bytes.insert(key.clone(), limit);
        }
        if let Some(pow) = row.capabilities.min_pow_difficulty
            && (RELAY_POW_NOTICE_MIN_BITS..=RELAY_POW_WARNING_MAX_BITS).contains(&pow)
        {
            input.moderate_pow_bits.insert(key.clone(), pow);
        }
        if row.state == RelayHealthState::Healthy {
            input.confirmed_healthy.insert(key);
        }
    }
    (input, fault_keys)
}

fn merge_role(roles: &mut Vec<RelayRole>, role: RelayRole) {
    if !roles.contains(&role) {
        roles.push(role);
        roles.sort();
    }
}

fn aggregate_summaries(
    inbox_changes: &[RelayRepairTagChange],
    nip65_changes: &[RelayRepairTagChange],
    inbox_removals: &[RelayRemoval],
    nip65_removals: &[RelayRemoval],
) -> (
    Vec<RelayRepairEntry>,
    Vec<RelayRepairEntry>,
    Vec<RelayRepairEntry>,
) {
    let mut adding_order: Vec<String> = Vec::new();
    let mut adding_map: HashMap<String, RelayRepairEntry> = HashMap::new();
    let mut removing_map: BTreeMap<String, RelayRepairEntry> = BTreeMap::new();
    let mut retaining_map: BTreeMap<String, RelayRepairEntry> = BTreeMap::new();
    let mut removal_ranks: HashMap<&str, (RelayRepairReason, u64, usize)> = HashMap::new();

    for (idx, removal) in inbox_removals.iter().chain(nip65_removals).enumerate() {
        let candidate = (removal.reason, removal.fault_tiebreak, idx);
        removal_ranks
            .entry(removal.endpoint.as_str())
            .and_modify(|existing| {
                if candidate < *existing {
                    *existing = candidate;
                }
            })
            .or_insert(candidate);
    }

    for change in inbox_changes.iter().chain(nip65_changes) {
        let Some(url) = change.url.as_ref() else {
            continue;
        };
        match change.disposition {
            RelayRepairTagDisposition::Added => {
                let entry = adding_map.entry(url.clone()).or_insert_with(|| {
                    adding_order.push(url.clone());
                    RelayRepairEntry {
                        url: url.clone(),
                        roles: Vec::new(),
                        reason: Some(
                            change
                                .reason
                                .unwrap_or(RelayRepairReason::RestoresMinimumRedundancy),
                        ),
                    }
                });
                for &role in &change.roles {
                    merge_role(&mut entry.roles, role);
                }
            }
            RelayRepairTagDisposition::Removed => {
                let entry = removing_map
                    .entry(url.clone())
                    .or_insert_with(|| RelayRepairEntry {
                        url: url.clone(),
                        roles: Vec::new(),
                        reason: change.reason,
                    });
                for &role in &change.roles {
                    merge_role(&mut entry.roles, role);
                }
                if let Some(reason) = change.reason
                    && entry.reason.is_none_or(|existing| reason < existing)
                {
                    entry.reason = Some(reason);
                }
            }
            RelayRepairTagDisposition::Retained => {
                let entry = retaining_map
                    .entry(url.clone())
                    .or_insert_with(|| RelayRepairEntry {
                        url: url.clone(),
                        roles: Vec::new(),
                        reason: None,
                    });
                for &role in &change.roles {
                    merge_role(&mut entry.roles, role);
                }
            }
        }
    }

    let adding = adding_order
        .into_iter()
        .filter_map(|url| adding_map.remove(&url))
        .collect();
    let mut removing: Vec<RelayRepairEntry> = removing_map.into_values().collect();
    removing.sort_by(|left, right| {
        let left_rank = removal_ranks
            .get(left.url.as_str())
            .copied()
            .map(|(_, tiebreak, idx)| (tiebreak, idx))
            .unwrap_or((u64::MAX, usize::MAX));
        let right_rank = removal_ranks
            .get(right.url.as_str())
            .copied()
            .map(|(_, tiebreak, idx)| (tiebreak, idx))
            .unwrap_or((u64::MAX, usize::MAX));
        left.reason
            .cmp(&right.reason)
            .then_with(|| left_rank.cmp(&right_rank))
            .then_with(|| left.url.cmp(&right.url))
    });
    let retaining = retaining_map.into_values().collect();
    (adding, removing, retaining)
}

fn hash_opt_str(hasher: &mut Sha256, value: Option<&str>) {
    match value {
        Some(text) => {
            hasher.update([1u8]);
            hasher.update((text.len() as u64).to_le_bytes());
            hasher.update(text.as_bytes());
        }
        None => hasher.update([0u8]),
    }
}

fn hash_opt_u64(hasher: &mut Sha256, value: Option<u64>) {
    match value {
        Some(number) => {
            hasher.update([1u8]);
            hasher.update(number.to_le_bytes());
        }
        None => hasher.update([0u8]),
    }
}

fn hash_planned_event(hasher: &mut Sha256, event: Option<&PlannedListEvent>) {
    match event {
        Some(payload) => {
            hasher.update([1u8]);
            hasher.update(payload.kind.to_le_bytes());
            hasher.update((payload.content.len() as u64).to_le_bytes());
            hasher.update(payload.content.as_bytes());
            hasher.update((payload.tags.len() as u64).to_le_bytes());
            for tag in &payload.tags {
                hasher.update((tag.len() as u64).to_le_bytes());
                for field in tag {
                    hasher.update((field.len() as u64).to_le_bytes());
                    hasher.update(field.as_bytes());
                }
            }
        }
        None => hasher.update([0u8]),
    }
}

#[derive(Clone, Copy)]
struct ProposalBaseGuard<'a> {
    event_id: Option<&'a str>,
    created_at: Option<u64>,
}

fn compute_proposal_id(
    scope: RelayRepairScope,
    mode: RelayRepairMode,
    base_inbox: ProposalBaseGuard<'_>,
    base_nip65: ProposalBaseGuard<'_>,
    inbox_event: Option<&PlannedListEvent>,
    nip65_event: Option<&PlannedListEvent>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update([match scope {
        RelayRepairScope::All => 0u8,
        RelayRepairScope::InboxOnly => 1u8,
        RelayRepairScope::Nip65Only => 2u8,
    }]);
    hasher.update([match mode {
        RelayRepairMode::Applicable => 0u8,
        RelayRepairMode::NoChanges => 1u8,
        RelayRepairMode::ManualReview => 2u8,
    }]);
    hash_opt_str(&mut hasher, base_inbox.event_id);
    hash_opt_str(&mut hasher, base_nip65.event_id);
    hash_opt_u64(&mut hasher, base_inbox.created_at);
    hash_opt_u64(&mut hasher, base_nip65.created_at);
    hash_planned_event(&mut hasher, inbox_event);
    hash_planned_event(&mut hasher, nip65_event);
    hex::encode(hasher.finalize())
}

/// Pure local planner turning cached relay lists, health projection, persisted
/// check observations, dial-policy-allowed deployment defaults, and cached
/// NIP-11 capabilities into a concrete [`PlannedAccountRelayRepair`]. Performs
/// zero network I/O and never signs or mutates state.
pub(crate) fn plan_account_relay_repair(
    lists: &AccountRelayListStatus,
    health: &AccountRelayHealth,
    checks: &CheckSnapshot,
    allowed_defaults: &[String],
    default_capabilities: impl Fn(&str) -> RelayCapabilitiesSummary,
    scope: RelayRepairScope,
    now_unix: u64,
) -> PlannedAccountRelayRepair {
    let include_inbox = matches!(scope, RelayRepairScope::All | RelayRepairScope::InboxOnly);
    let include_nip65 = matches!(scope, RelayRepairScope::All | RelayRepairScope::Nip65Only);

    let inbox_known = list_is_known(&lists.inbox);
    let nip65_known = list_is_known(&lists.nip65);

    let base_inbox_event_id = (include_inbox && inbox_known)
        .then(|| lists.inbox.event_id.clone())
        .flatten();
    let base_nip65_event_id = (include_nip65 && nip65_known)
        .then(|| lists.nip65.event_id.clone())
        .flatten();
    let base_inbox_created_at = (include_inbox && inbox_known && lists.inbox.created_at > 0)
        .then_some(lists.inbox.created_at);
    let base_nip65_created_at = (include_nip65 && nip65_known && lists.nip65.created_at > 0)
        .then_some(lists.nip65.created_at);

    let max_allowed_created_at = now_unix.saturating_add(REPAIR_FUTURE_CLOCK_SKEW_SECS);

    // 1. Evaluate Inbox (kind 10050) when in scope.
    let inbox_outcome = if !include_inbox {
        SingleListOutcome::OutOfScope
    } else if !inbox_known {
        SingleListOutcome::Unknown
    } else if lists.inbox.created_at > max_allowed_created_at {
        SingleListOutcome::ManualReview {
            retained_changes: retain_all_changes(RelayListKind::Inbox, &lists.inbox),
        }
    } else if let Some(raw_tags) = raw_tags_for_list(&lists.inbox) {
        let (input, fault_keys) = build_list_input(
            RelayListKind::Inbox,
            raw_tags,
            health,
            checks,
            allowed_defaults,
            &default_capabilities,
            now_unix,
        );
        let plan = plan_relay_repair(&input);
        let eligible_after = plan
            .resulting_endpoints
            .iter()
            .filter(|url| !fault_keys.contains(*url))
            .count();
        // Enforce the atomic >= 2 repair-eligible inbox relay floor whenever
        // the inbox list is evaluated (under All or InboxOnly).
        if eligible_after < DEFAULT_INBOX_MIN_HEALTHY {
            SingleListOutcome::ManualReview {
                retained_changes: retain_all_changes(RelayListKind::Inbox, &lists.inbox),
            }
        } else {
            SingleListOutcome::Planned {
                plan: Box::new(plan),
                content: lists.inbox.content.clone().unwrap_or_default(),
            }
        }
    } else {
        SingleListOutcome::ManualReview {
            retained_changes: retain_all_changes(RelayListKind::Inbox, &lists.inbox),
        }
    };

    // 2. Evaluate NIP-65 (kind 10002) when in scope (never blocked on inbox count).
    let nip65_outcome = if !include_nip65 {
        SingleListOutcome::OutOfScope
    } else if !nip65_known {
        SingleListOutcome::Unknown
    } else if lists.nip65.created_at > max_allowed_created_at {
        SingleListOutcome::ManualReview {
            retained_changes: retain_all_changes(RelayListKind::Nip65, &lists.nip65),
        }
    } else if let Some(raw_tags) = raw_tags_for_list(&lists.nip65) {
        let (mut input, fault_keys) = build_list_input(
            RelayListKind::Nip65,
            raw_tags,
            health,
            checks,
            allowed_defaults,
            &default_capabilities,
            now_unix,
        );
        let mut plan = plan_relay_repair(&input);

        // Under Scope::All, keep the combined unique relay count across inbox
        // and NIP-65 within the recommended 8-relay target when possible by
        // flagging every original NIP-65 endpoint as excess unless it is both
        // shared with the planned inbox list and kept by the first pass.
        // Flagging all other original candidates prevents pass 2 from
        // un-flagging and restoring relays that pass 1 already trimmed.
        if scope == RelayRepairScope::All
            && let SingleListOutcome::Planned {
                plan: inbox_plan, ..
            } = &inbox_outcome
        {
            let inbox_set: HashSet<&str> = inbox_plan
                .resulting_endpoints
                .iter()
                .map(String::as_str)
                .collect();
            let first_pass_set: HashSet<&str> = plan
                .resulting_endpoints
                .iter()
                .map(String::as_str)
                .collect();
            let mut union_set: HashSet<&str> = inbox_set.clone();
            for url in &plan.resulting_endpoints {
                union_set.insert(url.as_str());
            }
            if union_set.len() > DEFAULT_NIP65_TARGET_MAX {
                let overflow = union_set.len() - DEFAULT_NIP65_TARGET_MAX;
                let desired_nip65_max = plan
                    .resulting_endpoints
                    .len()
                    .saturating_sub(overflow)
                    .max(DEFAULT_NIP65_MIN_HEALTHY);
                let original_endpoints: Vec<String> =
                    parse_relay_tags(RelayListKind::Nip65, &input.tags)
                        .into_iter()
                        .filter_map(|tag| tag.canonical_endpoint())
                        .collect();
                for url in original_endpoints {
                    if !(inbox_set.contains(url.as_str()) && first_pass_set.contains(url.as_str()))
                    {
                        input
                            .diagnoses
                            .entry(url)
                            .or_default()
                            .push(RelayRepairReason::ExcessCount);
                    }
                }
                input.bounds.target_max = desired_nip65_max;
                plan = plan_relay_repair(&input);
            }
        }

        let eligible_after = plan
            .resulting_endpoints
            .iter()
            .filter(|url| !fault_keys.contains(*url))
            .count();
        let has_remaining_fault = eligible_after < plan.resulting_endpoints.len();
        if eligible_after == 0 || has_remaining_fault {
            SingleListOutcome::ManualReview {
                retained_changes: retain_all_changes(RelayListKind::Nip65, &lists.nip65),
            }
        } else {
            SingleListOutcome::Planned {
                plan: Box::new(plan),
                content: lists.nip65.content.clone().unwrap_or_default(),
            }
        }
    } else {
        SingleListOutcome::ManualReview {
            retained_changes: retain_all_changes(RelayListKind::Nip65, &lists.nip65),
        }
    };

    let any_manual_review = matches!(inbox_outcome, SingleListOutcome::ManualReview { .. })
        || matches!(nip65_outcome, SingleListOutcome::ManualReview { .. });

    if any_manual_review {
        let inbox_changes = match inbox_outcome {
            SingleListOutcome::ManualReview { retained_changes } => retained_changes,
            SingleListOutcome::Planned { .. } => {
                retain_all_changes(RelayListKind::Inbox, &lists.inbox)
            }
            SingleListOutcome::OutOfScope | SingleListOutcome::Unknown => Vec::new(),
        };
        let nip65_changes = match nip65_outcome {
            SingleListOutcome::ManualReview { retained_changes } => retained_changes,
            SingleListOutcome::Planned { .. } => {
                retain_all_changes(RelayListKind::Nip65, &lists.nip65)
            }
            SingleListOutcome::OutOfScope | SingleListOutcome::Unknown => Vec::new(),
        };
        let (adding, removing, retaining) =
            aggregate_summaries(&inbox_changes, &nip65_changes, &[], &[]);
        let proposal_id = compute_proposal_id(
            scope,
            RelayRepairMode::ManualReview,
            ProposalBaseGuard {
                event_id: base_inbox_event_id.as_deref(),
                created_at: base_inbox_created_at,
            },
            ProposalBaseGuard {
                event_id: base_nip65_event_id.as_deref(),
                created_at: base_nip65_created_at,
            },
            None,
            None,
        );
        return PlannedAccountRelayRepair {
            proposal: RelayRepairProposal {
                scope,
                mode: RelayRepairMode::ManualReview,
                proposal_id,
                base_inbox_event_id,
                base_nip65_event_id,
                base_inbox_created_at,
                base_nip65_created_at,
                inbox_changes,
                nip65_changes,
                adding,
                removing,
                retaining,
            },
            inbox_event: None,
            nip65_event: None,
        };
    }

    let (inbox_changes, inbox_removals, inbox_event) = match inbox_outcome {
        SingleListOutcome::Planned { plan, content } => {
            let plan = *plan;
            let has_edits = plan.has_changes();
            let event = has_edits.then_some(PlannedListEvent {
                kind: KIND_MARMOT_INBOX_RELAY_LIST,
                tags: plan.resulting_tags,
                content,
                resulting_endpoints: plan.resulting_endpoints,
            });
            let changes = plan
                .tag_changes
                .into_iter()
                .map(public_tag_change)
                .collect();
            (changes, plan.relays_to_remove, event)
        }
        SingleListOutcome::OutOfScope
        | SingleListOutcome::Unknown
        | SingleListOutcome::ManualReview { .. } => (Vec::new(), Vec::new(), None),
    };

    let (nip65_changes, nip65_removals, nip65_event) = match nip65_outcome {
        SingleListOutcome::Planned { plan, content } => {
            let plan = *plan;
            let has_edits = plan.has_changes();
            let event = has_edits.then_some(PlannedListEvent {
                kind: KIND_NIP65_RELAY_LIST,
                tags: plan.resulting_tags,
                content,
                resulting_endpoints: plan.resulting_endpoints,
            });
            let changes = plan
                .tag_changes
                .into_iter()
                .map(public_tag_change)
                .collect();
            (changes, plan.relays_to_remove, event)
        }
        SingleListOutcome::OutOfScope
        | SingleListOutcome::Unknown
        | SingleListOutcome::ManualReview { .. } => (Vec::new(), Vec::new(), None),
    };

    let mode = if inbox_event.is_some() || nip65_event.is_some() {
        RelayRepairMode::Applicable
    } else {
        RelayRepairMode::NoChanges
    };
    let (adding, removing, retaining) = aggregate_summaries(
        &inbox_changes,
        &nip65_changes,
        &inbox_removals,
        &nip65_removals,
    );
    let proposal_id = compute_proposal_id(
        scope,
        mode,
        ProposalBaseGuard {
            event_id: base_inbox_event_id.as_deref(),
            created_at: base_inbox_created_at,
        },
        ProposalBaseGuard {
            event_id: base_nip65_event_id.as_deref(),
            created_at: base_nip65_created_at,
        },
        inbox_event.as_ref(),
        nip65_event.as_ref(),
    );
    PlannedAccountRelayRepair {
        proposal: RelayRepairProposal {
            scope,
            mode,
            proposal_id,
            base_inbox_event_id,
            base_nip65_event_id,
            base_inbox_created_at,
            base_nip65_created_at,
            inbox_changes,
            nip65_changes,
            adding,
            removing,
            retaining,
        },
        inbox_event,
        nip65_event,
    }
}

impl MarmotApp {
    /// Compute a pure local relay-repair plan for `label` without dialing,
    /// signing, or mutating any state.
    pub(crate) fn plan_account_relay_repair(
        &self,
        label: &str,
        scope: RelayRepairScope,
        checks: &CheckSnapshot,
    ) -> Result<PlannedAccountRelayRepair, AppError> {
        let now_unix = crate::unix_now_seconds();
        let (lists, merged_checks, health) =
            self.load_relay_health_for_repair(label, checks, now_unix)?;
        let allowed_defaults: Vec<String> = self
            .inner
            .relay_plane
            .classify_relay_endpoints(self.inner.relay_urls.clone())
            .into_iter()
            .filter(|classified| classified.policy == RelayEndpointPolicy::Allowed)
            .map(|classified| {
                classified
                    .normalized_endpoint
                    .unwrap_or(classified.endpoint)
            })
            .collect();
        Ok(plan_account_relay_repair(
            &lists,
            &health,
            &merged_checks,
            &allowed_defaults,
            |url| self.relay_capabilities_summary(url),
            scope,
            now_unix,
        ))
    }

    /// Revalidate, sign, publish, and commit a user-confirmed relay repair
    /// proposal for `label`. Returns `(outcome, any_list_published)`.
    ///
    /// - Revalidates locally against current cached lists, dial policy, and
    ///   health before signing; returns [`AppError::StaleRelayRepairProposal`]
    ///   on any mismatch without signing or publishing.
    /// - Signs all needed events before publishing any so an external-signer
    ///   rejection leaves both lists untouched.
    /// - Commits only list(s) acknowledged by at least one relay and never
    ///   claims unconfirmed work; returns `Err` when zero lists were confirmed.
    pub(crate) async fn apply_account_relay_repair(
        &self,
        label: &str,
        proposal: RelayRepairProposal,
        checks: &CheckSnapshot,
    ) -> Result<(RelayRepairApplyOutcome, bool), AppError> {
        if proposal.mode != RelayRepairMode::Applicable {
            return Err(AppError::StaleRelayRepairProposal);
        }
        let account = self.account_home().account(label)?;
        // Serialize against concurrent native relay-list setters and other
        // repairs for the same account from validation through local cache
        // persistence so an in-flight manual list edit cannot be overwritten.
        let _edit_guard = self
            .lock_account_relay_list_edit(&account.account_id_hex)
            .await;

        // 1. Revalidate locally before looking up the signer or signing anything.
        if self.proposal_superseded_by_acknowledged_head(&account.account_id_hex, &proposal) {
            return Err(AppError::StaleRelayRepairProposal);
        }
        let planned = self.plan_account_relay_repair(label, proposal.scope, checks)?;
        if planned.proposal.mode != RelayRepairMode::Applicable || planned.proposal != proposal {
            return Err(AppError::StaleRelayRepairProposal);
        }
        if planned.inbox_event.is_none() && planned.nip65_event.is_none() {
            return Err(AppError::StaleRelayRepairProposal);
        }
        let signer = self.account_signer_for_summary(&account)?;

        // 2. Validate publish route and tag parseability BEFORE calling signer.
        let mut requested_endpoints: Vec<TransportEndpoint> = Vec::new();
        for event_plan in planned.inbox_event.iter().chain(&planned.nip65_event) {
            for fields in &event_plan.tags {
                Tag::parse(fields.clone())
                    .map_err(|_| AppError::RelayDirectory("malformed relay-list tag".into()))?;
            }
            for endpoint in &event_plan.resulting_endpoints {
                requested_endpoints.push(TransportEndpoint(endpoint.clone()));
            }
        }
        requested_endpoints.extend(self.relay_endpoints());
        let cached_status = self
            .directory()
            .account_relay_list_status_for_account_id(&account.account_id_hex)?;
        requested_endpoints.extend(
            cached_status
                .bootstrap_relays
                .iter()
                .cloned()
                .map(TransportEndpoint),
        );
        let raw_route = self.publish_route_including_requested(
            &account.account_id_hex,
            requested_endpoints.clone(),
        );
        let endpoints =
            self.retain_safe_discovered_endpoints(raw_route, "relay repair publication");
        if endpoints.is_empty() {
            return Err(AppError::NoUsableRelay);
        }

        // 3. Sign all planned events before publishing any so an external
        //    signer rejection cannot leave a half-published repair.
        let account_id = MemberId::new(hex::decode(&account.account_id_hex)?);
        let nostr_signer = signer.as_nostr_signer();
        let mut publish_kinds: Vec<u64> = Vec::new();
        let mut requests: Vec<NostrEventPublishRequest> = Vec::new();
        for (event_plan, base_created_at) in [
            (
                planned.inbox_event.as_ref(),
                planned.proposal.base_inbox_created_at,
            ),
            (
                planned.nip65_event.as_ref(),
                planned.proposal.base_nip65_created_at,
            ),
        ] {
            let Some(event_plan) = event_plan else {
                continue;
            };
            // Ensure the replacement event strictly supersedes the cached base
            // event's `created_at` (for example when another device authored it
            // with slight forward clock skew within REPAIR_FUTURE_CLOCK_SKEW_SECS)
            // as well as this device's local monotonic floor.
            let min_created_at =
                crate::unix_now_seconds().max(base_created_at.unwrap_or(0).saturating_add(1));
            let unsigned = NostrTransportEvent::new_unsigned_at(
                account.account_id_hex.clone(),
                event_plan.kind,
                event_plan.tags.clone(),
                event_plan.content.clone(),
                min_created_at,
            );
            let signed = self
                .sign_replaceable_identity_event_unadopted(label, nostr_signer.clone(), &unsigned)
                .await?;
            publish_kinds.push(event_plan.kind);
            requests.push(NostrEventPublishRequest {
                endpoints: endpoints.clone(),
                event: signed,
                required_acks: 1,
            });
        }

        // 3b. Revalidate locally AFTER signing (external signers such as
        //     NIP-46/Amber can wait tens of seconds) so a concurrent relay-list
        //     edit or persisted-health shift during signing aborts before
        //     publishing.
        if self.proposal_superseded_by_acknowledged_head(&account.account_id_hex, &proposal) {
            return Err(AppError::StaleRelayRepairProposal);
        }
        let post_sign_plan = self.plan_account_relay_repair(label, proposal.scope, checks)?;
        if post_sign_plan.proposal.mode != RelayRepairMode::Applicable
            || post_sign_plan.proposal != proposal
        {
            return Err(AppError::StaleRelayRepairProposal);
        }

        // 3c. Persist signed replacements into any active relay-list
        //     replication journal under its lock BEFORE publishing so an
        //     interrupted or post-ack crashed repair never lets maintenance
        //     resend the superseded pre-repair list (crates/marmot-app/AGENTS.md).
        let signed_events: Vec<NostrTransportEvent> = requests
            .iter()
            .map(|request| request.event.clone())
            .collect();
        self.adopt_relay_list_replication_events(label, &signed_events)?;

        // 4. Publish and account per-list confirmation truthfully.
        let relay_client = self.relay_client_for_account_id(&account.account_id_hex, nostr_signer);
        let outcomes = relay_client
            .publish_events_for_account(&account_id, &requests)
            .await;
        if outcomes.len() != requests.len() {
            return Err(AppError::Publish(
                "relay-repair publication returned incomplete outcomes".into(),
            ));
        }

        // Process acknowledged relay outcomes BEFORE touching local directory
        // storage so a transient local storage read/write error never discards
        // externally confirmed publications.
        let mut completion = QuorumCancelledDelivery::new(relay_client.clone(), account_id.clone());
        let mut status = match self
            .directory()
            .account_relay_list_status_for_account_id(&account.account_id_hex)
        {
            Ok(fresh_status) => fresh_status,
            Err(error) => {
                tracing::warn!(
                    target: "marmot_app::relay_repair",
                    method = "apply_account_relay_repair",
                    error_kind = error.privacy_safe_kind(),
                    "failed to re-read directory relay lists after publish; falling back to pre-publish snapshot"
                );
                cached_status
            }
        };
        let mut confirmed_events: Vec<NostrTransportEvent> = Vec::new();
        let mut inbox_published = false;
        let mut nip65_published = false;
        let mut inbox_event_id = None;
        let mut nip65_event_id = None;
        let mut inbox_error: Option<AppError> = None;
        let mut nip65_error: Option<AppError> = None;

        for ((kind, request), outcome) in publish_kinds.into_iter().zip(requests).zip(outcomes) {
            match outcome {
                Ok(publish_outcome) if !publish_outcome.accepted.is_empty() => {
                    self.record_acknowledged_relay_list_head(&request.event);
                    completion.add(&request.event, &request.endpoints, &publish_outcome);
                    if let Some(state) = relay_list_state_from_event(&request.event) {
                        match kind {
                            KIND_MARMOT_INBOX_RELAY_LIST => {
                                status.inbox = state;
                                inbox_published = true;
                                inbox_event_id = Some(request.event.id.clone());
                            }
                            KIND_NIP65_RELAY_LIST => {
                                status.nip65 = state;
                                nip65_published = true;
                                nip65_event_id = Some(request.event.id.clone());
                            }
                            _ => {}
                        }
                    }
                    confirmed_events.push(request.event);
                }
                Ok(_) => {
                    let error = AppError::Publish(
                        "relay acknowledged zero relay-repair list events".to_owned(),
                    );
                    if kind == KIND_MARMOT_INBOX_RELAY_LIST {
                        inbox_error = Some(error);
                    } else {
                        nip65_error = Some(error);
                    }
                }
                Err(error) => {
                    let app_error = AppError::from(error);
                    if kind == KIND_MARMOT_INBOX_RELAY_LIST {
                        inbox_error = Some(app_error);
                    } else {
                        nip65_error = Some(app_error);
                    }
                }
            }
        }

        self.spawn_quorum_cancelled_delivery(completion);

        // Rule 4 of multi-step-state-changes.md: zero confirmed publications is
        // always an error and leaves local directory state untouched.
        if !inbox_published && !nip65_published {
            return Err(inbox_error
                .or(nip65_error)
                .unwrap_or_else(|| AppError::Publish("relay repair publication failed".into())));
        }

        push_unique_strings(
            &mut status.bootstrap_relays,
            endpoints.iter().map(|endpoint| endpoint.0.clone()),
        );
        status.refresh();
        let cache_persisted = match self
            .directory()
            .remember_directory_relay_lists(&account.account_id_hex, &status)
        {
            Ok(()) => true,
            Err(error) => {
                tracing::warn!(
                    target: "marmot_app::relay_repair",
                    method = "apply_account_relay_repair",
                    error_kind = error.privacy_safe_kind(),
                    "failed to persist repaired relay lists after relay acknowledgement"
                );
                false
            }
        };
        drop(_edit_guard);

        let declared_relays: Vec<TransportEndpoint> = status
            .inbox
            .relays
            .iter()
            .chain(&status.nip65.read_relays)
            .chain(&status.nip65.write_relays)
            .cloned()
            .map(TransportEndpoint)
            .collect();
        let indexer_relays: Vec<TransportEndpoint> = self
            .inner
            .config
            .deployment
            .discovery_indexer_relays
            .iter()
            .cloned()
            .map(TransportEndpoint)
            .collect();
        let indexer_endpoints = self.public_indexer_publish_endpoints(
            &indexer_relays,
            &endpoints,
            &requested_endpoints,
            &declared_relays,
        );
        if let Some(copy) = PublicIndexerCopy::new(
            relay_client,
            account_id,
            confirmed_events,
            indexer_endpoints,
        ) {
            self.spawn_public_indexer_copy(copy);
        }

        let health = if cache_persisted {
            match self.account_relay_health(label, checks) {
                Ok(health) => health,
                Err(error) => {
                    tracing::warn!(
                        target: "marmot_app::relay_repair",
                        method = "apply_account_relay_repair",
                        error_kind = error.privacy_safe_kind(),
                        "failed to reload account relay health after publish; projecting from confirmed status"
                    );
                    self.evaluate_account_relay_health_from_status(label, &status, checks)
                }
            }
        } else {
            // Directory persistence failed while reads may still return the
            // stale pre-repair lists; project health directly from the
            // relay-acknowledged in-memory lists.
            self.evaluate_account_relay_health_from_status(label, &status, checks)
        };
        Ok((
            RelayRepairApplyOutcome {
                inbox_published,
                nip65_published,
                inbox_event_id,
                nip65_event_id,
                inbox_error: inbox_error.map(|err| err.privacy_safe_kind().to_owned()),
                nip65_error: nip65_error.map(|err| err.privacy_safe_kind().to_owned()),
                health,
            },
            true,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tag(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|part| (*part).to_owned()).collect()
    }

    fn defaults() -> Vec<String> {
        vec![
            "wss://default-a.example".into(),
            "wss://default-b.example".into(),
            "wss://default-c.example".into(),
        ]
    }

    /// Lossless parsing and diffing preserve unknown tags, foreign relay tags,
    /// unknown NIP-65 markers, and case/trailing-slash URL spellings while
    /// canonicalizing matching keys.
    #[test]
    fn lossless_tag_preservation_canonicalization_and_nip65_markers() {
        let raw_tags = vec![
            tag(&["client", "whitenoise", "1.0"]),
            tag(&["r", "wss://KEEP-READ.Example/", "READ"]),
            tag(&["r", "wss://keep-write.example", "Write", "extra-field"]),
            tag(&["r", "wss://unmarked.example/"]),
            tag(&["r", "wss://BAD.Example/", "read"]),
            tag(&["r", "wss://bad.example", "write"]),
            tag(&["r", "wss://future-marker.example", "sync-only"]),
            tag(&["r", ""]),
            tag(&["x", "opaque-meta"]),
        ];

        let input = RelayRepairInput::from_signed_tags(RelayListKind::Nip65, raw_tags, defaults())
            .with_diagnosis("wss://bad.example", RelayRepairReason::Failing);
        let proposal = plan_relay_repair(&input);

        assert!(proposal.has_changes());
        assert_eq!(proposal.relays_to_remove.len(), 1);
        assert_eq!(proposal.relays_to_remove[0].endpoint, "wss://bad.example");
        assert_eq!(
            proposal.relays_to_remove[0].reason,
            RelayRepairReason::Failing
        );
        assert!(proposal.relays_to_add.is_empty());

        // Both tags for wss://bad.example (different case, slash, and markers)
        // are removed; every retained tag keeps its exact original fields and order.
        assert_eq!(
            proposal.resulting_tags,
            vec![
                tag(&["client", "whitenoise", "1.0"]),
                tag(&["r", "wss://KEEP-READ.Example/", "READ"]),
                tag(&["r", "wss://keep-write.example", "Write", "extra-field"]),
                tag(&["r", "wss://unmarked.example/"]),
                tag(&["r", "wss://future-marker.example", "sync-only"]),
                tag(&["r", ""]),
                tag(&["x", "opaque-meta"]),
            ]
        );
        assert_eq!(
            proposal.resulting_endpoints,
            vec![
                "wss://keep-read.example",
                "wss://keep-write.example",
                "wss://unmarked.example",
            ]
        );
        assert_eq!(
            proposal.preserved_unknown_tags,
            vec![
                tag(&["client", "whitenoise", "1.0"]),
                tag(&["r", "wss://future-marker.example", "sync-only"]),
                tag(&["r", ""]),
                tag(&["x", "opaque-meta"]),
            ]
        );

        let removed_indices: Vec<Option<usize>> = proposal
            .tag_changes
            .iter()
            .filter(|change| change.disposition == RelayTagDisposition::Removed)
            .map(|change| change.before_index)
            .collect();
        assert_eq!(removed_indices, vec![Some(4), Some(5)]);
    }

    /// Kind-10050 inbox repair preserves foreign NIP-65 `r` tags and custom
    /// tags untouched without counting them as usable inbox relays.
    #[test]
    fn inbox_repair_preserves_unknown_and_foreign_tags_losslessly() {
        let raw_tags = vec![
            tag(&["client", "custom-app"]),
            tag(&["r", "wss://foreign-nip65.example"]),
            tag(&["relay", "wss://GOOD.Example/"]),
            tag(&["relay", "wss://RETIRED.Example/"]),
            tag(&["alt", "marmot inbox"]),
        ];

        let input = RelayRepairInput::from_signed_tags(RelayListKind::Inbox, raw_tags, defaults())
            .with_diagnosis("wss://retired.example", RelayRepairReason::Retired);
        let proposal = plan_relay_repair(&input);

        assert_eq!(proposal.relays_to_remove.len(), 1);
        assert_eq!(
            proposal.relays_to_remove[0].endpoint,
            "wss://retired.example"
        );
        assert_eq!(
            proposal.relays_to_remove[0].reason,
            RelayRepairReason::Retired
        );
        // Only 1 healthy inbox relay remains (the foreign `r` tag does not count),
        // so 1 deployment default is added atomically to reach the >= 2 floor.
        assert_eq!(proposal.relays_to_add.len(), 1);
        assert_eq!(
            proposal.relays_to_add[0].endpoint,
            "wss://default-a.example"
        );
        assert_eq!(proposal.relays_to_add[0].capability, RelayCapability::Inbox);

        assert_eq!(
            proposal.resulting_tags,
            vec![
                tag(&["client", "custom-app"]),
                tag(&["r", "wss://foreign-nip65.example"]),
                tag(&["relay", "wss://GOOD.Example/"]),
                tag(&["alt", "marmot inbox"]),
                tag(&["relay", "wss://default-a.example"]),
            ]
        );
        assert_eq!(
            proposal.resulting_endpoints,
            vec!["wss://good.example", "wss://default-a.example"]
        );
        assert_eq!(
            proposal.preserved_unknown_tags,
            vec![
                tag(&["client", "custom-app"]),
                tag(&["r", "wss://foreign-nip65.example"]),
                tag(&["alt", "marmot inbox"]),
            ]
        );
    }

    /// Mixed faults across all 7 priority tiers are ranked deterministically in
    /// strict priority order, and multi-fault relays report their highest-priority
    /// fault reason.
    #[test]
    fn deterministic_priority_ranking_across_mixed_fault_combinations() {
        let relays: Vec<String> = vec![
            "wss://healthy-1.example".into(),
            "wss://high-pow.example".into(),
            "wss://healthy-2.example".into(),
            "wss://restricts.example".into(),
            "wss://healthy-3.example".into(),
            "wss://small-limit.example".into(),
            "wss://unreachable.example".into(),
            "wss://healthy-4.example".into(),
            "wss://failing.example".into(),
            "wss://unsafe.example".into(),
            "wss://healthy-5.example".into(),
            "not-a-url".into(),
            "wss://retired.example".into(),
            "wss://default-a.example".into(),
        ];

        // Put mixed faults in scrambled order, including multiple faults on one relay.
        let input = RelayRepairInput::from_inbox_relays(&relays, defaults())
            .with_diagnosis("wss://high-pow.example", RelayRepairReason::RequiresHighPow)
            .with_diagnosis(
                "wss://restricts.example",
                RelayRepairReason::RestrictsSenders,
            )
            .with_diagnosis(
                "wss://small-limit.example",
                RelayRepairReason::EventLimitTooSmall,
            )
            .with_diagnosis(
                "wss://small-limit.example",
                RelayRepairReason::RequiresHighPow,
            )
            .with_diagnosis(
                "wss://unreachable.example",
                RelayRepairReason::PersistentlyUnreachable,
            )
            .with_diagnosis(
                "wss://unreachable.example",
                RelayRepairReason::RestrictsSenders,
            )
            .with_diagnosis("wss://failing.example", RelayRepairReason::Failing)
            .with_diagnosis(
                "wss://failing.example",
                RelayRepairReason::PersistentlyUnreachable,
            )
            .with_diagnosis("wss://unsafe.example", RelayRepairReason::Unsafe)
            .with_diagnosis("not-a-url", RelayRepairReason::Invalid)
            .with_diagnosis("wss://retired.example", RelayRepairReason::Retired)
            .with_diagnosis("wss://retired.example", RelayRepairReason::Failing);

        let proposal = plan_relay_repair(&input);

        // 6 healthy relays remain after faulty removals (5 custom + default-a),
        // while inbox target_max is 4 -> 2 excess custom relays trimmed (tail first),
        // preserving default-a and the 3 earliest custom healthy relays.
        let removed: Vec<(&str, RelayRepairReason)> = proposal
            .relays_to_remove
            .iter()
            .map(|item| (item.endpoint.as_str(), item.reason))
            .collect();
        assert_eq!(
            removed,
            vec![
                ("wss://retired.example", RelayRepairReason::Retired),
                ("not-a-url", RelayRepairReason::Invalid),
                ("wss://unsafe.example", RelayRepairReason::Unsafe),
                ("wss://failing.example", RelayRepairReason::Failing),
                (
                    "wss://unreachable.example",
                    RelayRepairReason::PersistentlyUnreachable
                ),
                (
                    "wss://small-limit.example",
                    RelayRepairReason::EventLimitTooSmall
                ),
                (
                    "wss://restricts.example",
                    RelayRepairReason::RestrictsSenders
                ),
                ("wss://high-pow.example", RelayRepairReason::RequiresHighPow),
                ("wss://healthy-5.example", RelayRepairReason::ExcessCount),
                ("wss://healthy-4.example", RelayRepairReason::ExcessCount),
            ]
        );
        assert!(proposal.relays_to_add.is_empty());
        assert_eq!(
            proposal.resulting_endpoints,
            vec![
                "wss://healthy-1.example",
                "wss://healthy-2.example",
                "wss://healthy-3.example",
                "wss://default-a.example",
            ]
        );

        // Verify tier monotonicity.
        for pair in proposal.relays_to_remove.windows(2) {
            assert!(pair[0].reason.priority_tier() <= pair[1].reason.priority_tier());
        }
    }

    /// Inbox floor enforcement:
    /// - All bad -> atomic remove + add >= 2 defaults (never empty)
    /// - 1 healthy remaining -> add 1 non-duplicate default
    /// - >= 2 healthy remaining -> no unnecessary additions
    /// - Faulty default is skipped when selecting replacements
    #[test]
    fn inbox_floor_enforcement_atomic_replace_backfill_and_no_unnecessary_adds() {
        // Case 1: All inbox relays bad -> atomic remove all + add 2 defaults.
        let all_bad = RelayRepairInput::from_inbox_relays(
            &[
                "wss://retired.example".into(),
                "wss://failing.example".into(),
            ],
            defaults(),
        )
        .with_diagnosis("wss://retired.example", RelayRepairReason::Retired)
        .with_diagnosis("wss://failing.example", RelayRepairReason::Failing);
        let proposal = plan_relay_repair(&all_bad);
        assert_eq!(proposal.relays_to_remove.len(), 2);
        assert_eq!(proposal.relays_to_add.len(), 2);
        assert_eq!(
            proposal.resulting_endpoints,
            vec!["wss://default-a.example", "wss://default-b.example"]
        );

        // Case 2: 1 healthy remaining (which happens to be default-a) -> adds default-b only.
        let one_healthy = RelayRepairInput::from_inbox_relays(
            &[
                "wss://default-a.example/".into(),
                "wss://down.example".into(),
            ],
            defaults(),
        )
        .with_diagnosis(
            "wss://down.example",
            RelayRepairReason::PersistentlyUnreachable,
        );
        let proposal = plan_relay_repair(&one_healthy);
        assert_eq!(proposal.relays_to_remove.len(), 1);
        assert_eq!(proposal.relays_to_add.len(), 1);
        assert_eq!(
            proposal.relays_to_add[0].endpoint,
            "wss://default-b.example"
        );
        assert_eq!(
            proposal.resulting_endpoints,
            vec!["wss://default-a.example", "wss://default-b.example"]
        );

        // Case 3: >= 2 healthy remaining -> removes bad relay with zero additions.
        let two_healthy = RelayRepairInput::from_inbox_relays(
            &[
                "wss://good-1.example".into(),
                "wss://good-2.example".into(),
                "wss://small.example".into(),
            ],
            defaults(),
        )
        .with_diagnosis("wss://small.example", RelayRepairReason::EventLimitTooSmall);
        let proposal = plan_relay_repair(&two_healthy);
        assert_eq!(proposal.relays_to_remove.len(), 1);
        assert!(proposal.relays_to_add.is_empty());
        assert_eq!(
            proposal.resulting_endpoints,
            vec!["wss://good-1.example", "wss://good-2.example"]
        );

        // Case 4: Healthy list already at floor (2) -> pure no-op.
        let already_good = RelayRepairInput::from_inbox_relays(
            &["wss://good-1.example".into(), "wss://good-2.example".into()],
            defaults(),
        );
        let proposal = plan_relay_repair(&already_good);
        assert!(proposal.is_no_op());
        assert_eq!(
            proposal.resulting_endpoints,
            vec!["wss://good-1.example", "wss://good-2.example"]
        );

        // Case 5: Empty inbox list with defaults -> proposes 2 defaults.
        let empty = RelayRepairInput::from_inbox_relays(&[], defaults());
        let proposal = plan_relay_repair(&empty);
        assert!(proposal.relays_to_remove.is_empty());
        assert_eq!(proposal.relays_to_add.len(), 2);
        assert_eq!(
            proposal.resulting_endpoints,
            vec!["wss://default-a.example", "wss://default-b.example"]
        );

        // Case 6: A diagnosed-faulty default is never proposed as a replacement.
        let faulty_default =
            RelayRepairInput::from_inbox_relays(&["wss://retired.example".into()], defaults())
                .with_diagnosis("wss://retired.example", RelayRepairReason::Retired)
                .with_diagnosis("wss://default-a.example", RelayRepairReason::Failing);
        let proposal = plan_relay_repair(&faulty_default);
        assert_eq!(
            proposal.resulting_endpoints,
            vec!["wss://default-b.example", "wss://default-c.example"]
        );
    }

    /// Without replacement defaults, the planner never produces an empty inbox
    /// list from a non-empty one: it spares the least-severe allowed relay, or
    /// returns a no-op if every entry is policy-refused.
    #[test]
    fn never_produces_empty_inbox_list_without_defaults() {
        // Mixed faults with no defaults -> spares HighPow (least severe), removes worse faults.
        let mixed_no_defaults = RelayRepairInput::from_inbox_relays(
            &[
                "wss://retired.example".into(),
                "wss://failing.example".into(),
                "wss://high-pow.example".into(),
                "wss://unreachable.example".into(),
            ],
            Vec::new(),
        )
        .with_diagnosis("wss://retired.example", RelayRepairReason::Retired)
        .with_diagnosis("wss://failing.example", RelayRepairReason::Failing)
        .with_diagnosis("wss://high-pow.example", RelayRepairReason::RequiresHighPow)
        .with_diagnosis(
            "wss://unreachable.example",
            RelayRepairReason::PersistentlyUnreachable,
        );

        let proposal = plan_relay_repair(&mixed_no_defaults);
        assert_eq!(proposal.resulting_endpoints, vec!["wss://high-pow.example"]);
        assert_eq!(proposal.relays_to_remove.len(), 3);
        assert!(proposal.relays_to_add.is_empty());

        // Only policy-refused relays and no defaults -> no-op (cannot build valid list).
        let only_refused = RelayRepairInput::from_inbox_relays(
            &["wss://retired.example".into(), "ws://plain.example".into()],
            Vec::new(),
        )
        .with_diagnosis("wss://retired.example", RelayRepairReason::Retired)
        .with_diagnosis("ws://plain.example", RelayRepairReason::Unsafe);

        let proposal = plan_relay_repair(&only_refused);
        assert!(proposal.is_no_op());
        assert_eq!(proposal.resulting_endpoints.len(), 2);
    }

    /// Hard cap (16) overrides an oversized target_max, and NIP-65 trimming
    /// preserves at least one read and one write relay while respecting bounds.
    #[test]
    fn hard_cap_and_nip65_role_protection_during_excess_trim() {
        // 20 healthy relays with both target_max and hard_cap above 16 still
        // clamps to HARD_RELAY_CAP (16).
        let twenty: Vec<String> = (0..20)
            .map(|idx| format!("wss://relay-{idx:02}.example"))
            .collect();
        let capped = RelayRepairInput::from_inbox_relays(&twenty, Vec::new()).with_bounds(
            RelayRepairBounds {
                min_healthy: 2,
                target_max: 20,
                hard_cap: 32,
            },
        );
        let proposal = plan_relay_repair(&capped);
        assert_eq!(proposal.resulting_endpoints.len(), HARD_RELAY_CAP);
        assert_eq!(proposal.relays_to_remove.len(), 4);
        assert!(
            proposal
                .relays_to_remove
                .iter()
                .all(|item| item.reason == RelayRepairReason::ExcessCount)
        );

        // NIP-65 with 9 read-only relays followed by 1 sole write-only relay:
        // trimming to 8 must keep the sole write relay rather than dropping it.
        let mut nip65_tags: Vec<Vec<String>> = (0..9)
            .map(|idx| tag(&["r", &format!("wss://read-{idx}.example"), "read"]))
            .collect();
        nip65_tags.push(tag(&["r", "wss://sole-write.example", "write"]));
        let nip65 =
            RelayRepairInput::from_signed_tags(RelayListKind::Nip65, nip65_tags, defaults());
        let proposal = plan_relay_repair(&nip65);
        assert_eq!(proposal.resulting_endpoints.len(), DEFAULT_NIP65_TARGET_MAX);
        assert!(
            proposal
                .resulting_endpoints
                .contains(&"wss://sole-write.example".to_owned())
        );
        let removed: Vec<&str> = proposal
            .relays_to_remove
            .iter()
            .map(|item| item.endpoint.as_str())
            .collect();
        assert_eq!(
            removed,
            vec!["wss://read-8.example", "wss://read-7.example"]
        );

        // NIP-65 with only read relays at target_max (8) trims 1 read relay and
        // adds 1 default write relay so both read and write are covered within bounds.
        let eight_reads: Vec<Vec<String>> = (0..8)
            .map(|idx| tag(&["r", &format!("wss://read-{idx}.example"), "read"]))
            .collect();
        let missing_write =
            RelayRepairInput::from_signed_tags(RelayListKind::Nip65, eight_reads, defaults());
        let proposal = plan_relay_repair(&missing_write);
        assert_eq!(proposal.resulting_endpoints.len(), DEFAULT_NIP65_TARGET_MAX);
        assert_eq!(proposal.relays_to_remove.len(), 1);
        assert_eq!(
            proposal.relays_to_remove[0].endpoint,
            "wss://read-7.example"
        );
        assert_eq!(proposal.relays_to_add.len(), 1);
        assert_eq!(
            proposal.relays_to_add[0].endpoint,
            "wss://default-a.example"
        );
        assert_eq!(proposal.relays_to_add[0].capability, RelayCapability::Write);
    }

    /// Canonical NIP-65 input builder collapses dual-role relays into unmarked
    /// `r` tags and plans repairs end-to-end (including reusing an already-retained
    /// default to restore a missing marker without adding a duplicate endpoint).
    #[test]
    fn nip65_canonical_input_and_role_restoration() {
        let tags = tags_from_nip65_relays(
            &[
                "wss://BOTH.example/".into(),
                "wss://read-only.example".into(),
            ],
            &[
                "wss://both.example".into(),
                "wss://write-only.example/".into(),
            ],
        );
        assert_eq!(
            tags,
            vec![
                tag(&["r", "wss://both.example"]),
                tag(&["r", "wss://read-only.example", "read"]),
                tag(&["r", "wss://write-only.example", "write"]),
            ]
        );

        // Removing the sole write relay restores write coverage by upgrading the
        // already-retained default-a read relay instead of adding an extra relay.
        let input = RelayRepairInput::from_nip65_relays(
            &["wss://default-a.example/".into()],
            &["wss://bad-write.example".into()],
            defaults(),
        )
        .with_diagnosis("wss://bad-write.example", RelayRepairReason::Failing);
        let proposal = plan_relay_repair(&input);
        assert_eq!(proposal.relays_to_remove.len(), 1);
        assert_eq!(
            proposal.relays_to_remove[0].endpoint,
            "wss://bad-write.example"
        );
        assert_eq!(proposal.relays_to_add.len(), 1);
        assert_eq!(
            proposal.relays_to_add[0].endpoint,
            "wss://default-a.example"
        );
        assert_eq!(proposal.relays_to_add[0].capability, RelayCapability::Write);
        assert_eq!(
            proposal.resulting_tags,
            vec![
                tag(&["r", "wss://default-a.example", "read"]),
                tag(&["r", "wss://default-a.example", "write"]),
            ]
        );
        assert_eq!(
            proposal.resulting_endpoints,
            vec!["wss://default-a.example"]
        );

        // Single healthy unmarked NIP-65 relay meets the NIP-65 default floor (1) -> no-op.
        let single_unmarked = RelayRepairInput::from_nip65_relays(
            &["wss://only.example".into()],
            &["wss://only.example/".into()],
            defaults(),
        );
        assert!(plan_relay_repair(&single_unmarked).is_no_op());
    }

    /// Duplicate tags with varying casing/trailing slashes collapse to a single
    /// removal summary while removing every matching tag occurrence, and explicit
    /// `ExcessCount` hints only break ties when over `target_max`.
    #[test]
    fn duplicate_tag_dedup_and_explicit_excess_count_tie_break() {
        let dup_tags = vec![
            tag(&["relay", "wss://BAD.Example/"]),
            tag(&["relay", "wss://bad.example"]),
            tag(&["relay", "wss://good.example"]),
        ];
        let input = RelayRepairInput::from_signed_tags(RelayListKind::Inbox, dup_tags, defaults())
            .with_diagnosis(
                "wss://bad.example",
                RelayRepairReason::PersistentlyUnreachable,
            );
        let proposal = plan_relay_repair(&input);
        assert_eq!(proposal.relays_to_remove.len(), 1);
        assert_eq!(proposal.relays_to_remove[0].endpoint, "wss://bad.example");
        let removed_tags = proposal
            .tag_changes
            .iter()
            .filter(|change| change.disposition == RelayTagDisposition::Removed)
            .count();
        assert_eq!(removed_tags, 2);
        assert_eq!(
            proposal.resulting_endpoints,
            vec!["wss://good.example", "wss://default-a.example"]
        );

        // Explicit ExcessCount never trims a list already within target_max.
        let within_target = RelayRepairInput::from_inbox_relays(
            &["wss://good-1.example".into(), "wss://good-2.example".into()],
            defaults(),
        )
        .with_diagnosis("wss://good-1.example", RelayRepairReason::ExcessCount);
        assert!(plan_relay_repair(&within_target).is_no_op());

        // Over target_max, an explicitly flagged ExcessCount relay is trimmed first.
        let over_target = RelayRepairInput::from_inbox_relays(
            &[
                "wss://flagged.example".into(),
                "wss://good-2.example".into(),
                "wss://good-3.example".into(),
                "wss://good-4.example".into(),
                "wss://good-5.example".into(),
            ],
            Vec::new(),
        )
        .with_diagnosis("wss://flagged.example", RelayRepairReason::ExcessCount);
        let proposal = plan_relay_repair(&over_target);
        assert_eq!(proposal.relays_to_remove.len(), 1);
        assert_eq!(
            proposal.relays_to_remove[0].endpoint,
            "wss://flagged.example"
        );
        assert_eq!(
            proposal.relays_to_remove[0].reason,
            RelayRepairReason::ExcessCount
        );
    }

    /// Fault removal on NIP-65 never drops the last usable read or write route
    /// when no clean deployment default can restore that role; when multiple
    /// faulty relays serve the uncovered role, the least-severe non-refused
    /// relay is spared.
    #[test]
    fn nip65_fault_removal_preserves_last_usable_read_and_write_role_without_defaults() {
        // Missing write direction: healthy read-only + failing write-only, no defaults.
        let missing_write = RelayRepairInput::from_signed_tags(
            RelayListKind::Nip65,
            vec![
                tag(&["r", "wss://good-read.example", "read"]),
                tag(&["r", "wss://failing-write.example", "write"]),
                tag(&["r", "wss://retired-write.example", "write"]),
                tag(&["r", "wss://high-pow-write.example", "write"]),
            ],
            Vec::new(),
        )
        .with_diagnosis("wss://failing-write.example", RelayRepairReason::Failing)
        .with_diagnosis("wss://retired-write.example", RelayRepairReason::Retired)
        .with_diagnosis(
            "wss://high-pow-write.example",
            RelayRepairReason::RequiresHighPow,
        );
        let proposal = plan_relay_repair(&missing_write);
        assert_eq!(
            proposal.resulting_endpoints,
            vec!["wss://good-read.example", "wss://high-pow-write.example"]
        );
        let removed: Vec<&str> = proposal
            .relays_to_remove
            .iter()
            .map(|item| item.endpoint.as_str())
            .collect();
        assert_eq!(
            removed,
            vec!["wss://retired-write.example", "wss://failing-write.example"]
        );

        // Missing read direction: healthy write-only + failing read-only, no defaults.
        let missing_read = RelayRepairInput::from_signed_tags(
            RelayListKind::Nip65,
            vec![
                tag(&["r", "wss://failing-read.example", "read"]),
                tag(&["r", "wss://good-write.example", "write"]),
            ],
            Vec::new(),
        )
        .with_diagnosis("wss://failing-read.example", RelayRepairReason::Failing);
        let proposal = plan_relay_repair(&missing_read);
        assert!(proposal.is_no_op());
        assert_eq!(
            proposal.resulting_endpoints,
            vec!["wss://failing-read.example", "wss://good-write.example"]
        );

        // With a clean default available, the failing write relay IS removed and
        // replaced atomically by the default with a `write` marker.
        let with_default = RelayRepairInput::from_signed_tags(
            RelayListKind::Nip65,
            vec![
                tag(&["r", "wss://good-read.example", "read"]),
                tag(&["r", "wss://failing-write.example", "write"]),
            ],
            defaults(),
        )
        .with_diagnosis("wss://failing-write.example", RelayRepairReason::Failing);
        let proposal = plan_relay_repair(&with_default);
        assert_eq!(proposal.relays_to_remove.len(), 1);
        assert_eq!(
            proposal.relays_to_remove[0].endpoint,
            "wss://failing-write.example"
        );
        assert_eq!(proposal.relays_to_add.len(), 1);
        assert_eq!(
            proposal.relays_to_add[0].endpoint,
            "wss://default-a.example"
        );
        assert_eq!(proposal.relays_to_add[0].capability, RelayCapability::Write);
    }

    /// Even with `min_healthy: 0`, removing faulty relays from a non-empty list
    /// never empties the resulting list when a clean default is available.
    #[test]
    fn min_healthy_zero_still_enforces_non_empty_result() {
        let zero_min_bounds = RelayRepairBounds {
            min_healthy: 0,
            target_max: DEFAULT_INBOX_TARGET_MAX,
            hard_cap: HARD_RELAY_CAP,
        };

        let inbox =
            RelayRepairInput::from_inbox_relays(&["wss://failing.example".into()], defaults())
                .with_bounds(zero_min_bounds)
                .with_diagnosis("wss://failing.example", RelayRepairReason::Failing);
        let proposal = plan_relay_repair(&inbox);
        assert_eq!(proposal.relays_to_remove.len(), 1);
        assert_eq!(proposal.relays_to_add.len(), 1);
        assert_eq!(
            proposal.resulting_endpoints,
            vec!["wss://default-a.example"]
        );

        let nip65 = RelayRepairInput::from_signed_tags(
            RelayListKind::Nip65,
            vec![tag(&["r", "wss://failing.example"])],
            defaults(),
        )
        .with_bounds(zero_min_bounds)
        .with_diagnosis("wss://failing.example", RelayRepairReason::Failing);
        let proposal = plan_relay_repair(&nip65);
        assert_eq!(proposal.relays_to_remove.len(), 1);
        assert_eq!(proposal.relays_to_add.len(), 1);
        assert_eq!(
            proposal.resulting_endpoints,
            vec!["wss://default-a.example"]
        );

        // Already-empty list with min_healthy: 0 stays a clean no-op.
        let empty_inbox =
            RelayRepairInput::from_inbox_relays(&[], defaults()).with_bounds(zero_min_bounds);
        assert!(plan_relay_repair(&empty_inbox).is_no_op());
    }

    /// Debug formatting redacts relay URLs and raw tag values.
    #[test]
    fn debug_formatting_redacts_relay_urls() {
        let input = RelayRepairInput::from_inbox_relays(
            &["wss://secret-relay.example".into()],
            vec!["wss://secret-default.example".into()],
        )
        .with_diagnosis("wss://secret-relay.example", RelayRepairReason::Failing);
        let proposal = plan_relay_repair(&input);

        let input_debug = format!("{input:?}");
        let proposal_debug = format!("{proposal:?}");
        assert!(!input_debug.contains("secret-relay.example"));
        assert!(!input_debug.contains("secret-default.example"));
        assert!(!proposal_debug.contains("secret-relay.example"));
        assert!(!proposal_debug.contains("secret-default.example"));

        let public_proposal = RelayRepairProposal {
            proposal_id: "prop-1".into(),
            scope: RelayRepairScope::All,
            mode: RelayRepairMode::Applicable,
            base_inbox_event_id: Some("ev-inbox".into()),
            base_nip65_event_id: Some("ev-nip65".into()),
            base_inbox_created_at: Some(100),
            base_nip65_created_at: Some(200),
            inbox_changes: vec![RelayRepairTagChange {
                disposition: RelayRepairTagDisposition::Removed,
                raw_fields: vec!["relay".into(), "wss://secret-relay.example".into()],
                url: Some("wss://secret-relay.example".into()),
                roles: vec![RelayRole::Inbox],
                reason: Some(RelayRepairReason::Retired),
            }],
            nip65_changes: Vec::new(),
            adding: vec![RelayRepairEntry {
                url: "wss://secret-default.example".into(),
                roles: vec![RelayRole::Inbox],
                reason: Some(RelayRepairReason::RestoresMinimumRedundancy),
            }],
            removing: Vec::new(),
            retaining: Vec::new(),
        };
        let public_debug = format!("{public_proposal:?}");
        assert!(!public_debug.contains("secret-relay.example"));
        assert!(!public_debug.contains("secret-default.example"));
        assert!(!public_debug.contains("ev-inbox"));
        assert!(!public_debug.contains("ev-nip65"));

        let outcome = RelayRepairApplyOutcome {
            inbox_published: true,
            nip65_published: false,
            inbox_event_id: Some("secret-event-id".into()),
            nip65_event_id: None,
            inbox_error: None,
            nip65_error: Some("publish".into()),
            health: AccountRelayHealth {
                inbox_list: crate::RelayListPresence::Published,
                falls_back_to_defaults: false,
                highest_severity: None,
                active_highest_severity: None,
                rows: Vec::new(),
                warnings: Vec::new(),
            },
        };
        let outcome_debug = format!("{outcome:?}");
        assert!(!outcome_debug.contains("secret-event-id"));
    }

    fn make_list_state(
        kind: u64,
        created_at: u64,
        event_id: &str,
        raw_tags: Vec<Vec<String>>,
        content: &str,
    ) -> AccountRelayListState {
        let mut relays = Vec::new();
        let mut read_relays = Vec::new();
        let mut write_relays = Vec::new();
        for t in &raw_tags {
            if kind == KIND_MARMOT_INBOX_RELAY_LIST
                && t.first().map(String::as_str) == Some("relay")
                && let Some(url) = t.get(1)
            {
                relays.push(url.clone());
            } else if kind == KIND_NIP65_RELAY_LIST
                && t.first().map(String::as_str) == Some("r")
                && let Some(url) = t.get(1)
            {
                relays.push(url.clone());
                match t.get(2).map(String::as_str) {
                    Some("read") => read_relays.push(url.clone()),
                    Some("write") => write_relays.push(url.clone()),
                    _ => {
                        read_relays.push(url.clone());
                        write_relays.push(url.clone());
                    }
                }
            }
        }
        AccountRelayListState {
            kind,
            created_at,
            relays,
            read_relays,
            write_relays,
            event_id: Some(event_id.to_owned()),
            raw_tags: Some(raw_tags),
            content: Some(content.to_owned()),
            raw_event_truncated: false,
        }
    }

    fn healthy_row(url: &str, roles: Vec<RelayRole>) -> RelayHealthRow {
        RelayHealthRow {
            url: url.to_owned(),
            roles,
            state: RelayHealthState::Healthy,
            fault: None,
            liveness: crate::RelayLivenessStatus::Connected,
            checked_at_unix: Some(1_000),
            checking: false,
            last_healthy_unix: Some(1_000),
            unhealthy_since_unix: None,
            consecutive_failures: 0,
            capabilities: RelayCapabilitiesSummary::default(),
        }
    }

    fn no_default_caps(_: &str) -> RelayCapabilitiesSummary {
        RelayCapabilitiesSummary::default()
    }

    fn account_plan_health(rows: Vec<RelayHealthRow>) -> AccountRelayHealth {
        AccountRelayHealth {
            inbox_list: crate::RelayListPresence::Published,
            falls_back_to_defaults: false,
            highest_severity: None,
            active_highest_severity: None,
            rows,
            warnings: Vec::new(),
        }
    }

    #[test]
    fn account_planner_nip65_only_succeeds_with_single_inbox_relay() {
        let mut status = AccountRelayListStatus::empty();
        status.inbox = make_list_state(
            KIND_MARMOT_INBOX_RELAY_LIST,
            100,
            "inbox-ev-1",
            vec![tag(&["relay", "wss://single-inbox.example"])],
            "",
        );
        status.nip65 = make_list_state(
            KIND_NIP65_RELAY_LIST,
            200,
            "nip65-ev-1",
            vec![
                tag(&["r", "wss://good-nip65.example"]),
                tag(&["r", "wss://bad-nip65.example", "write"]),
                tag(&["client", "whitenoise"]),
            ],
            "keep-my-content",
        );
        let health = account_plan_health(vec![
            healthy_row("wss://single-inbox.example", vec![RelayRole::Inbox]),
            healthy_row(
                "wss://good-nip65.example",
                vec![RelayRole::Read, RelayRole::Write],
            ),
            RelayHealthRow {
                url: "wss://bad-nip65.example".into(),
                roles: vec![RelayRole::Write],
                state: RelayHealthState::NotAllowed,
                fault: Some(RelayHealthFault::Retired),
                liveness: crate::RelayLivenessStatus::Offline,
                checked_at_unix: Some(1_000),
                checking: false,
                last_healthy_unix: None,
                unhealthy_since_unix: Some(100),
                consecutive_failures: 5,
                capabilities: RelayCapabilitiesSummary::default(),
            },
        ]);

        let planned = plan_account_relay_repair(
            &status,
            &health,
            &CheckSnapshot::default(),
            &[],
            no_default_caps,
            RelayRepairScope::Nip65Only,
            2_000,
        );
        assert_eq!(planned.proposal.mode, RelayRepairMode::Applicable);
        assert_eq!(planned.proposal.base_inbox_event_id, None);
        assert_eq!(
            planned.proposal.base_nip65_event_id.as_deref(),
            Some("nip65-ev-1")
        );
        assert!(planned.inbox_event.is_none());
        let nip65 = planned
            .nip65_event
            .expect("nip65 replacement should be built");
        assert_eq!(nip65.content, "keep-my-content");
        assert_eq!(
            nip65.tags,
            vec![
                tag(&["r", "wss://good-nip65.example"]),
                tag(&["client", "whitenoise"]),
            ]
        );
        assert_eq!(planned.proposal.removing.len(), 1);
        assert_eq!(planned.proposal.removing[0].url, "wss://bad-nip65.example");
        assert_eq!(
            planned.proposal.removing[0].reason,
            Some(RelayRepairReason::Retired)
        );
    }

    #[test]
    fn account_planner_enforces_two_inbox_relay_floor_and_falls_back_to_manual_review() {
        let mut status = AccountRelayListStatus::empty();
        status.inbox = make_list_state(
            KIND_MARMOT_INBOX_RELAY_LIST,
            100,
            "inbox-ev-1",
            vec![tag(&["relay", "wss://bad-inbox.example"])],
            "",
        );
        let health = account_plan_health(vec![RelayHealthRow {
            url: "wss://bad-inbox.example".into(),
            roles: vec![RelayRole::Inbox],
            state: RelayHealthState::NotAllowed,
            fault: Some(RelayHealthFault::Retired),
            liveness: crate::RelayLivenessStatus::Offline,
            checked_at_unix: Some(1_000),
            checking: false,
            last_healthy_unix: None,
            unhealthy_since_unix: Some(100),
            consecutive_failures: 3,
            capabilities: RelayCapabilitiesSummary::default(),
        }]);

        // Only 1 allowed default -> cannot satisfy >= 2 inbox relay floor -> ManualReview.
        let one_default = plan_account_relay_repair(
            &status,
            &health,
            &CheckSnapshot::default(),
            &["wss://default-a.example".into()],
            no_default_caps,
            RelayRepairScope::InboxOnly,
            2_000,
        );
        assert_eq!(one_default.proposal.mode, RelayRepairMode::ManualReview);
        assert!(one_default.inbox_event.is_none());

        // With 2 allowed defaults -> Applicable with 2 inbox relays.
        let two_defaults = plan_account_relay_repair(
            &status,
            &health,
            &CheckSnapshot::default(),
            &[
                "wss://default-a.example".into(),
                "wss://default-b.example".into(),
            ],
            no_default_caps,
            RelayRepairScope::InboxOnly,
            2_000,
        );
        assert_eq!(two_defaults.proposal.mode, RelayRepairMode::Applicable);
        let inbox = two_defaults
            .inbox_event
            .expect("inbox replacement should satisfy >= 2 floor");
        assert_eq!(
            inbox.tags,
            vec![
                tag(&["relay", "wss://default-a.example"]),
                tag(&["relay", "wss://default-b.example"]),
            ]
        );
    }

    #[test]
    fn account_planner_requires_manual_review_on_truncated_or_future_dated_events() {
        let mut status = AccountRelayListStatus::empty();
        status.inbox = make_list_state(
            KIND_MARMOT_INBOX_RELAY_LIST,
            100,
            "inbox-ev-trunc",
            vec![tag(&["relay", "wss://bad-inbox.example"])],
            "",
        );
        status.inbox.raw_event_truncated = true;
        let health = account_plan_health(vec![RelayHealthRow {
            url: "wss://bad-inbox.example".into(),
            roles: vec![RelayRole::Inbox],
            state: RelayHealthState::Failing,
            fault: Some(RelayHealthFault::PaymentRequired),
            liveness: crate::RelayLivenessStatus::Offline,
            checked_at_unix: Some(1_000),
            checking: false,
            last_healthy_unix: None,
            unhealthy_since_unix: Some(100),
            consecutive_failures: 2,
            capabilities: RelayCapabilitiesSummary::default(),
        }]);
        let truncated = plan_account_relay_repair(
            &status,
            &health,
            &CheckSnapshot::default(),
            &defaults(),
            no_default_caps,
            RelayRepairScope::InboxOnly,
            2_000,
        );
        assert_eq!(truncated.proposal.mode, RelayRepairMode::ManualReview);
        assert!(truncated.inbox_event.is_none());

        // Legacy pre-upgrade cache row (created_at > 0, raw_tags == None) must
        // require ManualReview rather than silently dropping unknown tags/content.
        let mut legacy_status = AccountRelayListStatus::empty();
        legacy_status.inbox.created_at = 100;
        legacy_status.inbox.relays = vec!["wss://bad-inbox.example".into()];
        let legacy = plan_account_relay_repair(
            &legacy_status,
            &health,
            &CheckSnapshot::default(),
            &defaults(),
            no_default_caps,
            RelayRepairScope::InboxOnly,
            2_000,
        );
        assert_eq!(legacy.proposal.mode, RelayRepairMode::ManualReview);
        assert!(legacy.inbox_event.is_none());

        // Future-dated event boundary: +300s is accepted (Applicable), +301s
        // requires ManualReview (cannot safely replace within relay limits).
        status.inbox.raw_event_truncated = false;
        status.inbox.created_at = 2_000 + 300;
        let within_skew = plan_account_relay_repair(
            &status,
            &health,
            &CheckSnapshot::default(),
            &defaults(),
            no_default_caps,
            RelayRepairScope::InboxOnly,
            2_000,
        );
        assert_eq!(within_skew.proposal.mode, RelayRepairMode::Applicable);

        status.inbox.created_at = 2_000 + 301;
        let beyond_skew = plan_account_relay_repair(
            &status,
            &health,
            &CheckSnapshot::default(),
            &defaults(),
            no_default_caps,
            RelayRepairScope::InboxOnly,
            2_000,
        );
        assert_eq!(beyond_skew.proposal.mode, RelayRepairMode::ManualReview);
    }

    #[test]
    fn account_planner_enforces_eight_unique_relay_cap_across_all_scope() {
        let mut status = AccountRelayListStatus::empty();
        status.inbox = make_list_state(
            KIND_MARMOT_INBOX_RELAY_LIST,
            100,
            "inbox-ev-cap",
            vec![
                tag(&["relay", "wss://inbox-1.example"]),
                tag(&["relay", "wss://inbox-2.example"]),
                tag(&["relay", "wss://inbox-3.example"]),
                tag(&["relay", "wss://inbox-4.example"]),
            ],
            "",
        );
        status.nip65 = make_list_state(
            KIND_NIP65_RELAY_LIST,
            100,
            "nip65-ev-cap",
            vec![
                tag(&["r", "wss://nip65-1.example"]),
                tag(&["r", "wss://nip65-2.example"]),
                tag(&["r", "wss://nip65-3.example"]),
                tag(&["r", "wss://nip65-4.example"]),
                tag(&["r", "wss://nip65-5.example"]),
                tag(&["r", "wss://nip65-6.example"]),
            ],
            "",
        );
        let mut rows = Vec::new();
        for idx in 1..=4 {
            rows.push(healthy_row(
                &format!("wss://inbox-{idx}.example"),
                vec![RelayRole::Inbox],
            ));
        }
        for idx in 1..=6 {
            rows.push(healthy_row(
                &format!("wss://nip65-{idx}.example"),
                vec![RelayRole::Read, RelayRole::Write],
            ));
        }
        let planned = plan_account_relay_repair(
            &status,
            &account_plan_health(rows),
            &CheckSnapshot::default(),
            &defaults(),
            no_default_caps,
            RelayRepairScope::All,
            2_000,
        );
        assert_eq!(planned.proposal.mode, RelayRepairMode::Applicable);
        let mut unique = BTreeSet::new();
        if let Some(inbox) = &planned.inbox_event {
            for t in &inbox.tags {
                if t.first().map(String::as_str) == Some("relay") {
                    unique.insert(t[1].clone());
                }
            }
        } else {
            for r in &status.inbox.relays {
                unique.insert(r.clone());
            }
        }
        let mut nip65_kept = Vec::new();
        if let Some(nip65) = &planned.nip65_event {
            for t in &nip65.tags {
                if t.first().map(String::as_str) == Some("r") {
                    unique.insert(t[1].clone());
                    nip65_kept.push(t[1].clone());
                }
            }
        }
        assert_eq!(
            unique.len(),
            DEFAULT_NIP65_TARGET_MAX,
            "expected exactly {DEFAULT_NIP65_TARGET_MAX} unique relays, got {}",
            unique.len()
        );
        assert_eq!(
            nip65_kept,
            vec![
                "wss://nip65-1.example".to_string(),
                "wss://nip65-2.example".to_string(),
                "wss://nip65-3.example".to_string(),
                "wss://nip65-4.example".to_string(),
            ]
        );
        for removed in ["wss://nip65-5.example", "wss://nip65-6.example"] {
            assert!(
                planned.proposal.removing.iter().any(|entry| {
                    entry.url == removed && entry.reason == Some(RelayRepairReason::ExcessCount)
                }),
                "expected {removed} to be removed as ExcessCount"
            );
        }
    }

    #[test]
    fn account_planner_all_scope_combined_trim_removes_non_healthy_before_healthy() {
        let now = 20_000;
        let base_inbox_tags = vec![
            tag(&["relay", "wss://inbox-1.example"]),
            tag(&["relay", "wss://inbox-2.example"]),
            tag(&["relay", "wss://inbox-3.example"]),
            tag(&["relay", "wss://inbox-4.example"]),
        ];
        let base_inbox_rows: Vec<RelayHealthRow> = (1..=4)
            .map(|idx| {
                healthy_row(
                    &format!("wss://inbox-{idx}.example"),
                    vec![RelayRole::Inbox],
                )
            })
            .collect();

        // Case 1: 4 healthy inbox + 9 distinct unmarked NIP-65 (8 healthy + 1 unchecked).
        let mut status_unchecked = AccountRelayListStatus::empty();
        status_unchecked.inbox = make_list_state(
            KIND_MARMOT_INBOX_RELAY_LIST,
            100,
            "inbox-ev-comb-1",
            base_inbox_tags.clone(),
            "",
        );
        let mut nip65_tags_1 = vec![tag(&["r", "wss://nip65-0-unchecked.example"])];
        let mut rows_1 = base_inbox_rows.clone();
        rows_1.push(RelayHealthRow {
            url: "wss://nip65-0-unchecked.example".into(),
            roles: vec![RelayRole::Read, RelayRole::Write],
            state: RelayHealthState::Unchecked,
            fault: None,
            liveness: crate::RelayLivenessStatus::Unknown,
            checked_at_unix: None,
            checking: false,
            last_healthy_unix: None,
            unhealthy_since_unix: None,
            consecutive_failures: 0,
            capabilities: RelayCapabilitiesSummary::default(),
        });
        for idx in 1..=8 {
            let url = format!("wss://nip65-{idx}.example");
            nip65_tags_1.push(tag(&["r", &url]));
            rows_1.push(healthy_row(&url, vec![RelayRole::Read, RelayRole::Write]));
        }
        status_unchecked.nip65 = make_list_state(
            KIND_NIP65_RELAY_LIST,
            100,
            "nip65-ev-comb-1",
            nip65_tags_1,
            "",
        );

        let planned_1 = plan_account_relay_repair(
            &status_unchecked,
            &account_plan_health(rows_1),
            &CheckSnapshot::default(),
            &defaults(),
            no_default_caps,
            RelayRepairScope::All,
            now,
        );
        assert_eq!(planned_1.proposal.mode, RelayRepairMode::Applicable);
        assert!(planned_1.proposal.removing.iter().any(|entry| {
            entry.url == "wss://nip65-0-unchecked.example"
                && entry.reason == Some(RelayRepairReason::ExcessCount)
        }));
        let kept_1: Vec<String> = planned_1
            .nip65_event
            .as_ref()
            .expect("nip65 event planned")
            .tags
            .iter()
            .filter(|t| t.first().map(String::as_str) == Some("r"))
            .map(|t| t[1].clone())
            .collect();
        assert_eq!(
            kept_1,
            vec![
                "wss://nip65-1.example".to_string(),
                "wss://nip65-2.example".to_string(),
                "wss://nip65-3.example".to_string(),
                "wss://nip65-4.example".to_string(),
            ]
        );
        let unique_1: BTreeSet<String> = status_unchecked
            .inbox
            .relays
            .iter()
            .cloned()
            .chain(kept_1.iter().cloned())
            .collect();
        assert_eq!(unique_1.len(), DEFAULT_NIP65_TARGET_MAX);

        // Case 2: 4 healthy inbox + 12 distinct unmarked NIP-65 (8 healthy + 4 non-persistent Suspected).
        let mut status_suspected = AccountRelayListStatus::empty();
        status_suspected.inbox = make_list_state(
            KIND_MARMOT_INBOX_RELAY_LIST,
            100,
            "inbox-ev-comb-2",
            base_inbox_tags,
            "",
        );
        let mut nip65_tags_2 = Vec::new();
        let mut rows_2 = base_inbox_rows;
        let suspected_urls: Vec<String> = (1..=4)
            .map(|idx| format!("wss://nip65-0-suspected-{idx}.example"))
            .collect();
        for url in &suspected_urls {
            nip65_tags_2.push(tag(&["r", url]));
            rows_2.push(RelayHealthRow {
                url: url.clone(),
                roles: vec![RelayRole::Read, RelayRole::Write],
                state: RelayHealthState::Suspected,
                fault: None,
                liveness: crate::RelayLivenessStatus::Unknown,
                checked_at_unix: Some(now - 60),
                checking: false,
                last_healthy_unix: Some(now - 3_600),
                unhealthy_since_unix: Some(now - 600),
                consecutive_failures: 1,
                capabilities: RelayCapabilitiesSummary::default(),
            });
        }
        for idx in 1..=8 {
            let url = format!("wss://nip65-{idx}.example");
            nip65_tags_2.push(tag(&["r", &url]));
            rows_2.push(healthy_row(&url, vec![RelayRole::Read, RelayRole::Write]));
        }
        status_suspected.nip65 = make_list_state(
            KIND_NIP65_RELAY_LIST,
            100,
            "nip65-ev-comb-2",
            nip65_tags_2,
            "",
        );

        let planned_2 = plan_account_relay_repair(
            &status_suspected,
            &account_plan_health(rows_2),
            &CheckSnapshot::default(),
            &defaults(),
            no_default_caps,
            RelayRepairScope::All,
            now,
        );
        assert_eq!(planned_2.proposal.mode, RelayRepairMode::Applicable);
        for url in &suspected_urls {
            assert!(
                planned_2.proposal.removing.iter().any(|entry| {
                    entry.url == *url && entry.reason == Some(RelayRepairReason::ExcessCount)
                }),
                "expected suspected relay {url} to be removed as ExcessCount"
            );
        }
        let kept_2: Vec<String> = planned_2
            .nip65_event
            .as_ref()
            .expect("nip65 event planned")
            .tags
            .iter()
            .filter(|t| t.first().map(String::as_str) == Some("r"))
            .map(|t| t[1].clone())
            .collect();
        assert_eq!(
            kept_2,
            vec![
                "wss://nip65-1.example".to_string(),
                "wss://nip65-2.example".to_string(),
                "wss://nip65-3.example".to_string(),
                "wss://nip65-4.example".to_string(),
            ]
        );
        let unique_2: BTreeSet<String> = status_suspected
            .inbox
            .relays
            .iter()
            .cloned()
            .chain(kept_2.iter().cloned())
            .collect();
        assert_eq!(unique_2.len(), DEFAULT_NIP65_TARGET_MAX);
    }

    #[test]
    fn account_planner_all_scope_combined_trim_does_not_restore_unchecked_shared_inbox_relay() {
        let shared = "wss://shared-unchecked.example";
        let mut status = AccountRelayListStatus::empty();
        status.inbox = make_list_state(
            KIND_MARMOT_INBOX_RELAY_LIST,
            100,
            "inbox-ev-shared",
            vec![
                tag(&["relay", shared]),
                tag(&["relay", "wss://inbox-2.example"]),
                tag(&["relay", "wss://inbox-3.example"]),
                tag(&["relay", "wss://inbox-4.example"]),
            ],
            "",
        );
        let mut nip65_tags = vec![tag(&["r", shared])];
        let mut rows = vec![
            RelayHealthRow {
                url: shared.into(),
                roles: vec![RelayRole::Inbox, RelayRole::Read, RelayRole::Write],
                state: RelayHealthState::Unchecked,
                fault: None,
                liveness: crate::RelayLivenessStatus::Unknown,
                checked_at_unix: None,
                checking: false,
                last_healthy_unix: None,
                unhealthy_since_unix: None,
                consecutive_failures: 0,
                capabilities: RelayCapabilitiesSummary::default(),
            },
            healthy_row("wss://inbox-2.example", vec![RelayRole::Inbox]),
            healthy_row("wss://inbox-3.example", vec![RelayRole::Inbox]),
            healthy_row("wss://inbox-4.example", vec![RelayRole::Inbox]),
        ];
        for idx in 1..=8 {
            let url = format!("wss://nip65-{idx}.example");
            nip65_tags.push(tag(&["r", &url]));
            rows.push(healthy_row(&url, vec![RelayRole::Read, RelayRole::Write]));
        }
        status.nip65 = make_list_state(
            KIND_NIP65_RELAY_LIST,
            100,
            "nip65-ev-shared",
            nip65_tags,
            "",
        );

        let planned = plan_account_relay_repair(
            &status,
            &account_plan_health(rows),
            &CheckSnapshot::default(),
            &defaults(),
            no_default_caps,
            RelayRepairScope::All,
            2_000,
        );
        assert_eq!(planned.proposal.mode, RelayRepairMode::Applicable);
        let nip65_kept: Vec<String> = planned
            .nip65_event
            .as_ref()
            .expect("nip65 event planned")
            .tags
            .iter()
            .filter(|t| t.first().map(String::as_str) == Some("r"))
            .map(|t| t[1].clone())
            .collect();
        assert!(
            !nip65_kept.iter().any(|url| url == shared),
            "unchecked shared inbox relay must not be restored into NIP-65"
        );
        assert_eq!(
            nip65_kept,
            vec![
                "wss://nip65-1.example".to_string(),
                "wss://nip65-2.example".to_string(),
                "wss://nip65-3.example".to_string(),
                "wss://nip65-4.example".to_string(),
            ]
        );
        let unique: BTreeSet<String> = status
            .inbox
            .relays
            .iter()
            .cloned()
            .chain(nip65_kept.iter().cloned())
            .collect();
        assert_eq!(unique.len(), DEFAULT_NIP65_TARGET_MAX);
    }

    #[test]
    fn account_planner_excess_trim_prefers_unchecked_default_over_healthy_custom_and_reverse_lex_url()
     {
        // 4 confirmed-healthy custom inbox relays + 1 unchecked deployment default:
        // trimming to 4 must remove the unchecked default, never a healthy custom relay.
        let mut status = AccountRelayListStatus::empty();
        status.inbox = make_list_state(
            KIND_MARMOT_INBOX_RELAY_LIST,
            100,
            "inbox-ev-excess-1",
            vec![
                tag(&["relay", "wss://default-a.example"]),
                tag(&["relay", "wss://custom-1.example"]),
                tag(&["relay", "wss://custom-2.example"]),
                tag(&["relay", "wss://custom-3.example"]),
                tag(&["relay", "wss://custom-4.example"]),
            ],
            "",
        );
        let health = account_plan_health(vec![
            RelayHealthRow {
                url: "wss://default-a.example".into(),
                roles: vec![RelayRole::Inbox],
                state: RelayHealthState::Unchecked,
                fault: None,
                liveness: crate::RelayLivenessStatus::Unknown,
                checked_at_unix: None,
                checking: false,
                last_healthy_unix: None,
                unhealthy_since_unix: None,
                consecutive_failures: 0,
                capabilities: RelayCapabilitiesSummary::default(),
            },
            healthy_row("wss://custom-1.example", vec![RelayRole::Inbox]),
            healthy_row("wss://custom-2.example", vec![RelayRole::Inbox]),
            healthy_row("wss://custom-3.example", vec![RelayRole::Inbox]),
            healthy_row("wss://custom-4.example", vec![RelayRole::Inbox]),
        ]);
        let planned = plan_account_relay_repair(
            &status,
            &health,
            &CheckSnapshot::default(),
            &defaults(),
            no_default_caps,
            RelayRepairScope::InboxOnly,
            2_000,
        );
        assert_eq!(planned.proposal.mode, RelayRepairMode::Applicable);
        assert_eq!(planned.proposal.removing.len(), 1);
        assert_eq!(planned.proposal.removing[0].url, "wss://default-a.example");
        assert_eq!(
            planned.proposal.removing[0].reason,
            Some(RelayRepairReason::ExcessCount)
        );

        // When all 5 relays are confirmed healthy, reverse-lexicographical URL
        // tie-breaking removes `wss://z-first.example` even if declared first.
        status.inbox = make_list_state(
            KIND_MARMOT_INBOX_RELAY_LIST,
            100,
            "inbox-ev-excess-2",
            vec![
                tag(&["relay", "wss://z-first.example"]),
                tag(&["relay", "wss://a-second.example"]),
                tag(&["relay", "wss://b-third.example"]),
                tag(&["relay", "wss://c-fourth.example"]),
                tag(&["relay", "wss://d-fifth.example"]),
            ],
            "",
        );
        let all_healthy = account_plan_health(vec![
            healthy_row("wss://z-first.example", vec![RelayRole::Inbox]),
            healthy_row("wss://a-second.example", vec![RelayRole::Inbox]),
            healthy_row("wss://b-third.example", vec![RelayRole::Inbox]),
            healthy_row("wss://c-fourth.example", vec![RelayRole::Inbox]),
            healthy_row("wss://d-fifth.example", vec![RelayRole::Inbox]),
        ]);
        let tied = plan_account_relay_repair(
            &status,
            &all_healthy,
            &CheckSnapshot::default(),
            &[],
            no_default_caps,
            RelayRepairScope::InboxOnly,
            2_000,
        );
        assert_eq!(tied.proposal.mode, RelayRepairMode::Applicable);
        assert_eq!(tied.proposal.removing.len(), 1);
        assert_eq!(tied.proposal.removing[0].url, "wss://z-first.example");
    }

    #[test]
    fn account_planner_diagnoses_nip11_faults_with_strict_tier_and_tiebreak_ordering() {
        let mut status = AccountRelayListStatus::empty();
        status.inbox = make_list_state(
            KIND_MARMOT_INBOX_RELAY_LIST,
            100,
            "inbox-ev-nip11",
            vec![
                tag(&["relay", "wss://good-1.example"]),
                tag(&["relay", "wss://good-2.example"]),
                tag(&["relay", "wss://small-96k.example"]),
                tag(&["relay", "wss://small-32k.example"]),
                tag(&["relay", "wss://restrict-auth.example"]),
                tag(&["relay", "wss://restrict-writes.example"]),
                tag(&["relay", "wss://restrict-pay.example"]),
                tag(&["relay", "wss://pow-23.example"]),
                tag(&["relay", "wss://pow-28.example"]),
            ],
            "",
        );
        status.nip65 = make_list_state(
            KIND_NIP65_RELAY_LIST,
            100,
            "nip65-ev-nip11",
            vec![
                tag(&["r", "wss://nip65-auth-kept.example"]),
                tag(&["r", "wss://nip65-small.example"]),
                tag(&["r", "wss://nip65-pow.example"]),
            ],
            "",
        );

        let with_caps = |url: &str, roles: Vec<RelayRole>, caps: RelayCapabilitiesSummary| {
            let mut row = healthy_row(url, roles);
            row.capabilities = caps;
            row
        };
        let health = account_plan_health(vec![
            healthy_row("wss://good-1.example", vec![RelayRole::Inbox]),
            healthy_row("wss://good-2.example", vec![RelayRole::Inbox]),
            with_caps(
                "wss://small-96k.example",
                vec![RelayRole::Inbox],
                RelayCapabilitiesSummary {
                    nip11_status: crate::RelayNip11Status::Available,
                    effective_max_event_bytes: Some(96 * 1024),
                    ..RelayCapabilitiesSummary::default()
                },
            ),
            with_caps(
                "wss://small-32k.example",
                vec![RelayRole::Inbox],
                RelayCapabilitiesSummary {
                    nip11_status: crate::RelayNip11Status::Available,
                    effective_max_event_bytes: Some(32 * 1024),
                    ..RelayCapabilitiesSummary::default()
                },
            ),
            with_caps(
                "wss://restrict-auth.example",
                vec![RelayRole::Inbox],
                RelayCapabilitiesSummary {
                    nip11_status: crate::RelayNip11Status::Available,
                    auth_required: true,
                    ..RelayCapabilitiesSummary::default()
                },
            ),
            with_caps(
                "wss://restrict-writes.example",
                vec![RelayRole::Inbox],
                RelayCapabilitiesSummary {
                    nip11_status: crate::RelayNip11Status::Available,
                    restricted_writes: true,
                    ..RelayCapabilitiesSummary::default()
                },
            ),
            with_caps(
                "wss://restrict-pay.example",
                vec![RelayRole::Inbox],
                RelayCapabilitiesSummary {
                    nip11_status: crate::RelayNip11Status::Available,
                    payment_required: true,
                    ..RelayCapabilitiesSummary::default()
                },
            ),
            with_caps(
                "wss://pow-23.example",
                vec![RelayRole::Inbox],
                RelayCapabilitiesSummary {
                    nip11_status: crate::RelayNip11Status::Available,
                    min_pow_difficulty: Some(23),
                    ..RelayCapabilitiesSummary::default()
                },
            ),
            with_caps(
                "wss://pow-28.example",
                vec![RelayRole::Inbox],
                RelayCapabilitiesSummary {
                    nip11_status: crate::RelayNip11Status::Available,
                    min_pow_difficulty: Some(28),
                    ..RelayCapabilitiesSummary::default()
                },
            ),
            with_caps(
                "wss://nip65-auth-kept.example",
                vec![RelayRole::Read, RelayRole::Write],
                RelayCapabilitiesSummary {
                    nip11_status: crate::RelayNip11Status::Available,
                    auth_required: true,
                    ..RelayCapabilitiesSummary::default()
                },
            ),
            with_caps(
                "wss://nip65-small.example",
                vec![RelayRole::Read, RelayRole::Write],
                RelayCapabilitiesSummary {
                    nip11_status: crate::RelayNip11Status::Available,
                    effective_max_event_bytes: Some(48 * 1024),
                    ..RelayCapabilitiesSummary::default()
                },
            ),
            with_caps(
                "wss://nip65-pow.example",
                vec![RelayRole::Read, RelayRole::Write],
                RelayCapabilitiesSummary {
                    nip11_status: crate::RelayNip11Status::Available,
                    min_pow_difficulty: Some(25),
                    ..RelayCapabilitiesSummary::default()
                },
            ),
        ]);

        // Verify exact intra-tier removal ranking on InboxOnly via plan_relay_repair.
        let (inbox_input, _) = build_list_input(
            RelayListKind::Inbox,
            status.inbox.raw_tags.clone().unwrap(),
            &health,
            &CheckSnapshot::default(),
            &[],
            &no_default_caps,
            2_000,
        );
        let inbox_plan = plan_relay_repair(&inbox_input);
        let ranked: Vec<(&str, RelayRepairReason)> = inbox_plan
            .relays_to_remove
            .iter()
            .map(|r| (r.endpoint.as_str(), r.reason))
            .collect();
        assert_eq!(
            ranked,
            vec![
                (
                    "wss://small-32k.example",
                    RelayRepairReason::EventLimitTooSmall
                ),
                (
                    "wss://small-96k.example",
                    RelayRepairReason::EventLimitTooSmall
                ),
                (
                    "wss://restrict-pay.example",
                    RelayRepairReason::RestrictsSenders
                ),
                (
                    "wss://restrict-writes.example",
                    RelayRepairReason::RestrictsSenders
                ),
                (
                    "wss://restrict-auth.example",
                    RelayRepairReason::RestrictsSenders
                ),
                ("wss://pow-28.example", RelayRepairReason::RequiresHighPow),
                ("wss://pow-23.example", RelayRepairReason::RequiresHighPow),
            ]
        );

        // NIP-65 removes EventLimitTooSmall and RequiresHighPow, but retains
        // `auth_required` because sender restriction is Inbox-only per §6.
        let nip65_planned = plan_account_relay_repair(
            &status,
            &health,
            &CheckSnapshot::default(),
            &[],
            no_default_caps,
            RelayRepairScope::Nip65Only,
            2_000,
        );
        assert_eq!(nip65_planned.proposal.mode, RelayRepairMode::Applicable);
        assert_eq!(
            nip65_planned
                .nip65_event
                .as_ref()
                .unwrap()
                .resulting_endpoints,
            vec!["wss://nip65-auth-kept.example"]
        );
        assert_eq!(
            nip65_planned
                .proposal
                .removing
                .iter()
                .map(|e| (e.url.as_str(), e.reason))
                .collect::<Vec<_>>(),
            vec![
                (
                    "wss://nip65-small.example",
                    Some(RelayRepairReason::EventLimitTooSmall)
                ),
                (
                    "wss://nip65-pow.example",
                    Some(RelayRepairReason::RequiresHighPow)
                ),
            ]
        );

        // Public account proposal (`Scope::All`) must preserve worst-first
        // capability tie-breakers across both lists instead of sorting equal
        // reasons alphabetically (32 KiB < 48 KiB < 96 KiB; payment < writes <
        // auth; 28-bit > 25-bit > 23-bit).
        let all_planned = plan_account_relay_repair(
            &status,
            &health,
            &CheckSnapshot::default(),
            &[],
            no_default_caps,
            RelayRepairScope::All,
            2_000,
        );
        assert_eq!(all_planned.proposal.mode, RelayRepairMode::Applicable);
        assert_eq!(
            all_planned
                .proposal
                .removing
                .iter()
                .map(|e| (e.url.as_str(), e.reason))
                .collect::<Vec<_>>(),
            vec![
                (
                    "wss://small-32k.example",
                    Some(RelayRepairReason::EventLimitTooSmall)
                ),
                (
                    "wss://nip65-small.example",
                    Some(RelayRepairReason::EventLimitTooSmall)
                ),
                (
                    "wss://small-96k.example",
                    Some(RelayRepairReason::EventLimitTooSmall)
                ),
                (
                    "wss://restrict-pay.example",
                    Some(RelayRepairReason::RestrictsSenders)
                ),
                (
                    "wss://restrict-writes.example",
                    Some(RelayRepairReason::RestrictsSenders)
                ),
                (
                    "wss://restrict-auth.example",
                    Some(RelayRepairReason::RestrictsSenders)
                ),
                (
                    "wss://pow-28.example",
                    Some(RelayRepairReason::RequiresHighPow)
                ),
                (
                    "wss://nip65-pow.example",
                    Some(RelayRepairReason::RequiresHighPow)
                ),
                (
                    "wss://pow-23.example",
                    Some(RelayRepairReason::RequiresHighPow)
                ),
            ]
        );
    }

    #[test]
    fn account_planner_excess_trim_ranks_limited_headroom_and_moderate_pow_before_health_and_url() {
        let mut status = AccountRelayListStatus::empty();
        status.inbox = make_list_state(
            KIND_MARMOT_INBOX_RELAY_LIST,
            100,
            "inbox-ev-headroom-pow",
            vec![
                tag(&["relay", "wss://a-headroom-192k.example"]),
                tag(&["relay", "wss://b-headroom-384k.example"]),
                tag(&["relay", "wss://c-mod-pow-20.example"]),
                tag(&["relay", "wss://d-mod-pow-16.example"]),
                tag(&["relay", "wss://e-unchecked.example"]),
                tag(&["relay", "wss://f-healthy-1.example"]),
                tag(&["relay", "wss://g-healthy-2.example"]),
                tag(&["relay", "wss://h-healthy-3.example"]),
                tag(&["relay", "wss://i-healthy-4.example"]),
            ],
            "",
        );
        let with_caps = |url: &str, caps: RelayCapabilitiesSummary| {
            let mut row = healthy_row(url, vec![RelayRole::Inbox]);
            row.capabilities = caps;
            row
        };
        let mut unchecked = healthy_row("wss://e-unchecked.example", vec![RelayRole::Inbox]);
        unchecked.state = RelayHealthState::Unchecked;
        let health = account_plan_health(vec![
            with_caps(
                "wss://a-headroom-192k.example",
                RelayCapabilitiesSummary {
                    nip11_status: crate::RelayNip11Status::Available,
                    effective_max_event_bytes: Some(192 * 1024),
                    ..RelayCapabilitiesSummary::default()
                },
            ),
            with_caps(
                "wss://b-headroom-384k.example",
                RelayCapabilitiesSummary {
                    nip11_status: crate::RelayNip11Status::Available,
                    effective_max_event_bytes: Some(384 * 1024),
                    ..RelayCapabilitiesSummary::default()
                },
            ),
            with_caps(
                "wss://c-mod-pow-20.example",
                RelayCapabilitiesSummary {
                    nip11_status: crate::RelayNip11Status::Available,
                    min_pow_difficulty: Some(20),
                    ..RelayCapabilitiesSummary::default()
                },
            ),
            with_caps(
                "wss://d-mod-pow-16.example",
                RelayCapabilitiesSummary {
                    nip11_status: crate::RelayNip11Status::Available,
                    min_pow_difficulty: Some(16),
                    ..RelayCapabilitiesSummary::default()
                },
            ),
            unchecked,
            healthy_row("wss://f-healthy-1.example", vec![RelayRole::Inbox]),
            healthy_row("wss://g-healthy-2.example", vec![RelayRole::Inbox]),
            healthy_row("wss://h-healthy-3.example", vec![RelayRole::Inbox]),
            healthy_row("wss://i-healthy-4.example", vec![RelayRole::Inbox]),
        ]);

        let (input, _) = build_list_input(
            RelayListKind::Inbox,
            status.inbox.raw_tags.clone().unwrap(),
            &health,
            &CheckSnapshot::default(),
            &[],
            &no_default_caps,
            2_000,
        );
        let plan = plan_relay_repair(&input);
        assert_eq!(
            plan.resulting_endpoints,
            vec![
                "wss://f-healthy-1.example",
                "wss://g-healthy-2.example",
                "wss://h-healthy-3.example",
                "wss://i-healthy-4.example",
            ]
        );
        let trimmed: Vec<&str> = plan
            .relays_to_remove
            .iter()
            .map(|r| r.endpoint.as_str())
            .collect();
        assert_eq!(
            trimmed,
            vec![
                "wss://a-headroom-192k.example",
                "wss://b-headroom-384k.example",
                "wss://c-mod-pow-20.example",
                "wss://d-mod-pow-16.example",
                "wss://e-unchecked.example",
            ]
        );
    }

    #[test]
    fn account_planner_filters_ineligible_defaults_by_role_specific_capabilities() {
        let mut status = AccountRelayListStatus::empty();
        status.inbox = make_list_state(
            KIND_MARMOT_INBOX_RELAY_LIST,
            100,
            "inbox-ev-defaults",
            vec![tag(&["relay", "wss://bad-inbox.example"])],
            "",
        );
        status.nip65 = make_list_state(
            KIND_NIP65_RELAY_LIST,
            100,
            "nip65-ev-defaults",
            vec![tag(&["r", "wss://bad-nip65.example"])],
            "",
        );
        let health = account_plan_health(vec![
            RelayHealthRow {
                url: "wss://bad-inbox.example".into(),
                roles: vec![RelayRole::Inbox],
                state: RelayHealthState::NotAllowed,
                fault: Some(RelayHealthFault::Retired),
                liveness: crate::RelayLivenessStatus::Offline,
                checked_at_unix: None,
                checking: false,
                last_healthy_unix: None,
                unhealthy_since_unix: None,
                consecutive_failures: 0,
                capabilities: RelayCapabilitiesSummary::default(),
            },
            RelayHealthRow {
                url: "wss://bad-nip65.example".into(),
                roles: vec![RelayRole::Read, RelayRole::Write],
                state: RelayHealthState::NotAllowed,
                fault: Some(RelayHealthFault::Retired),
                liveness: crate::RelayLivenessStatus::Offline,
                checked_at_unix: None,
                checking: false,
                last_healthy_unix: None,
                unhealthy_since_unix: None,
                consecutive_failures: 0,
                capabilities: RelayCapabilitiesSummary::default(),
            },
        ]);

        let default_pool = vec![
            "wss://default-small.example".to_owned(),
            "wss://default-high-pow.example".to_owned(),
            "wss://default-restricted.example".to_owned(),
            "wss://default-good.example".to_owned(),
        ];
        let default_caps = |url: &str| match url {
            "wss://default-small.example" => RelayCapabilitiesSummary {
                nip11_status: crate::RelayNip11Status::Available,
                effective_max_event_bytes: Some(32 * 1024),
                ..RelayCapabilitiesSummary::default()
            },
            "wss://default-high-pow.example" => RelayCapabilitiesSummary {
                nip11_status: crate::RelayNip11Status::Available,
                min_pow_difficulty: Some(24),
                ..RelayCapabilitiesSummary::default()
            },
            "wss://default-restricted.example" => RelayCapabilitiesSummary {
                nip11_status: crate::RelayNip11Status::Available,
                auth_required: true,
                ..RelayCapabilitiesSummary::default()
            },
            _ => RelayCapabilitiesSummary {
                nip11_status: crate::RelayNip11Status::Available,
                effective_max_event_bytes: Some(1024 * 1024),
                ..RelayCapabilitiesSummary::default()
            },
        };

        // For InboxOnly, only `default-good` is eligible (small, high-pow, and
        // auth-restricted are all ineligible) -> < 2 eligible -> ManualReview.
        let inbox_planned = plan_account_relay_repair(
            &status,
            &health,
            &CheckSnapshot::default(),
            &default_pool,
            default_caps,
            RelayRepairScope::InboxOnly,
            2_000,
        );
        assert_eq!(inbox_planned.proposal.mode, RelayRepairMode::ManualReview);

        // For Nip65Only, `default-restricted` IS eligible (sender restriction is
        // Inbox-only), while `default-small` and `default-high-pow` are skipped.
        let nip65_planned = plan_account_relay_repair(
            &status,
            &health,
            &CheckSnapshot::default(),
            &default_pool,
            default_caps,
            RelayRepairScope::Nip65Only,
            2_000,
        );
        assert_eq!(nip65_planned.proposal.mode, RelayRepairMode::Applicable);
        assert_eq!(
            nip65_planned
                .nip65_event
                .as_ref()
                .unwrap()
                .resulting_endpoints,
            vec!["wss://default-restricted.example"]
        );
    }

    /// Regression test for mdk#4947:
    /// - NIP-65-only relays advertising strfry's 128 KiB default (`131_062`
    ///   effective event bytes) or 64 KiB (`65_526`) yield `NoChanges`.
    /// - Inbox relays advertising 128 KiB (`131_062`) yield `NoChanges`, while
    ///   Inbox relays advertising 64 KiB (`65_526`) are proposed for removal.
    /// - A dual-role relay advertising 64 KiB (`65_526`) is removed from Inbox
    ///   only and retained in NIP-65.
    /// - A NIP-65-only relay strictly below 64 KiB (`65_525`) is proposed for
    ///   removal from NIP-65.
    #[test]
    fn strfry_default_128kib_and_nip65_64kib_repair_proposals_match_per_list_floors() {
        let framing = crate::relay_caps::EVENT_MESSAGE_FRAMING_BYTES;
        let with_limit = |url: &str, roles: Vec<RelayRole>, effective: u64| {
            let mut row = healthy_row(url, roles);
            row.capabilities = RelayCapabilitiesSummary {
                nip11_status: crate::RelayNip11Status::Available,
                effective_max_event_bytes: Some(effective),
                ..RelayCapabilitiesSummary::default()
            };
            row
        };

        // 1. New-account shape: operated 2 MiB inbox relays + strfry 128 KiB and
        //    64 KiB NIP-65-only relays -> NoChanges.
        let mut status = AccountRelayListStatus::empty();
        status.inbox = make_list_state(
            KIND_MARMOT_INBOX_RELAY_LIST,
            100,
            "inbox-strfry-ok",
            vec![
                tag(&["relay", "wss://inbox-1.example"]),
                tag(&["relay", "wss://inbox-strfry.example"]),
            ],
            "",
        );
        status.nip65 = make_list_state(
            KIND_NIP65_RELAY_LIST,
            100,
            "nip65-strfry-ok",
            vec![
                tag(&["r", "wss://inbox-1.example"]),
                tag(&["r", "wss://nos.lol.example"]),
                tag(&["r", "wss://nostrdev.example"]),
                tag(&["r", "wss://nip65-64k.example"]),
            ],
            "",
        );
        let health = account_plan_health(vec![
            with_limit(
                "wss://inbox-1.example",
                vec![RelayRole::Inbox, RelayRole::Write, RelayRole::Read],
                2 * 1024 * 1024,
            ),
            with_limit(
                "wss://inbox-strfry.example",
                vec![RelayRole::Inbox],
                131_072 - framing,
            ),
            with_limit(
                "wss://nos.lol.example",
                vec![RelayRole::Write, RelayRole::Read],
                131_072 - framing,
            ),
            with_limit(
                "wss://nostrdev.example",
                vec![RelayRole::Write, RelayRole::Read],
                131_072 - framing,
            ),
            with_limit(
                "wss://nip65-64k.example",
                vec![RelayRole::Write, RelayRole::Read],
                65_536 - framing,
            ),
        ]);
        let planned = plan_account_relay_repair(
            &status,
            &health,
            &CheckSnapshot::default(),
            &[],
            no_default_caps,
            RelayRepairScope::All,
            2_000,
        );
        assert_eq!(
            planned.proposal.mode,
            RelayRepairMode::NoChanges,
            "128 KiB inbox and 64/128 KiB NIP-65 relays must produce NoChanges, removing: {:?}",
            planned.proposal.removing
        );

        // 2. Dual-role 64 KiB relay is removed from Inbox only (retained in
        //    NIP-65), while a NIP-65-only relay below 64 KiB (`65_525`) is
        //    removed from NIP-65.
        let mut mixed = AccountRelayListStatus::empty();
        mixed.inbox = make_list_state(
            KIND_MARMOT_INBOX_RELAY_LIST,
            100,
            "inbox-mixed-floor",
            vec![
                tag(&["relay", "wss://inbox-good-1.example"]),
                tag(&["relay", "wss://inbox-good-2.example"]),
                tag(&["relay", "wss://dual-64k.example"]),
            ],
            "",
        );
        mixed.nip65 = make_list_state(
            KIND_NIP65_RELAY_LIST,
            100,
            "nip65-mixed-floor",
            vec![
                tag(&["r", "wss://dual-64k.example"]),
                tag(&["r", "wss://nip65-below-64k.example"]),
            ],
            "",
        );
        let mixed_health = account_plan_health(vec![
            with_limit(
                "wss://inbox-good-1.example",
                vec![RelayRole::Inbox],
                1_048_576,
            ),
            with_limit(
                "wss://inbox-good-2.example",
                vec![RelayRole::Inbox],
                1_048_576,
            ),
            with_limit(
                "wss://dual-64k.example",
                vec![RelayRole::Inbox, RelayRole::Write, RelayRole::Read],
                65_536 - framing,
            ),
            with_limit(
                "wss://nip65-below-64k.example",
                vec![RelayRole::Write, RelayRole::Read],
                65_535 - framing,
            ),
        ]);
        let mixed_planned = plan_account_relay_repair(
            &mixed,
            &mixed_health,
            &CheckSnapshot::default(),
            &[],
            no_default_caps,
            RelayRepairScope::All,
            2_000,
        );
        assert_eq!(mixed_planned.proposal.mode, RelayRepairMode::Applicable);
        assert_eq!(
            mixed_planned
                .inbox_event
                .as_ref()
                .expect("inbox removes dual-64k")
                .resulting_endpoints,
            vec!["wss://inbox-good-1.example", "wss://inbox-good-2.example"]
        );
        assert_eq!(
            mixed_planned
                .nip65_event
                .as_ref()
                .expect("nip65 removes nip65-below-64k and keeps dual-64k")
                .resulting_endpoints,
            vec!["wss://dual-64k.example"]
        );

        // 3. Excess-count headroom tie-breaking applies only on Inbox (with
        //    framing-adjusted 512 KiB boundary): NIP-65 128 KiB relays are not
        //    marked limited_headroom_bytes, while Inbox 128 KiB is and Inbox
        //    512 KiB (`524_278`) is not.
        let mut headroom_status = AccountRelayListStatus::empty();
        headroom_status.inbox = make_list_state(
            KIND_MARMOT_INBOX_RELAY_LIST,
            100,
            "inbox-headroom",
            vec![
                tag(&["relay", "wss://inbox-128k.example"]),
                tag(&["relay", "wss://inbox-512k.example"]),
            ],
            "",
        );
        headroom_status.nip65 = make_list_state(
            KIND_NIP65_RELAY_LIST,
            100,
            "nip65-headroom",
            vec![tag(&["r", "wss://nip65-128k.example"])],
            "",
        );
        let headroom_health = account_plan_health(vec![
            with_limit(
                "wss://inbox-128k.example",
                vec![RelayRole::Inbox],
                131_072 - framing,
            ),
            with_limit(
                "wss://inbox-512k.example",
                vec![RelayRole::Inbox],
                524_288 - framing,
            ),
            with_limit(
                "wss://nip65-128k.example",
                vec![RelayRole::Write, RelayRole::Read],
                131_072 - framing,
            ),
        ]);
        let (inbox_input, _) = build_list_input(
            RelayListKind::Inbox,
            headroom_status.inbox.raw_tags.clone().unwrap(),
            &headroom_health,
            &CheckSnapshot::default(),
            &[],
            &no_default_caps,
            2_000,
        );
        assert_eq!(
            inbox_input.limited_headroom_bytes,
            BTreeMap::from([("wss://inbox-128k.example".to_owned(), 131_072 - framing)])
        );
        let (nip65_input, _) = build_list_input(
            RelayListKind::Nip65,
            headroom_status.nip65.raw_tags.clone().unwrap(),
            &headroom_health,
            &CheckSnapshot::default(),
            &[],
            &no_default_caps,
            2_000,
        );
        assert!(nip65_input.limited_headroom_bytes.is_empty());
    }
}
