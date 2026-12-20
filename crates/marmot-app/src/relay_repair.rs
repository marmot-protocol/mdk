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

use transport_nostr::canonical_relay;

/// Default minimum number of healthy inbox relays enforced by post-onboarding
/// repair proposals (matches `SingleInboxRelay` notice below 2).
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "post-onboarding repair planner wired in #4637 Milestone 5 follow-up"
    )
)]
pub(crate) const DEFAULT_INBOX_MIN_HEALTHY: usize = 2;

/// Default target upper bound for inbox (kind 10050) relays.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "post-onboarding repair planner wired in #4637 Milestone 5 follow-up"
    )
)]
pub(crate) const DEFAULT_INBOX_TARGET_MAX: usize = 4;

/// Default minimum number of healthy NIP-65 (kind 10002) relays.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "post-onboarding repair planner wired in #4637 Milestone 5 follow-up"
    )
)]
pub(crate) const DEFAULT_NIP65_MIN_HEALTHY: usize = 1;

/// Default target upper bound for NIP-65 (kind 10002) relays.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "post-onboarding repair planner wired in #4637 Milestone 5 follow-up"
    )
)]
pub(crate) const DEFAULT_NIP65_TARGET_MAX: usize = 8;

/// Hard relay cap enforced across MDK checks and fanout truncation.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "post-onboarding repair planner wired in #4637 Milestone 5 follow-up"
    )
)]
pub(crate) const HARD_RELAY_CAP: usize = 16;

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
            .then(|| self.endpoint.as_deref().map(canonical_relay_key))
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

/// Canonical comparison key for a relay endpoint, normalizing case, default
/// ports, whitespace, and a bare root trailing slash identically to
/// `relay_health.rs`.
pub(crate) fn canonical_relay_key(endpoint: &str) -> String {
    canonical_relay(endpoint)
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
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "post-onboarding repair planner wired in #4637 Milestone 5 follow-up"
    )
)]
pub(crate) fn tags_from_inbox_relays(relays: &[String]) -> Vec<Vec<String>> {
    let mut seen = HashSet::new();
    let mut tags = Vec::new();
    for relay in relays {
        let trimmed = relay.trim();
        if trimmed.is_empty() {
            continue;
        }
        let key = canonical_relay_key(trimmed);
        if seen.insert(key.clone()) {
            tags.push(vec!["relay".into(), key]);
        }
    }
    tags
}

/// Synthesize canonical kind-10002 `"r"` tags from separate read and write
/// relay lists, collapsing endpoints present in both into unmarked `"r"` tags.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "post-onboarding repair planner wired in #4637 Milestone 5 follow-up"
    )
)]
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
            let key = canonical_relay_key(trimmed);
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
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "post-onboarding repair planner wired in #4637 Milestone 5 follow-up"
        )
    )]
    pub(crate) fn resulting_tags(&self) -> Vec<Vec<String>> {
        self.after_tags
            .iter()
            .map(|tag| tag.fields.clone())
            .collect()
    }

    /// Unknown / non-relay tags preserved verbatim from `before_tags`, in order.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "post-onboarding repair planner wired in #4637 Milestone 5 follow-up"
        )
    )]
    pub(crate) fn preserved_unknown_tags(&self) -> Vec<Vec<String>> {
        self.after_tags
            .iter()
            .filter(|tag| tag.role == RelayTagRole::Other)
            .map(|tag| tag.fields.clone())
            .collect()
    }

    /// Deduplicated canonical relay endpoints present in `after_tags`, in order.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "post-onboarding repair planner wired in #4637 Milestone 5 follow-up"
        )
    )]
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

/// Per-relay diagnosis / removal reason, ordered from highest to lowest
/// removal priority.
///
/// Strict priority tiers:
/// 1. Policy-refused (`Retired`, `Invalid`, `Unsafe`)
/// 2. Explicitly `Failing`
/// 3. Persistently `Unreachable` (>= 12h)
/// 4. `EventLimitTooSmall` (< 128 KiB)
/// 5. `RestrictsSenders` (NIP-11 `auth_required` / `payment_required` / `restricted_writes`)
/// 6. `HighPow`
/// 7. `ExcessCount`
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "post-onboarding repair planner wired in #4637 Milestone 5 follow-up"
    )
)]
pub(crate) enum RelayRepairReason {
    Retired,
    Invalid,
    Unsafe,
    Failing,
    Unreachable,
    EventLimitTooSmall,
    RestrictsSenders,
    HighPow,
    ExcessCount,
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "post-onboarding repair planner wired in #4637 Milestone 5 follow-up"
    )
)]
impl RelayRepairReason {
    /// Strict priority tier (1 = highest urgency, 7 = excess count trim).
    pub(crate) fn priority_tier(self) -> u8 {
        match self {
            Self::Retired | Self::Invalid | Self::Unsafe => 1,
            Self::Failing => 2,
            Self::Unreachable => 3,
            Self::EventLimitTooSmall => 4,
            Self::RestrictsSenders => 5,
            Self::HighPow => 6,
            Self::ExcessCount => 7,
        }
    }

    /// Whether MDK's dial policy refuses this relay unconditionally.
    pub(crate) fn is_policy_refused(self) -> bool {
        matches!(self, Self::Retired | Self::Invalid | Self::Unsafe)
    }

    /// Whether this reason is a per-relay health/policy fault (tiers 1..=6),
    /// as opposed to a list-level count trim (`ExcessCount`).
    pub(crate) fn is_health_fault(self) -> bool {
        !matches!(self, Self::ExcessCount)
    }
}

/// Target count bounds for post-onboarding repair planning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "post-onboarding repair planner wired in #4637 Milestone 5 follow-up"
    )
)]
pub(crate) struct RelayRepairBounds {
    /// Minimum usable relays to preserve or backfill using deployment defaults.
    pub(crate) min_healthy: usize,
    /// Target maximum relays after trimming excess healthy entries.
    pub(crate) target_max: usize,
    /// Hard ceiling matching MDK's check/fanout truncation limit (16).
    pub(crate) hard_cap: usize,
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "post-onboarding repair planner wired in #4637 Milestone 5 follow-up"
    )
)]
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
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "post-onboarding repair planner wired in #4637 Milestone 5 follow-up"
    )
)]
pub(crate) struct RelayRepairInput {
    pub(crate) list_kind: RelayListKind,
    /// Raw signed/cached event tags, preserving unknown tags and exact order.
    pub(crate) tags: Vec<Vec<String>>,
    /// Per-relay diagnosed fault reasons (endpoint keys are canonicalized during
    /// planning; multiple faults on the same relay resolve to the highest-priority
    /// reason).
    pub(crate) diagnoses: BTreeMap<String, Vec<RelayRepairReason>>,
    /// Count floor, target maximum, and hard cap.
    pub(crate) bounds: RelayRepairBounds,
    /// Deployment default relays (already dial-policy-safe), in preference order.
    pub(crate) default_relays: Vec<String>,
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "post-onboarding repair planner wired in #4637 Milestone 5 follow-up"
    )
)]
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
            bounds: RelayRepairBounds::for_kind(list_kind),
            default_relays,
        }
    }

    pub(crate) fn from_inbox_relays(relays: &[String], default_relays: Vec<String>) -> Self {
        Self::from_signed_tags(
            RelayListKind::Inbox,
            tags_from_inbox_relays(relays),
            default_relays,
        )
    }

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

    pub(crate) fn with_bounds(mut self, bounds: RelayRepairBounds) -> Self {
        self.bounds = bounds;
        self
    }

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
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "post-onboarding repair planner wired in #4637 Milestone 5 follow-up"
    )
)]
pub(crate) struct RelayRemoval {
    pub(crate) endpoint: String,
    pub(crate) reason: RelayRepairReason,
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
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "post-onboarding repair planner wired in #4637 Milestone 5 follow-up"
    )
)]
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

/// Pure, inspectable, consent-gated relay-list repair proposal.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "post-onboarding repair planner wired in #4637 Milestone 5 follow-up"
    )
)]
pub(crate) struct RelayRepairProposal {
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
    pub(crate) preserved_unknown_tags: Vec<Vec<String>>,
    /// Per-tag lossless diff entries (`Retained`, `Removed`, `Added`).
    pub(crate) tag_changes: Vec<RelayTagChange<RelayRepairReason>>,
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "post-onboarding repair planner wired in #4637 Milestone 5 follow-up"
    )
)]
impl RelayRepairProposal {
    pub(crate) fn has_changes(&self) -> bool {
        !self.relays_to_remove.is_empty() || !self.relays_to_add.is_empty()
    }

    pub(crate) fn is_no_op(&self) -> bool {
        !self.has_changes()
    }
}

impl fmt::Debug for RelayRepairProposal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayRepairProposal")
            .field("list_kind", &self.list_kind)
            .field("relays_to_remove", &self.relays_to_remove)
            .field("relays_to_add", &self.relays_to_add)
            .field("resulting_tag_count", &self.resulting_tags.len())
            .field("resulting_endpoint_count", &self.resulting_endpoints.len())
            .field(
                "preserved_unknown_tag_count",
                &self.preserved_unknown_tags.len(),
            )
            .field("tag_change_count", &self.tag_changes.len())
            .finish()
    }
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "post-onboarding repair planner wired in #4637 Milestone 5 follow-up"
    )
)]
#[derive(Clone)]
struct EndpointSummary {
    canonical_url: String,
    first_index: usize,
    has_read: bool,
    has_write: bool,
    health_fault: Option<RelayRepairReason>,
    flagged_excess: bool,
    is_default: bool,
}

/// Plan a pure, lossless, consent-gated repair proposal for an account's
/// inbox (kind 10050) or NIP-65 (kind 10002) relay list.
///
/// - Ranks removal candidates in strict priority order:
///   1. Policy-refused (`Retired`, `Invalid`, `Unsafe`)
///   2. `Failing`
///   3. Persistently `Unreachable` (>= 12h)
///   4. `EventLimitTooSmall` (< 128 KiB)
///   5. `RestrictsSenders`
///   6. `HighPow`
///   7. `ExcessCount` (preserving deployment defaults and earlier-declared
///      healthy relays deterministically)
/// - Enforces the configured minimum healthy floor (default >= 2 for inbox) by
///   proposing deployment default additions in the same atomic proposal.
/// - Never proposes an empty resulting list from a non-empty input: when no
///   healthy relays or replacement defaults exist, spares the least-severe
///   non-policy-refused relay (or returns a no-op if every entry is
///   policy-refused).
/// - Preserves unknown/foreign tags and original tag order losslessly.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "post-onboarding repair planner wired in #4637 Milestone 5 follow-up"
    )
)]
pub(crate) fn plan_relay_repair(input: &RelayRepairInput) -> RelayRepairProposal {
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
        let key = canonical_relay_key(trimmed);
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
        let key = canonical_relay_key(trimmed);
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

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "post-onboarding repair planner wired in #4637 Milestone 5 follow-up"
    )
)]
fn removal_rank(
    entry: &EndpointSummary,
    reason: RelayRepairReason,
) -> (RelayRepairReason, Reverse<bool>, bool, Reverse<usize>, &str) {
    (
        reason,
        // For ExcessCount, explicitly flagged entries trim first; for tiers
        // 1..=6 this is secondary to `reason`.
        Reverse(entry.flagged_excess && reason == RelayRepairReason::ExcessCount),
        // Non-defaults are removed before deployment defaults.
        entry.is_default,
        // Later-declared relays are removed before earlier-declared relays.
        Reverse(entry.first_index),
        entry.canonical_url.as_str(),
    )
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "post-onboarding repair planner wired in #4637 Milestone 5 follow-up"
    )
)]
fn excess_trim_rank(entry: &EndpointSummary) -> (Reverse<bool>, bool, Reverse<usize>, &str) {
    (
        Reverse(entry.flagged_excess),
        entry.is_default,
        Reverse(entry.first_index),
        entry.canonical_url.as_str(),
    )
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "post-onboarding repair planner wired in #4637 Milestone 5 follow-up"
    )
)]
fn proposal_from_diff(
    list_kind: RelayListKind,
    relays_to_remove: Vec<RelayRemoval>,
    relays_to_add: Vec<RelayAddition>,
    diff: LosslessTagDiff<RelayRepairReason>,
) -> RelayRepairProposal {
    let resulting_tags = diff.resulting_tags();
    let resulting_endpoints = diff.canonical_endpoints();
    let preserved_unknown_tags = diff.preserved_unknown_tags();
    RelayRepairProposal {
        list_kind,
        relays_to_remove,
        relays_to_add,
        resulting_tags,
        resulting_endpoints,
        preserved_unknown_tags,
        tag_changes: diff.changes,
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
            .with_diagnosis("wss://high-pow.example", RelayRepairReason::HighPow)
            .with_diagnosis(
                "wss://restricts.example",
                RelayRepairReason::RestrictsSenders,
            )
            .with_diagnosis(
                "wss://small-limit.example",
                RelayRepairReason::EventLimitTooSmall,
            )
            .with_diagnosis("wss://small-limit.example", RelayRepairReason::HighPow)
            .with_diagnosis("wss://unreachable.example", RelayRepairReason::Unreachable)
            .with_diagnosis(
                "wss://unreachable.example",
                RelayRepairReason::RestrictsSenders,
            )
            .with_diagnosis("wss://failing.example", RelayRepairReason::Failing)
            .with_diagnosis("wss://failing.example", RelayRepairReason::Unreachable)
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
                ("wss://unreachable.example", RelayRepairReason::Unreachable),
                (
                    "wss://small-limit.example",
                    RelayRepairReason::EventLimitTooSmall
                ),
                (
                    "wss://restricts.example",
                    RelayRepairReason::RestrictsSenders
                ),
                ("wss://high-pow.example", RelayRepairReason::HighPow),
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
        .with_diagnosis("wss://down.example", RelayRepairReason::Unreachable);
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
        .with_diagnosis("wss://high-pow.example", RelayRepairReason::HighPow)
        .with_diagnosis("wss://unreachable.example", RelayRepairReason::Unreachable);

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
            .with_diagnosis("wss://bad.example", RelayRepairReason::Unreachable);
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
        .with_diagnosis("wss://high-pow-write.example", RelayRepairReason::HighPow);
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
    }
}
