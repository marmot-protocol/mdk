//! What the account's held relay lists, the relay policy, persisted reachability
//! observations and warning dismissals say about the account's inbox and NIP-65
//! relays. Nothing in the query dials or waits on a relay.
//!
//! A sender on another install sends an invitation (Welcome) to the relays of
//! the account's published inbox list (kind 10050); an MDK sender finds no
//! route when that list is empty or the policy allows none of it, and never
//! falls back to defaults. This device's inbox route is the entries of the
//! list the policy allows, or the configured defaults when it allows none. So
//! when the list allows no relay, an invitation sent through it cannot reach
//! this device. A sender on this same install (another local account, or this
//! account linking a new device) resolves the route through the same fallback
//! to the defaults and may still get through.
//!
//! The answer describes the route MDK builds from the held lists. A device
//! running with an older route takes the new one at its next routing refresh,
//! so a warning that clears says the lists are fixed, not yet that this device
//! listens on them.
//!
//! MDK keeps no record that a read found no inbox list: an account whose cache
//! holds none may simply not have loaded it yet. That answer is
//! [`RelayListPresence::Unknown`], never an inbox-list warning.
//!
//! Bounded reachability and inbox probes ([`checks`]) add what the lists cannot
//! say: whether each allowed inbox relay serves this account's inbox and
//! whether each allowed NIP-65 relay answers. Their observations persist in the
//! account's encrypted `app-cache.sqlite3` so >= 12-hour unreachability
//! hysteresis and warning dismissals survive restarts.

use std::collections::{BTreeMap, BTreeSet};

use crate::relay_caps::{CachedRelayInfo, MAX_WARM_RELAYS, Nip11FetchStatus};
use nostr_directory::{
    AccountRelayListStatus, DirectoryAccount, DirectoryCache, DirectoryResources,
    RelayHealthObservationRecord, RelayWarningDismissalRecord,
};
use sha2::{Digest, Sha256};
use transport_nostr::{
    RelayEndpointClassification, RelayEndpointPolicy, RelayLivenessStatus, canonical_relay,
};

mod checks;
pub(crate) use checks::{
    CheckMode, CheckSnapshot, CheckTargets, MAX_CORROBORATION_RELAYS, ProbeKind, RelayObservation,
    RunInputs, RunOutcome, run as run_relay_check,
};

/// Default snooze duration (14 days) when a user dismisses a relay warning.
pub const DEFAULT_RELAY_WARNING_SNOOZE_SECS: u64 = 14 * 24 * 60 * 60;

/// Minimum observed unreachability span (12 hours) before raising persistent
/// unreachability warnings.
pub(crate) const PERSISTENT_UNREACHABLE_MIN_SECS: u64 = 12 * 60 * 60;

/// Minimum consecutive failed checks (under the offline-device rule) required
/// before raising persistent unreachability warnings.
pub(crate) const PERSISTENT_UNREACHABLE_MIN_FAILURES: u32 = 2;

/// Recommended ceiling for published inbox relays (`Notice` above this).
pub(crate) const RECOMMENDED_MAX_INBOX_RELAYS: usize = 4;

/// Warning ceiling for published inbox relays (`Warning` above this).
pub(crate) const WARNING_MAX_INBOX_RELAYS: usize = 10;

/// Recommended ceiling for total distinct account relays (`Notice` above this).
pub(crate) const RECOMMENDED_MAX_TOTAL_RELAYS: usize = 8;

/// Warning ceiling for total distinct account relays (`Warning` above this).
pub(crate) const WARNING_MAX_TOTAL_RELAYS: usize = 16;

/// Recommended inbox event-size floor in bytes (128 KiB, matching
/// `COMMIT_SIZE_FLOOR_BYTES`), reported as `recommended_value` on inbox
/// `Warning`-tier `RelayEventLimitTooSmall` warnings.
pub(crate) const RELAY_EVENT_LIMIT_WARNING_BYTES: u64 =
    transport_nostr::COMMIT_SIZE_FLOOR_BYTES as u64;

/// Recommended inbox event-size headroom in bytes (512 KiB) for large /
/// post-quantum events, reported as `recommended_value` on inbox
/// `Notice`-tier `RelayEventLimitTooSmall` warnings.
pub(crate) const RELAY_EVENT_LIMIT_NOTICE_BYTES: u64 = 512 * 1024;

/// Recommended NIP-65 event-size floor in bytes (64 KiB, matching
/// `LEARNED_EVENT_SIZE_FLOOR_BYTES` / strfry's `events.maxEventSize`
/// default), reported as `recommended_value` on NIP-65-only `Warning`-tier
/// `RelayEventLimitTooSmall` warnings.
pub(crate) const RELAY_NIP65_EVENT_LIMIT_WARNING_BYTES: u64 =
    transport_nostr::LEARNED_EVENT_SIZE_FLOOR_BYTES as u64;

/// Convert a WebSocket message-size threshold (64 KiB, 128 KiB, or 512 KiB)
/// into the corresponding serialized event JSON byte floor so
/// `effective_max_event_bytes` (`max_message_length - 10`) is compared in the
/// same unit as the advertised `max_message_length`.
const fn event_bytes_floor_for_message_limit(message_limit_bytes: u64) -> u64 {
    message_limit_bytes.saturating_sub(crate::relay_caps::EVENT_MESSAGE_FRAMING_BYTES)
}

/// Serialized event JSON byte floor for inbox `Warning` (`128 KiB - 10`).
pub(crate) const RELAY_EVENT_LIMIT_WARNING_EVENT_BYTES: u64 =
    event_bytes_floor_for_message_limit(RELAY_EVENT_LIMIT_WARNING_BYTES);

/// Serialized event JSON byte floor for inbox `Notice` (`512 KiB - 10`).
pub(crate) const RELAY_EVENT_LIMIT_NOTICE_EVENT_BYTES: u64 =
    event_bytes_floor_for_message_limit(RELAY_EVENT_LIMIT_NOTICE_BYTES);

/// Serialized event JSON byte floor for NIP-65 `Warning` (`64 KiB - 10`).
pub(crate) const RELAY_NIP65_EVENT_LIMIT_WARNING_EVENT_BYTES: u64 =
    event_bytes_floor_for_message_limit(RELAY_NIP65_EVENT_LIMIT_WARNING_BYTES);

/// Maximum NIP-13 proof-of-work difficulty supported by MDK (22 bits, matching
/// `MAX_WELCOME_POW_DIFFICULTY`). Higher requirements raise a `Warning`.
pub(crate) const RELAY_POW_WARNING_MAX_BITS: u8 = 22;

/// Minimum NIP-13 proof-of-work difficulty that raises a moderate-PoW `Notice`
/// (16..=22 bits).
pub(crate) const RELAY_POW_NOTICE_MIN_BITS: u8 = 16;

/// Recommended maximum PoW difficulty (15 bits) reported as `recommended_value`
/// on a `Notice`-tier `RelayRequiresHighPow` warning.
pub(crate) const RELAY_POW_NOTICE_RECOMMENDED_MAX_BITS: u8 = 15;

/// The account's relay health: one row per relay it uses and the warnings
/// those rows raise. Relay URLs here are display data for the account's owner.
#[derive(Clone, PartialEq, Eq)]
pub struct AccountRelayHealth {
    /// Whether MDK holds the account's inbox list. Inbox warnings need it.
    pub inbox_list: RelayListPresence,
    /// One row per relay of the inbox and NIP-65 lists, ordered by URL.
    pub rows: Vec<RelayHealthRow>,
    /// Ordered from the most severe.
    pub warnings: Vec<AccountRelayWarning>,
    /// The severity of the first warning (including dismissed warnings),
    /// `None` without warnings.
    pub highest_severity: Option<RelayWarningSeverity>,
    /// The inbox route MDK builds for this device from the held lists is the
    /// configured defaults, because no inbox relay it holds is allowed. Also
    /// true while the inbox list is [`RelayListPresence::Unknown`], when the
    /// real list may name those same relays, so on its own it says nothing
    /// about invitations; the warnings do.
    pub falls_back_to_defaults: bool,
    /// The highest severity among active (non-dismissed) warnings, `None` when
    /// there are no active warnings.
    pub active_highest_severity: Option<RelayWarningSeverity>,
}

impl std::fmt::Debug for AccountRelayHealth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountRelayHealth")
            .field("inbox_list", &self.inbox_list)
            .field("rows", &self.rows.len())
            .field("warnings", &self.warnings)
            .field("highest_severity", &self.highest_severity)
            .field("falls_back_to_defaults", &self.falls_back_to_defaults)
            .field("active_highest_severity", &self.active_highest_severity)
            .finish()
    }
}

/// Whether MDK holds one of the account's relay lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayListPresence {
    /// No copy is held: it has not been loaded yet, or none was published.
    /// MDK cannot tell which from what it holds.
    Unknown,
    /// A published list is held, possibly an empty one.
    Published,
}

/// Outcome of the latest NIP-11 relay information document fetch.
///
/// Only [`Self::Available`] carries parsed NIP-11 capabilities, so an unfetched,
/// expired, unreachable, or malformed document is never mistaken for a document
/// advertising no limits. Later versions may append statuses: keep a default
/// branch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RelayNip11Status {
    /// No fresh NIP-11 fetch outcome is cached (never fetched, expired, or refused).
    #[default]
    Unknown,
    /// A valid NIP-11 document was fetched and parsed.
    Available,
    /// The relay was unreachable, timed out, or returned a non-2xx reply.
    Unavailable,
    /// The relay returned an oversized, non-UTF-8, or invalid JSON reply.
    Malformed,
}

impl From<Nip11FetchStatus> for RelayNip11Status {
    fn from(status: Nip11FetchStatus) -> Self {
        match status {
            Nip11FetchStatus::Unknown => Self::Unknown,
            Nip11FetchStatus::Available => Self::Available,
            Nip11FetchStatus::Unavailable => Self::Unavailable,
            Nip11FetchStatus::Malformed => Self::Malformed,
        }
    }
}

/// Cached NIP-11 capability summary and effective limits projected onto one
/// [`RelayHealthRow`] without performing network I/O.
///
/// `name`, `software`, and `version` are untrusted operator-supplied metadata
/// sanitized by MDK to bounded plain text; render them as static plain text
/// only and keep the canonical relay URL as the primary title. Their values are
/// redacted in [`std::fmt::Debug`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct RelayCapabilitiesSummary {
    /// Outcome of the latest NIP-11 fetch.
    pub nip11_status: RelayNip11Status,
    /// Effective overall event limit in bytes: minimum of deployment override,
    /// `limitation.max_message_length - 10`, `limitation.max_content_length`,
    /// and any fresh runtime-learned `TooLarge` refusal. `None` when unknown.
    pub effective_max_event_bytes: Option<u64>,
    /// Raw NIP-11 `limitation.max_content_length`, when advertised.
    pub max_content_length: Option<u64>,
    /// Effective NIP-13 PoW difficulty: maximum of NIP-11
    /// `limitation.min_pow_difficulty` and any fresh runtime-learned `pow:`
    /// refusal. `None` when 0 or absent.
    pub min_pow_difficulty: Option<u8>,
    /// `true` when NIP-11 `limitation.auth_required` is true (always `false`
    /// unless `nip11_status == Available`).
    pub auth_required: bool,
    /// `true` when NIP-11 `limitation.payment_required` is true.
    pub payment_required: bool,
    /// `true` when NIP-11 `limitation.restricted_writes` is true.
    pub restricted_writes: bool,
    /// `true` when NIP-11 `supported_nips` includes NIP-77 (`77`).
    pub supports_negentropy: bool,
    /// Sanitized NIP-11 `name`, bounded to <= 128 UTF-8 bytes.
    pub name: Option<String>,
    /// Sanitized NIP-11 `software`, bounded to <= 256 UTF-8 bytes.
    pub software: Option<String>,
    /// Sanitized NIP-11 `version`, bounded to <= 64 UTF-8 bytes.
    pub version: Option<String>,
}

impl RelayCapabilitiesSummary {
    /// Whether this relay's NIP-11 document advertises any sender restriction
    /// (`auth_required`, `payment_required`, or `restricted_writes`).
    pub(crate) fn restricts_senders(&self) -> bool {
        self.auth_required || self.payment_required || self.restricted_writes
    }
}

impl From<CachedRelayInfo> for RelayCapabilitiesSummary {
    fn from(info: CachedRelayInfo) -> Self {
        Self {
            nip11_status: info.status.into(),
            effective_max_event_bytes: info.max_event_bytes,
            max_content_length: info.max_content_length,
            min_pow_difficulty: info.min_pow_difficulty,
            auth_required: info.auth_required,
            payment_required: info.payment_required,
            restricted_writes: info.restricted_writes,
            supports_negentropy: info.supports_negentropy,
            name: info.name,
            software: info.software,
            version: info.version,
        }
    }
}

impl std::fmt::Debug for RelayCapabilitiesSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayCapabilitiesSummary")
            .field("nip11_status", &self.nip11_status)
            .field("effective_max_event_bytes", &self.effective_max_event_bytes)
            .field("max_content_length", &self.max_content_length)
            .field("min_pow_difficulty", &self.min_pow_difficulty)
            .field("auth_required", &self.auth_required)
            .field("payment_required", &self.payment_required)
            .field("restricted_writes", &self.restricted_writes)
            .field("supports_negentropy", &self.supports_negentropy)
            .field("has_name", &self.name.is_some())
            .field("has_software", &self.software.is_some())
            .field("has_version", &self.version.is_some())
            .finish()
    }
}

/// One relay the account's lists name.
#[derive(Clone, PartialEq, Eq)]
pub struct RelayHealthRow {
    /// The relay's canonical URL, the key of `account_relay_liveness` rows;
    /// an entry that does not parse appears as published, trimmed.
    pub url: String,
    /// The lists naming it, in the order Inbox, Write, Read.
    pub roles: Vec<RelayRole>,
    pub state: RelayHealthState,
    /// Why the relay is not allowed (`NotAllowed`), what it refused
    /// (`Failing`) or why the check could not verify it (`Suspected`). Set
    /// for those three states, never for `Unchecked` or `Healthy`.
    pub fault: Option<RelayHealthFault>,
    /// The connection state `account_relay_liveness` reports, passed through.
    pub liveness: RelayLivenessStatus,
    /// When the check that decided `state` asked the relay, in Unix
    /// seconds; `None` while no check has established anything about it.
    pub checked_at_unix: Option<u64>,
    /// A check of this relay is currently running.
    pub checking: bool,
    /// When this relay last answered a check cleanly (`Healthy`), in Unix
    /// seconds, persisted across restarts.
    pub last_healthy_unix: Option<u64>,
    /// When the current continuous non-healthy streak started, in Unix
    /// seconds, persisted across restarts; `None` when healthy or unchecked.
    pub unhealthy_since_unix: Option<u64>,
    /// Number of consecutive failed checks in the current non-healthy streak,
    /// persisted across restarts; `0` when healthy or unchecked.
    pub consecutive_failures: u32,
    /// Cached NIP-11 capabilities and effective event/PoW limits for this relay.
    pub capabilities: RelayCapabilitiesSummary,
}

impl std::fmt::Debug for RelayHealthRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayHealthRow")
            .field("url", &"<redacted>")
            .field("roles", &self.roles)
            .field("state", &self.state)
            .field("fault", &self.fault)
            .field("liveness", &self.liveness)
            .field("checked_at_unix", &self.checked_at_unix)
            .field("checking", &self.checking)
            .field("last_healthy_unix", &self.last_healthy_unix)
            .field("unhealthy_since_unix", &self.unhealthy_since_unix)
            .field("consecutive_failures", &self.consecutive_failures)
            .field("capabilities", &self.capabilities)
            .finish()
    }
}

/// A list that names a relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RelayRole {
    /// The inbox list (kind 10050), where senders send invitations.
    Inbox,
    /// A NIP-65 (kind 10002) write relay, marked write or unmarked.
    Write,
    /// A NIP-65 read relay, marked read or unmarked.
    Read,
}

/// What MDK knows of a relay. A check's states (`Healthy`, `Suspected`,
/// `Failing`) describe the latest established check at `checked_at_unix`
/// (authenticated inbox read for inbox relays, lightweight unauthenticated
/// reachability probe for NIP-65-only relays) and persist in the account's
/// cache across restarts. Later versions may append states: keep a default
/// branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayHealthState {
    /// Allowed, and no check has established anything about it.
    Unchecked,
    /// The relay answered the check cleanly with EOSE (retried after
    /// authenticating when an inbox relay asked for that) without withholding
    /// events behind authentication (an EOSE carrying NIP-67 `auth` projects
    /// as `Suspected` with `AuthenticationRequired`).
    Healthy,
    /// The check could not verify the relay: it did not connect or answer
    /// in time while another relay of the same check answered, or it
    /// refused or ended the query while the account's signer is a remote
    /// or host signer (or an unauthenticated NIP-65 probe) that may not have
    /// answered its authentication challenge, or it refused authentication
    /// with a reply the check could not read, or it ended the query without
    /// naming a refusal. `fault` says which. Render it as "could not verify",
    /// never as a failure.
    Suspected,
    /// The inbox relay refused to serve this account's inbox when checked,
    /// with the account's own key answering any authentication challenge: it
    /// required authentication and refused it, required payment, or
    /// restricted or blocked the account. `fault` says which. A refusal
    /// like that does not change by asking again.
    Failing,
    /// The relay policy refuses it: this device never dials it.
    NotAllowed,
}

impl RelayHealthState {
    fn as_storage_str(self) -> &'static str {
        match self {
            Self::Unchecked => "unchecked",
            Self::Healthy => "healthy",
            Self::Suspected => "suspected",
            Self::Failing => "failing",
            Self::NotAllowed => "not_allowed",
        }
    }

    fn from_storage_str(raw: &str) -> Option<Self> {
        match raw {
            "unchecked" => Some(Self::Unchecked),
            "healthy" => Some(Self::Healthy),
            "suspected" => Some(Self::Suspected),
            "failing" => Some(Self::Failing),
            _ => None,
        }
    }
}

/// Why a relay's row is not `Unchecked` or `Healthy`. Later versions may
/// append faults: keep a default branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayHealthFault {
    /// `NotAllowed`: on the retired-relay list.
    Retired,
    /// `NotAllowed`: not a relay URL.
    Invalid,
    /// `NotAllowed`: a host this device refuses to dial: plaintext, a
    /// private address, localhost or onion.
    Unsafe,
    /// `Failing` or `Suspected`: the relay required authentication
    /// (`auth-required:`) and did not accept the account's.
    AuthenticationRequired,
    /// `Failing` or `Suspected`: the relay required payment
    /// (`payment-required:`).
    PaymentRequired,
    /// `Failing` or `Suspected`: the relay restricted or blocked the
    /// account (`restricted:`, `blocked:`).
    Restricted,
    /// `Suspected`: no connection to the relay.
    Unreachable,
    /// `Suspected`: the relay did not answer within the check's time.
    TimedOut,
    /// `Suspected`: the relay ended the query without naming a refusal (an
    /// error or invalid-request close), or sent more than it was asked for.
    Unexplained,
}

impl RelayHealthFault {
    fn as_storage_str(self) -> &'static str {
        match self {
            Self::Retired => "retired",
            Self::Invalid => "invalid",
            Self::Unsafe => "unsafe",
            Self::AuthenticationRequired => "authentication_required",
            Self::PaymentRequired => "payment_required",
            Self::Restricted => "restricted",
            Self::Unreachable => "unreachable",
            Self::TimedOut => "timed_out",
            Self::Unexplained => "unexplained",
        }
    }

    fn from_storage_str(raw: &str) -> Option<Self> {
        match raw {
            "retired" => Some(Self::Retired),
            "invalid" => Some(Self::Invalid),
            "unsafe" => Some(Self::Unsafe),
            "authentication_required" => Some(Self::AuthenticationRequired),
            "payment_required" => Some(Self::PaymentRequired),
            "restricted" => Some(Self::Restricted),
            "unreachable" => Some(Self::Unreachable),
            "timed_out" => Some(Self::TimedOut),
            "unexplained" => Some(Self::Unexplained),
            _ => None,
        }
    }
}

/// A problem with the account's relay setup.
#[derive(Clone, PartialEq, Eq)]
pub struct AccountRelayWarning {
    pub kind: RelayWarningKind,
    pub severity: RelayWarningSeverity,
    /// The relays the warning is about, as row URLs.
    pub relays: Vec<String>,
    /// What would fix it, in order.
    pub actions: Vec<RelayRepairAction>,
    /// MDK-observed metric for this warning, in the same unit as
    /// `recommended_value` (relay count for count warnings, observed
    /// unreachability seconds for persistent unreachability warnings).
    pub observed_value: Option<u64>,
    /// MDK-recommended threshold for this warning, in the same unit as
    /// `observed_value`.
    pub recommended_value: Option<u64>,
    /// Whether the user has dismissed (snoozed) this exact warning within its
    /// snooze window without severity escalation or a change to `relays`.
    pub dismissed: bool,
    /// Deterministic SHA-256 hex digest of sorted, deduplicated canonical URLs
    /// in `relays` (length-prefixed; an empty list hashes to a fixed digest).
    /// Pass alongside `kind` to `dismiss_relay_warning` so a concurrent
    /// relay-set change cannot snooze a warning the user never saw.
    pub affected_relays_fingerprint: String,
    /// Unix timestamp when an active snooze expires (`Some` iff `dismissed`).
    pub dismissed_until_unix: Option<u64>,
}

impl std::fmt::Debug for AccountRelayWarning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountRelayWarning")
            .field("kind", &self.kind)
            .field("severity", &self.severity)
            .field("relays", &self.relays.len())
            .field("actions", &self.actions)
            .field("observed_value", &self.observed_value)
            .field("recommended_value", &self.recommended_value)
            .field("dismissed", &self.dismissed)
            .field(
                "affected_relays_fingerprint",
                &self.affected_relays_fingerprint,
            )
            .field("dismissed_until_unix", &self.dismissed_until_unix)
            .finish()
    }
}

/// The problem a warning reports. Inbox-specific kinds need a published inbox
/// list; NIP-65 and total-count kinds apply whenever matching rows exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RelayWarningKind {
    /// Critical: the published inbox list names no relay, so an invitation
    /// sent through it has nowhere to go. A sender on this same install
    /// (another local account, or this account linking a new device) resolves
    /// the route through the same fallback to the defaults and may still get
    /// through. `relays` is empty.
    InboxListEmpty,
    /// Critical: the published inbox list names relays and every one is
    /// either refused by the policy or `Failing`. This device never listens
    /// on a refused one, so an invitation sent through the list cannot reach
    /// it there; and each failing one refused to serve this account's inbox
    /// when checked (see its row's `checked_at_unix`). When the policy allows
    /// none, a sender on this same install (another local account, or this
    /// account linking a new device) resolves the route through the same
    /// fallback to the defaults and may still get through. `relays` are every
    /// entry. An `Unchecked` or `Suspected` entry never raises it.
    NoAllowedInboxRelay,
    /// Warning: the published inbox list names relays the policy refuses
    /// beside at least one it allows that is not `Failing`. This device never
    /// listens on the refused ones, so an invitation sent only to them does
    /// not reach it. `relays` are the entries not allowed.
    InboxRelaysNotAllowed,
    /// Notice: exactly one entry of the published inbox list is allowed and
    /// not `Failing`, so an invitation sent through the list reaches this
    /// device at most there. `relays` is that relay.
    SingleInboxRelay,
    /// Warning: an entry of the published inbox list is `Failing`, beside at
    /// least one allowed entry that is not: the failing relay refused to serve
    /// this account's inbox when checked (see its row's `checked_at_unix`).
    /// `relays` are the failing entries.
    InboxRelayFailing,
    /// Notice (> 4) or Warning (> 10): the published inbox list names more
    /// allowed relays than recommended (MDK truncates inbox checks and fanout
    /// at 16). `observed_value` is the allowed inbox relay count;
    /// `recommended_value` is 4.
    TooManyInboxRelays,
    /// Notice (> 8) or Warning (> 16): the account's combined inbox and NIP-65
    /// lists name more distinct relays than recommended. `observed_value` is
    /// the total distinct relay count; `recommended_value` is 8.
    TooManyRelays,
    /// Warning: one or more inbox relays have been persistently unreachable or
    /// timing out for >= 12 hours across >= 2 corroborated failed checks,
    /// beside at least one other usable inbox relay. `observed_value` is the
    /// longest observed unreachability span in seconds; `recommended_value` is
    /// 43200 (12 hours).
    InboxRelayUnreachable,
    /// Critical: zero usable inbox relays remain and at least one allowed,
    /// non-failing inbox relay has been persistently unreachable or timing out
    /// for >= 12 hours across >= 2 corroborated failed checks (covers both
    /// all-unreachable lists and mixed broken lists). `observed_value` is the
    /// shortest observed unreachability span in seconds among `relays`;
    /// `recommended_value` is 43200 (12 hours).
    AllInboxRelaysUnreachable,
    /// Warning: one or more NIP-65-only relays (not also in the inbox list)
    /// have been persistently unreachable or timing out for at least 12 hours
    /// across at least 2 corroborated failed checks. `observed_value` is the
    /// longest observed unreachability span in seconds; `recommended_value` is
    /// 43200 (12 hours).
    Nip65RelayUnreachable,
    /// Warning: the NIP-65 list names relays refused by policy (retired,
    /// invalid, or unsafe). `observed_value` and `recommended_value` are `None`.
    Nip65RelaysNotAllowed,
    /// Warning or Notice: one or more allowed account relays advertise or
    /// enforce an effective max event size below their role's recommended
    /// limit (adjusted for the 10-byte `["EVENT",…]` WebSocket framing so an
    /// advertised `max_message_length` of 64 KiB, 128 KiB, or 512 KiB passes
    /// its own floor):
    /// - Inbox relays: `< 128 KiB` → `Warning` (`recommended_value = 131_072`),
    ///   `128 KiB .. 512 KiB` → `Notice` (`recommended_value = 524_288`).
    /// - NIP-65-only relays: `< 64 KiB` → `Warning`
    ///   (`recommended_value = 65_536` when only NIP-65-only relays are in the
    ///   `Warning` tier), with no headroom `Notice`.
    ///
    /// `observed_value` is the smallest effective limit among `relays` in
    /// bytes. Emitted separately per severity tier (at most one `Warning` and
    /// one `Notice` so hosts keying warnings by `(kind, severity)` never see
    /// duplicate keys). Never emitted when the limit is unknown.
    RelayEventLimitTooSmall,
    /// Warning: one or more allowed inbox relays advertise NIP-11
    /// `auth_required`, `payment_required`, or `restricted_writes`, which can
    /// block third-party Welcome senders even when the owner's own read passes.
    /// `observed_value` and `recommended_value` are `None`.
    InboxRelayRestrictsSenders,
    /// Warning (> 22 bits) or Notice (16..=22 bits): one or more allowed
    /// account relays require high NIP-13 proof-of-work difficulty.
    /// `observed_value` is the highest required difficulty in bits among
    /// `relays`; `recommended_value` is `22` (`Warning`) or `15` (`Notice`).
    /// Emitted separately per severity tier when relays fall into both buckets.
    RelayRequiresHighPow,
}

impl RelayWarningKind {
    /// Baseline severity for this warning kind. Dynamic-severity kinds
    /// (`TooManyInboxRelays`, `TooManyRelays`, `RelayEventLimitTooSmall`,
    /// `RelayRequiresHighPow`) may escalate on [`AccountRelayWarning::severity`];
    /// callers should always read `warning.severity`.
    pub fn severity(self) -> RelayWarningSeverity {
        match self {
            Self::InboxListEmpty | Self::NoAllowedInboxRelay | Self::AllInboxRelaysUnreachable => {
                RelayWarningSeverity::Critical
            }
            Self::InboxRelaysNotAllowed
            | Self::InboxRelayFailing
            | Self::InboxRelayUnreachable
            | Self::InboxRelayRestrictsSenders
            | Self::Nip65RelayUnreachable
            | Self::Nip65RelaysNotAllowed => RelayWarningSeverity::Warning,
            Self::SingleInboxRelay
            | Self::TooManyInboxRelays
            | Self::TooManyRelays
            | Self::RelayEventLimitTooSmall
            | Self::RelayRequiresHighPow => RelayWarningSeverity::Notice,
        }
    }

    fn actions(self) -> Vec<RelayRepairAction> {
        match self {
            Self::InboxListEmpty | Self::SingleInboxRelay => vec![RelayRepairAction::AddInboxRelay],
            Self::NoAllowedInboxRelay | Self::AllInboxRelaysUnreachable => vec![
                RelayRepairAction::RemoveInboxRelay,
                RelayRepairAction::AddInboxRelay,
            ],
            Self::InboxRelaysNotAllowed
            | Self::InboxRelayFailing
            | Self::InboxRelayUnreachable
            | Self::InboxRelayRestrictsSenders => {
                vec![RelayRepairAction::RemoveInboxRelay]
            }
            Self::TooManyInboxRelays => vec![RelayRepairAction::TrimInboxRelays],
            Self::TooManyRelays => vec![RelayRepairAction::TrimRelays],
            Self::Nip65RelayUnreachable | Self::Nip65RelaysNotAllowed => {
                vec![RelayRepairAction::RemoveNip65Relay]
            }
            Self::RelayEventLimitTooSmall | Self::RelayRequiresHighPow => vec![
                RelayRepairAction::RemoveInboxRelay,
                RelayRepairAction::RemoveNip65Relay,
            ],
        }
    }

    pub(crate) const fn is_critical_kind(self) -> bool {
        matches!(
            self,
            Self::InboxListEmpty | Self::NoAllowedInboxRelay | Self::AllInboxRelaysUnreachable
        )
    }

    /// Deterministic tie-break priority within the same severity tier,
    /// matching `docs/marmot-architecture/account-relay-health.md` §3.
    const fn catalog_priority(self) -> u8 {
        match self {
            Self::InboxListEmpty => 0,
            Self::NoAllowedInboxRelay => 1,
            Self::AllInboxRelaysUnreachable => 2,
            Self::InboxRelaysNotAllowed => 3,
            Self::InboxRelayFailing => 4,
            Self::InboxRelayUnreachable => 5,
            Self::InboxRelayRestrictsSenders => 6,
            Self::RelayEventLimitTooSmall => 7,
            Self::Nip65RelayUnreachable => 8,
            Self::Nip65RelaysNotAllowed => 9,
            Self::RelayRequiresHighPow => 10,
            Self::TooManyInboxRelays => 11,
            Self::TooManyRelays => 12,
            Self::SingleInboxRelay => 13,
        }
    }

    pub(crate) fn as_storage_str(self) -> &'static str {
        match self {
            Self::InboxListEmpty => "inbox_list_empty",
            Self::NoAllowedInboxRelay => "no_allowed_inbox_relay",
            Self::InboxRelaysNotAllowed => "inbox_relays_not_allowed",
            Self::SingleInboxRelay => "single_inbox_relay",
            Self::InboxRelayFailing => "inbox_relay_failing",
            Self::TooManyInboxRelays => "too_many_inbox_relays",
            Self::TooManyRelays => "too_many_relays",
            Self::InboxRelayUnreachable => "inbox_relay_unreachable",
            Self::AllInboxRelaysUnreachable => "all_inbox_relays_unreachable",
            Self::Nip65RelayUnreachable => "nip65_relay_unreachable",
            Self::Nip65RelaysNotAllowed => "nip65_relays_not_allowed",
            Self::RelayEventLimitTooSmall => "relay_event_limit_too_small",
            Self::InboxRelayRestrictsSenders => "inbox_relay_restricts_senders",
            Self::RelayRequiresHighPow => "relay_requires_high_pow",
        }
    }

    fn from_storage_str(raw: &str) -> Option<Self> {
        match raw {
            "inbox_list_empty" => Some(Self::InboxListEmpty),
            "no_allowed_inbox_relay" => Some(Self::NoAllowedInboxRelay),
            "inbox_relays_not_allowed" => Some(Self::InboxRelaysNotAllowed),
            "single_inbox_relay" => Some(Self::SingleInboxRelay),
            "inbox_relay_failing" => Some(Self::InboxRelayFailing),
            "too_many_inbox_relays" => Some(Self::TooManyInboxRelays),
            "too_many_relays" => Some(Self::TooManyRelays),
            "inbox_relay_unreachable" => Some(Self::InboxRelayUnreachable),
            "all_inbox_relays_unreachable" => Some(Self::AllInboxRelaysUnreachable),
            "nip65_relay_unreachable" => Some(Self::Nip65RelayUnreachable),
            "nip65_relays_not_allowed" => Some(Self::Nip65RelaysNotAllowed),
            "relay_event_limit_too_small" => Some(Self::RelayEventLimitTooSmall),
            "inbox_relay_restricts_senders" => Some(Self::InboxRelayRestrictsSenders),
            "relay_requires_high_pow" => Some(Self::RelayRequiresHighPow),
            _ => None,
        }
    }
}

/// How loudly a host presents a warning; ordered from the least severe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RelayWarningSeverity {
    Notice,
    Warning,
    Critical,
}

impl RelayWarningSeverity {
    pub(crate) fn as_storage_str(self) -> &'static str {
        match self {
            Self::Notice => "notice",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }

    fn from_storage_str(raw: &str) -> Option<Self> {
        match raw {
            "notice" => Some(Self::Notice),
            "warning" => Some(Self::Warning),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

/// A change to the account's relay lists that would fix a warning. The user
/// makes it; MDK never edits or republishes a list on its own. When a warning
/// lists both actions, make them one list edit: removing every entry first
/// would save an empty inbox list, which `set_account_inbox_relays` rejects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayRepairAction {
    /// Add an allowed relay to the inbox list.
    AddInboxRelay,
    /// Remove the warning's relays from the inbox list.
    RemoveInboxRelay,
    /// Remove the warning's relays from the NIP-65 general relay list.
    RemoveNip65Relay,
    /// Trim excess relays from the inbox list down toward the recommended count.
    TrimInboxRelays,
    /// Trim excess relays across the account's configured relay lists.
    TrimRelays,
}

/// Decoded persisted dismissal entry used by the pure projection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WarningDismissal {
    pub(crate) kind: RelayWarningKind,
    pub(crate) affected_relays_fingerprint: String,
    pub(crate) severity: RelayWarningSeverity,
    pub(crate) dismissed_at_unix: u64,
    pub(crate) expires_at_unix: u64,
}

/// Deterministic, privacy-safe SHA-256 fingerprint of a warning's affected
/// relay URL set (sorted, deduplicated, length-prefixed).
pub(crate) fn affected_relays_fingerprint(relays: &[String]) -> String {
    let unique: BTreeSet<&str> = relays.iter().map(String::as_str).collect();
    let mut hasher = Sha256::new();
    for relay in unique {
        hasher.update((relay.len() as u64).to_le_bytes());
        hasher.update(relay.as_bytes());
    }
    hex::encode(hasher.finalize())
}

pub(crate) fn is_persistently_unreachable(row: &RelayHealthRow, now_unix: u64) -> bool {
    row.state == RelayHealthState::Suspected
        && matches!(
            row.fault,
            Some(RelayHealthFault::Unreachable | RelayHealthFault::TimedOut)
        )
        && row.consecutive_failures >= PERSISTENT_UNREACHABLE_MIN_FAILURES
        && observed_unhealthy_secs(row, now_unix)
            .is_some_and(|duration| duration >= PERSISTENT_UNREACHABLE_MIN_SECS)
}

pub(crate) fn observation_is_persistently_unreachable(
    obs: &RelayObservation,
    now_unix: u64,
) -> bool {
    if obs.state != RelayHealthState::Suspected
        || !matches!(
            obs.fault,
            Some(RelayHealthFault::Unreachable | RelayHealthFault::TimedOut)
        )
        || obs.consecutive_failures < PERSISTENT_UNREACHABLE_MIN_FAILURES
    {
        return false;
    }
    let Some(since) = obs.first_unhealthy_unix else {
        return false;
    };
    let reference = now_unix.max(obs.checked_at_unix);
    reference.saturating_sub(since) >= PERSISTENT_UNREACHABLE_MIN_SECS
}

fn observed_unhealthy_secs(row: &RelayHealthRow, now_unix: u64) -> Option<u64> {
    let since = row.unhealthy_since_unix?;
    // Advance elapsed outage duration with `now_unix` per
    // `docs/marmot-architecture/account-relay-health.md` §1, clamping at
    // `checked_at_unix` so historical/zero-clock callers remain monotonic.
    let reference = row
        .checked_at_unix
        .map_or(now_unix, |checked| now_unix.max(checked));
    Some(reference.saturating_sub(since))
}

fn removal_actions_for_rows(rows: &[&RelayHealthRow]) -> Vec<RelayRepairAction> {
    let mut actions = Vec::new();
    if rows.iter().any(|row| row.roles.contains(&RelayRole::Inbox)) {
        actions.push(RelayRepairAction::RemoveInboxRelay);
    }
    if rows
        .iter()
        .any(|row| row.roles.contains(&RelayRole::Write) || row.roles.contains(&RelayRole::Read))
    {
        actions.push(RelayRepairAction::RemoveNip65Relay);
    }
    actions
}

/// The account's relay health from its held `lists`, with every relay judged
/// by `classify` (the relay plane's dial policy), each allowed relay's state
/// by its persisted + live observation in `checks`, its cached NIP-11
/// capabilities from `capabilities_for`, and `dismissals` evaluated against
/// `now_unix`. Returns the health projection plus any stored dismissal records
/// that expired, escalated in severity, or whose affected relay set changed
/// (for auto-clearing from SQLite).
pub(crate) fn account_relay_health_with_dismissals(
    lists: &AccountRelayListStatus,
    classify: impl FnOnce(Vec<String>) -> Vec<RelayEndpointClassification>,
    checks: &CheckSnapshot,
    capabilities_for: impl Fn(&str) -> RelayCapabilitiesSummary,
    dismissals: &[WarningDismissal],
    now_unix: u64,
) -> (AccountRelayHealth, Vec<WarningDismissal>) {
    let mut roles: BTreeMap<String, Vec<RelayRole>> = BTreeMap::new();
    let named = [
        (RelayRole::Inbox, &lists.inbox.relays),
        (RelayRole::Write, &lists.nip65.relays),
        (RelayRole::Write, &lists.nip65.write_relays),
        (RelayRole::Read, &lists.nip65.read_relays),
    ];
    for (role, relays) in named {
        for relay in relays {
            let url = canonical_relay(relay);
            let row = roles.entry(url).or_default();
            if !row.contains(&role) {
                row.push(role);
            }
        }
    }
    // The classifier keeps the order and number of its input.
    let classified = classify(roles.keys().cloned().collect());
    let rows = roles
        .into_iter()
        .zip(classified)
        .map(|((url, roles), classification)| {
            let probe_kind = if roles.contains(&RelayRole::Inbox) {
                ProbeKind::Inbox
            } else {
                ProbeKind::Nip65
            };
            let check = checks.results.get(&(url.clone(), probe_kind));
            let (state, fault) = match (policy_fault(classification.policy), check) {
                (Some(fault), _) => (RelayHealthState::NotAllowed, Some(fault)),
                (None, Some(check)) => (check.state, check.fault),
                (None, None) => (RelayHealthState::Unchecked, None),
            };
            let allowed_check = check.filter(|_| state != RelayHealthState::NotAllowed);
            let capabilities = if state == RelayHealthState::NotAllowed {
                RelayCapabilitiesSummary::default()
            } else {
                capabilities_for(&url)
            };
            RelayHealthRow {
                checked_at_unix: allowed_check
                    .filter(|check| check.state != RelayHealthState::Unchecked)
                    .map(|check| check.checked_at_unix),
                checking: state != RelayHealthState::NotAllowed && checks.checking.contains(&url),
                last_healthy_unix: allowed_check.and_then(|check| check.last_healthy_unix),
                unhealthy_since_unix: allowed_check.and_then(|check| check.first_unhealthy_unix),
                consecutive_failures: allowed_check.map_or(0, |check| check.consecutive_failures),
                url,
                roles,
                state,
                fault,
                liveness: RelayLivenessStatus::Unknown,
                capabilities,
            }
        })
        .collect::<Vec<_>>();

    // A cache record written before list timestamps were kept has none, but
    // its relays are still a published list.
    let inbox_list = if lists.inbox.created_at > 0 || !lists.inbox.relays.is_empty() {
        RelayListPresence::Published
    } else {
        RelayListPresence::Unknown
    };
    let inbox = rows
        .iter()
        .filter(|row| row.roles.contains(&RelayRole::Inbox))
        .collect::<Vec<_>>();
    let inbox_urls = |pred: &dyn Fn(&RelayHealthRow) -> bool| {
        inbox
            .iter()
            .filter(|row| pred(row))
            .map(|row| row.url.clone())
            .collect::<Vec<_>>()
    };
    // Usable inbox relay (account-relay-health.md §3): policy-allowed, not
    // check-confirmed `Failing`, and not persistently unreachable (>= 12h,
    // >= 2 corroborated checks). `Unchecked` and transiently `Suspected`
    // entries still count as usable so an unverified or briefly blipped relay
    // never triggers a Critical warning.
    let usable = inbox_urls(&|row| {
        !matches!(
            row.state,
            RelayHealthState::NotAllowed | RelayHealthState::Failing
        ) && !is_persistently_unreachable(row, now_unix)
    });
    let allowed_inbox = inbox_urls(&|row| row.state != RelayHealthState::NotAllowed);
    let refused = inbox_urls(&|row| row.state == RelayHealthState::NotAllowed);
    let failing = inbox_urls(&|row| row.state == RelayHealthState::Failing);
    let restricted_inbox = inbox_urls(&|row| {
        row.state != RelayHealthState::NotAllowed && row.capabilities.restricts_senders()
    });
    let unreachable_inbox_rows = inbox
        .iter()
        .copied()
        .filter(|row| is_persistently_unreachable(row, now_unix))
        .collect::<Vec<_>>();
    let unreachable_inbox = unreachable_inbox_rows
        .iter()
        .map(|row| row.url.clone())
        .collect::<Vec<_>>();

    let mut warnings = Vec::new();
    let mut push_warning_with_actions =
        |kind: RelayWarningKind,
         severity: RelayWarningSeverity,
         relays: Vec<String>,
         actions: Vec<RelayRepairAction>,
         observed_value: Option<u64>,
         recommended_value: Option<u64>| {
            let fingerprint = affected_relays_fingerprint(&relays);
            warnings.push(AccountRelayWarning {
                kind,
                severity,
                relays,
                actions,
                observed_value,
                recommended_value,
                dismissed: false,
                affected_relays_fingerprint: fingerprint,
                dismissed_until_unix: None,
            });
        };

    if inbox_list == RelayListPresence::Published {
        if inbox.is_empty() {
            push_warning_with_actions(
                RelayWarningKind::InboxListEmpty,
                RelayWarningSeverity::Critical,
                Vec::new(),
                RelayWarningKind::InboxListEmpty.actions(),
                None,
                None,
            );
        } else if usable.is_empty() && !unreachable_inbox_rows.is_empty() {
            // Covers both all-unreachable inbox lists (including a dead sole
            // inbox relay) and mixed lists whose remaining entries are
            // NotAllowed or Failing. Uses shortest outage among `relays` and
            // omits redundant lower-severity inbox warnings.
            let min_secs = unreachable_inbox_rows
                .iter()
                .filter_map(|row| observed_unhealthy_secs(row, now_unix))
                .min();
            push_warning_with_actions(
                RelayWarningKind::AllInboxRelaysUnreachable,
                RelayWarningSeverity::Critical,
                unreachable_inbox,
                RelayWarningKind::AllInboxRelaysUnreachable.actions(),
                min_secs,
                Some(PERSISTENT_UNREACHABLE_MIN_SECS),
            );
        } else if usable.is_empty() {
            push_warning_with_actions(
                RelayWarningKind::NoAllowedInboxRelay,
                RelayWarningSeverity::Critical,
                inbox.iter().map(|row| row.url.clone()).collect(),
                RelayWarningKind::NoAllowedInboxRelay.actions(),
                None,
                None,
            );
        } else {
            if !refused.is_empty() {
                push_warning_with_actions(
                    RelayWarningKind::InboxRelaysNotAllowed,
                    RelayWarningSeverity::Warning,
                    refused,
                    RelayWarningKind::InboxRelaysNotAllowed.actions(),
                    None,
                    None,
                );
            }
            if !failing.is_empty() {
                push_warning_with_actions(
                    RelayWarningKind::InboxRelayFailing,
                    RelayWarningSeverity::Warning,
                    failing,
                    RelayWarningKind::InboxRelayFailing.actions(),
                    None,
                    None,
                );
            }
            if !unreachable_inbox.is_empty() {
                let max_secs = unreachable_inbox_rows
                    .iter()
                    .filter_map(|row| observed_unhealthy_secs(row, now_unix))
                    .max();
                push_warning_with_actions(
                    RelayWarningKind::InboxRelayUnreachable,
                    RelayWarningSeverity::Warning,
                    unreachable_inbox,
                    RelayWarningKind::InboxRelayUnreachable.actions(),
                    max_secs,
                    Some(PERSISTENT_UNREACHABLE_MIN_SECS),
                );
            }
            if !restricted_inbox.is_empty() {
                push_warning_with_actions(
                    RelayWarningKind::InboxRelayRestrictsSenders,
                    RelayWarningSeverity::Warning,
                    restricted_inbox,
                    RelayWarningKind::InboxRelayRestrictsSenders.actions(),
                    None,
                    None,
                );
            }
            if usable.len() == 1 {
                push_warning_with_actions(
                    RelayWarningKind::SingleInboxRelay,
                    RelayWarningSeverity::Notice,
                    usable,
                    RelayWarningKind::SingleInboxRelay.actions(),
                    Some(1),
                    Some(2),
                );
            }
        }
        if allowed_inbox.len() > RECOMMENDED_MAX_INBOX_RELAYS {
            let severity = if allowed_inbox.len() > WARNING_MAX_INBOX_RELAYS {
                RelayWarningSeverity::Warning
            } else {
                RelayWarningSeverity::Notice
            };
            let count = allowed_inbox.len() as u64;
            push_warning_with_actions(
                RelayWarningKind::TooManyInboxRelays,
                severity,
                allowed_inbox,
                RelayWarningKind::TooManyInboxRelays.actions(),
                Some(count),
                Some(RECOMMENDED_MAX_INBOX_RELAYS as u64),
            );
        }
    }

    // NIP-11 / effective event-size limit warnings across allowed account relays.
    // Never warn when `effective_max_event_bytes` is unknown (`None`).
    // Inbox relays use the 128 KiB floor (`Warning`) and 512 KiB headroom
    // ceiling (`Notice`); NIP-65-only relays carry KeyPackages and account
    // metadata rather than commits or Welcomes, so they use the 64 KiB floor
    // (`Warning` only, no headroom `Notice`). Comparisons use framing-adjusted
    // event byte floors so advertised 64 KiB / 128 KiB / 512 KiB
    // `max_message_length` values pass their respective thresholds.
    // Emit at most one `Warning` and one `Notice` so hosts keying warnings by
    // `(kind, severity)` never encounter duplicate list keys.
    let mut small_limit_warning_rows: Vec<&RelayHealthRow> = Vec::new();
    let mut small_limit_warning_has_inbox = false;
    let mut small_limit_warning_needs_nip65_removal = false;
    let mut inbox_small_limit_notice_rows: Vec<&RelayHealthRow> = Vec::new();
    let mut high_pow_warning_rows: Vec<&RelayHealthRow> = Vec::new();
    let mut high_pow_notice_rows: Vec<&RelayHealthRow> = Vec::new();
    for row in &rows {
        if row.state == RelayHealthState::NotAllowed {
            continue;
        }
        let has_nip65 =
            row.roles.contains(&RelayRole::Write) || row.roles.contains(&RelayRole::Read);
        if let Some(limit) = row.capabilities.effective_max_event_bytes {
            if row.roles.contains(&RelayRole::Inbox) {
                if limit < RELAY_EVENT_LIMIT_WARNING_EVENT_BYTES {
                    small_limit_warning_rows.push(row);
                    small_limit_warning_has_inbox = true;
                    if has_nip65 && limit < RELAY_NIP65_EVENT_LIMIT_WARNING_EVENT_BYTES {
                        small_limit_warning_needs_nip65_removal = true;
                    }
                } else if limit < RELAY_EVENT_LIMIT_NOTICE_EVENT_BYTES {
                    inbox_small_limit_notice_rows.push(row);
                }
            } else if has_nip65 && limit < RELAY_NIP65_EVENT_LIMIT_WARNING_EVENT_BYTES {
                small_limit_warning_rows.push(row);
                small_limit_warning_needs_nip65_removal = true;
            }
        }
        if let Some(difficulty) = row.capabilities.min_pow_difficulty {
            if difficulty > RELAY_POW_WARNING_MAX_BITS {
                high_pow_warning_rows.push(row);
            } else if difficulty >= RELAY_POW_NOTICE_MIN_BITS {
                high_pow_notice_rows.push(row);
            }
        }
    }
    if !small_limit_warning_rows.is_empty() {
        let min_limit = small_limit_warning_rows
            .iter()
            .filter_map(|row| row.capabilities.effective_max_event_bytes)
            .min();
        let mut actions = Vec::new();
        if small_limit_warning_has_inbox {
            actions.push(RelayRepairAction::RemoveInboxRelay);
        }
        if small_limit_warning_needs_nip65_removal {
            actions.push(RelayRepairAction::RemoveNip65Relay);
        }
        let recommended = if small_limit_warning_has_inbox {
            RELAY_EVENT_LIMIT_WARNING_BYTES
        } else {
            RELAY_NIP65_EVENT_LIMIT_WARNING_BYTES
        };
        let urls = small_limit_warning_rows
            .iter()
            .map(|row| row.url.clone())
            .collect();
        push_warning_with_actions(
            RelayWarningKind::RelayEventLimitTooSmall,
            RelayWarningSeverity::Warning,
            urls,
            actions,
            min_limit,
            Some(recommended),
        );
    }
    if !inbox_small_limit_notice_rows.is_empty() {
        let min_limit = inbox_small_limit_notice_rows
            .iter()
            .filter_map(|row| row.capabilities.effective_max_event_bytes)
            .min();
        let urls = inbox_small_limit_notice_rows
            .iter()
            .map(|row| row.url.clone())
            .collect();
        push_warning_with_actions(
            RelayWarningKind::RelayEventLimitTooSmall,
            RelayWarningSeverity::Notice,
            urls,
            vec![RelayRepairAction::RemoveInboxRelay],
            min_limit,
            Some(RELAY_EVENT_LIMIT_NOTICE_BYTES),
        );
    }
    if !high_pow_warning_rows.is_empty() {
        let max_pow = high_pow_warning_rows
            .iter()
            .filter_map(|row| row.capabilities.min_pow_difficulty)
            .max()
            .map(u64::from);
        let actions = removal_actions_for_rows(&high_pow_warning_rows);
        let urls = high_pow_warning_rows
            .iter()
            .map(|row| row.url.clone())
            .collect();
        push_warning_with_actions(
            RelayWarningKind::RelayRequiresHighPow,
            RelayWarningSeverity::Warning,
            urls,
            actions,
            max_pow,
            Some(u64::from(RELAY_POW_WARNING_MAX_BITS)),
        );
    }
    if !high_pow_notice_rows.is_empty() {
        let max_pow = high_pow_notice_rows
            .iter()
            .filter_map(|row| row.capabilities.min_pow_difficulty)
            .max()
            .map(u64::from);
        let actions = removal_actions_for_rows(&high_pow_notice_rows);
        let urls = high_pow_notice_rows
            .iter()
            .map(|row| row.url.clone())
            .collect();
        push_warning_with_actions(
            RelayWarningKind::RelayRequiresHighPow,
            RelayWarningSeverity::Notice,
            urls,
            actions,
            max_pow,
            Some(u64::from(RELAY_POW_NOTICE_RECOMMENDED_MAX_BITS)),
        );
    }

    // NIP-65 warnings (policy-refused and persistently unreachable).
    // Both emit Warning (never Notice, never Critical) per account-relay-health.md §3.
    let nip65 = rows
        .iter()
        .filter(|row| row.roles.contains(&RelayRole::Write) || row.roles.contains(&RelayRole::Read))
        .collect::<Vec<_>>();
    let nip65_refused = nip65
        .iter()
        .filter(|row| row.state == RelayHealthState::NotAllowed)
        .map(|row| row.url.clone())
        .collect::<Vec<_>>();
    if !nip65_refused.is_empty() {
        push_warning_with_actions(
            RelayWarningKind::Nip65RelaysNotAllowed,
            RelayWarningSeverity::Warning,
            nip65_refused,
            RelayWarningKind::Nip65RelaysNotAllowed.actions(),
            None,
            None,
        );
    }
    // Exclude Inbox-role rows from Nip65RelayUnreachable so a dual-role relay
    // is reported under InboxRelayUnreachable / AllInboxRelaysUnreachable only.
    let nip65_unreachable_rows = nip65
        .iter()
        .copied()
        .filter(|row| {
            !row.roles.contains(&RelayRole::Inbox) && is_persistently_unreachable(row, now_unix)
        })
        .collect::<Vec<_>>();
    if !nip65_unreachable_rows.is_empty() {
        let max_secs = nip65_unreachable_rows
            .iter()
            .filter_map(|row| observed_unhealthy_secs(row, now_unix))
            .max();
        let urls = nip65_unreachable_rows
            .iter()
            .map(|row| row.url.clone())
            .collect();
        push_warning_with_actions(
            RelayWarningKind::Nip65RelayUnreachable,
            RelayWarningSeverity::Warning,
            urls,
            RelayWarningKind::Nip65RelayUnreachable.actions(),
            max_secs,
            Some(PERSISTENT_UNREACHABLE_MIN_SECS),
        );
    }

    // Total distinct relay count warning across inbox + NIP-65.
    if rows.len() > RECOMMENDED_MAX_TOTAL_RELAYS {
        let severity = if rows.len() > WARNING_MAX_TOTAL_RELAYS {
            RelayWarningSeverity::Warning
        } else {
            RelayWarningSeverity::Notice
        };
        let count = rows.len() as u64;
        push_warning_with_actions(
            RelayWarningKind::TooManyRelays,
            severity,
            rows.iter().map(|row| row.url.clone()).collect(),
            RelayWarningKind::TooManyRelays.actions(),
            Some(count),
            Some(RECOMMENDED_MAX_TOTAL_RELAYS as u64),
        );
    }

    // Apply persisted warning dismissals keyed by `(warning_kind, fingerprint)`
    // so dual-severity kinds (`RelayEventLimitTooSmall`, `RelayRequiresHighPow`)
    // track their `Warning` and `Notice` buckets independently, while still
    // auto-clearing any dismissal that expires, escalates in severity, or no
    // longer matches an active warning once the relevant state is known.
    let mut active_dismissals: BTreeMap<(RelayWarningKind, &str), &WarningDismissal> =
        BTreeMap::new();
    let mut stale_dismissals: Vec<WarningDismissal> = Vec::new();
    for dismissal in dismissals {
        if dismissal.kind.is_critical_kind()
            || dismissal.severity == RelayWarningSeverity::Critical
            || dismissal.expires_at_unix <= now_unix
        {
            stale_dismissals.push(dismissal.clone());
        } else {
            active_dismissals.insert(
                (
                    dismissal.kind,
                    dismissal.affected_relays_fingerprint.as_str(),
                ),
                dismissal,
            );
        }
    }
    let mut matched_keys: BTreeSet<(RelayWarningKind, &str)> = BTreeSet::new();
    for warning in &mut warnings {
        let key = (warning.kind, warning.affected_relays_fingerprint.as_str());
        if warning.severity == RelayWarningSeverity::Critical {
            if let Some(dismissal) = active_dismissals.get(&key) {
                matched_keys.insert(key);
                stale_dismissals.push((*dismissal).clone());
            }
            continue;
        }
        if let Some(dismissal) = active_dismissals.get(&key) {
            matched_keys.insert(key);
            if warning.severity <= dismissal.severity {
                warning.dismissed = true;
                warning.dismissed_until_unix = Some(dismissal.expires_at_unix);
            } else {
                // Auto-clear when severity escalates on the same affected relay set.
                stale_dismissals.push((*dismissal).clone());
            }
        }
    }
    // Prune stored dismissals whose warning resolved or whose affected relay
    // set changed once the relevant relay list(s) — and for NIP-11 warnings,
    // fresh `Available` NIP-11 documents — are known, so removing and later
    // restoring a configuration never resurrects an old snooze while cold-start
    // expired (`Unknown`) or transiently failed (`Unavailable` / `Malformed`)
    // NIP-11 fetches never prematurely wipe a user's 14-day snooze.
    let inbox_known = inbox_list == RelayListPresence::Published;
    let nip65_known = lists.nip65.created_at > 0 || !lists.nip65.relays.is_empty();
    let all_allowed_inbox_nip11_available = inbox
        .iter()
        .filter(|row| row.state != RelayHealthState::NotAllowed)
        .all(|row| row.capabilities.nip11_status == RelayNip11Status::Available);
    let all_allowed_nip11_available = rows
        .iter()
        .filter(|row| row.state != RelayHealthState::NotAllowed)
        .all(|row| row.capabilities.nip11_status == RelayNip11Status::Available);
    for (&key, &dismissal) in &active_dismissals {
        if matched_keys.contains(&key) {
            continue;
        }
        let kind = key.0;
        let relevant_state_known = match kind {
            RelayWarningKind::InboxListEmpty
            | RelayWarningKind::NoAllowedInboxRelay
            | RelayWarningKind::InboxRelaysNotAllowed
            | RelayWarningKind::SingleInboxRelay
            | RelayWarningKind::InboxRelayFailing
            | RelayWarningKind::TooManyInboxRelays
            | RelayWarningKind::InboxRelayUnreachable
            | RelayWarningKind::AllInboxRelaysUnreachable => inbox_known,
            RelayWarningKind::InboxRelayRestrictsSenders => {
                inbox_known && all_allowed_inbox_nip11_available
            }
            RelayWarningKind::Nip65RelayUnreachable | RelayWarningKind::Nip65RelaysNotAllowed => {
                nip65_known
            }
            RelayWarningKind::TooManyRelays => inbox_known && nip65_known,
            RelayWarningKind::RelayEventLimitTooSmall | RelayWarningKind::RelayRequiresHighPow => {
                inbox_known && nip65_known && all_allowed_nip11_available
            }
        };
        if relevant_state_known {
            stale_dismissals.push(dismissal.clone());
        }
    }

    warnings.sort_by_key(|warning| {
        (
            std::cmp::Reverse(warning.severity),
            warning.kind.catalog_priority(),
        )
    });
    let highest_severity = warnings.first().map(|warning| warning.severity);
    let active_highest_severity = warnings
        .iter()
        .filter(|warning| !warning.dismissed)
        .map(|warning| warning.severity)
        .max();
    let health = AccountRelayHealth {
        inbox_list,
        falls_back_to_defaults: inbox
            .iter()
            .all(|row| row.state == RelayHealthState::NotAllowed),
        highest_severity,
        rows,
        warnings,
        active_highest_severity,
    };
    (health, stale_dismissals)
}

fn policy_fault(policy: RelayEndpointPolicy) -> Option<RelayHealthFault> {
    match policy {
        RelayEndpointPolicy::Allowed => None,
        RelayEndpointPolicy::Retired => Some(RelayHealthFault::Retired),
        RelayEndpointPolicy::Invalid => Some(RelayHealthFault::Invalid),
        RelayEndpointPolicy::Unsafe => Some(RelayHealthFault::Unsafe),
    }
}

impl AccountRelayHealth {
    /// The answer a host is told changed: without liveness, check timestamps,
    /// checks in progress, raw streak counters, elapsed-duration ticks, or
    /// transient negative NIP-11 fetch statuses (`Unavailable` / `Malformed`
    /// normalized to `Unknown`), so a check that confirms the answer (or
    /// transient liveness / 5-minute negative-NIP-11-cache flaps) announces
    /// nothing while state/capability/warning/severity/dismissal transitions
    /// always do.
    pub(crate) fn announced(mut self) -> Self {
        for row in &mut self.rows {
            row.liveness = RelayLivenessStatus::Unknown;
            row.checked_at_unix = None;
            row.checking = false;
            row.last_healthy_unix = None;
            row.unhealthy_since_unix = None;
            row.consecutive_failures = 0;
            if row.capabilities.nip11_status != RelayNip11Status::Available {
                row.capabilities.nip11_status = RelayNip11Status::Unknown;
            }
        }
        for warning in &mut self.warnings {
            warning.dismissed_until_unix = None;
            if matches!(
                warning.kind,
                RelayWarningKind::InboxRelayUnreachable
                    | RelayWarningKind::AllInboxRelaysUnreachable
                    | RelayWarningKind::Nip65RelayUnreachable
            ) {
                warning.observed_value = None;
            }
        }
        self
    }

    /// Earliest future Unix timestamp when local relay health can transition
    /// without any network probe or list edit: either an active warning snooze
    /// expiring (`dismissed_until_unix`), or an eligible unreachability streak
    /// (`consecutive_failures >= 2`) crossing the 12-hour hysteresis threshold.
    pub(crate) fn next_local_wakeup_unix(&self, now_unix: u64) -> Option<u64> {
        let snooze_expiry = self
            .warnings
            .iter()
            .filter_map(|warning| warning.dismissed_until_unix)
            .min();
        let hysteresis_crossing = self
            .rows
            .iter()
            .filter(|row| {
                row.state == RelayHealthState::Suspected
                    && matches!(
                        row.fault,
                        Some(RelayHealthFault::Unreachable | RelayHealthFault::TimedOut)
                    )
                    && row.consecutive_failures >= PERSISTENT_UNREACHABLE_MIN_FAILURES
            })
            .filter_map(|row| {
                let threshold = row
                    .unhealthy_since_unix?
                    .saturating_add(PERSISTENT_UNREACHABLE_MIN_SECS);
                (threshold > now_unix).then_some(threshold)
            })
            .min();
        match (snooze_expiry, hysteresis_crossing) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        }
    }

    /// The allowed inbox entries (first [`checks::MAX_CHECKED_RELAYS`] by URL)
    /// and allowed NIP-65-only entries (first [`checks::MAX_CHECKED_RELAYS`]
    /// by URL): what a relay check dials.
    pub(crate) fn checkable_relays(&self) -> CheckTargets {
        let inbox = self
            .rows
            .iter()
            .filter(|row| {
                row.roles.contains(&RelayRole::Inbox) && row.state != RelayHealthState::NotAllowed
            })
            .take(checks::MAX_CHECKED_RELAYS)
            .map(|row| row.url.clone())
            .collect();
        let nip65_only = self
            .rows
            .iter()
            .filter(|row| {
                !row.roles.contains(&RelayRole::Inbox)
                    && (row.roles.contains(&RelayRole::Write)
                        || row.roles.contains(&RelayRole::Read))
                    && row.state != RelayHealthState::NotAllowed
            })
            .take(checks::MAX_CHECKED_RELAYS)
            .map(|row| row.url.clone())
            .collect();
        CheckTargets { inbox, nip65_only }
    }
}

fn observation_from_record(
    record: &RelayHealthObservationRecord,
) -> Option<(ProbeKind, RelayObservation)> {
    let probe_kind = ProbeKind::from_storage_str(&record.probe_kind)?;
    let state = RelayHealthState::from_storage_str(&record.last_state)?;
    let fault = match &record.last_fault {
        Some(raw) => Some(RelayHealthFault::from_storage_str(raw)?),
        None => None,
    };
    if state == RelayHealthState::Unchecked
        && (fault.is_some()
            || record.first_unhealthy_unix.is_some()
            || record.consecutive_failures > 0)
    {
        return None;
    }
    Some((
        probe_kind,
        RelayObservation {
            state,
            fault,
            checked_at_unix: record.checked_at_unix,
            last_healthy_unix: record.last_healthy_unix,
            first_unhealthy_unix: record.first_unhealthy_unix,
            consecutive_failures: record.consecutive_failures,
        },
    ))
}

fn observation_to_record(
    relay_url: &str,
    probe_kind: ProbeKind,
    observation: &RelayObservation,
) -> RelayHealthObservationRecord {
    RelayHealthObservationRecord {
        relay_url: relay_url.to_owned(),
        probe_kind: probe_kind.as_storage_str().to_owned(),
        last_healthy_unix: observation.last_healthy_unix,
        first_unhealthy_unix: observation.first_unhealthy_unix,
        consecutive_failures: observation.consecutive_failures,
        last_state: observation.state.as_storage_str().to_owned(),
        last_fault: observation
            .fault
            .map(|fault| fault.as_storage_str().to_owned()),
        checked_at_unix: observation.checked_at_unix,
    }
}

fn observations_from_records(
    records: &[RelayHealthObservationRecord],
) -> BTreeMap<(String, ProbeKind), RelayObservation> {
    let mut out = BTreeMap::new();
    for record in records {
        if let Some((probe_kind, obs)) = observation_from_record(record) {
            out.insert((record.relay_url.clone(), probe_kind), obs);
        }
    }
    out
}

/// Overlay live in-memory check observations onto decoded persisted rows
/// whenever the live observation is at least as fresh (`>=`).
fn merge_check_snapshot(
    persisted: &[RelayHealthObservationRecord],
    live: &CheckSnapshot,
) -> CheckSnapshot {
    let mut results = observations_from_records(persisted);
    for (key, live_obs) in &live.results {
        let replace = results
            .get(key)
            .is_none_or(|persisted_obs| live_obs.checked_at_unix >= persisted_obs.checked_at_unix);
        if replace {
            results.insert(key.clone(), *live_obs);
        }
    }
    CheckSnapshot {
        results,
        checking: live.checking.clone(),
    }
}

fn dismissal_from_record(record: &RelayWarningDismissalRecord) -> Option<WarningDismissal> {
    Some(WarningDismissal {
        kind: RelayWarningKind::from_storage_str(&record.warning_kind)?,
        affected_relays_fingerprint: record.affected_relays_fingerprint.clone(),
        severity: RelayWarningSeverity::from_storage_str(&record.severity)?,
        dismissed_at_unix: record.dismissed_at_unix,
        expires_at_unix: record.expires_at_unix,
    })
}

fn dismissal_to_record(dismissal: &WarningDismissal) -> RelayWarningDismissalRecord {
    RelayWarningDismissalRecord {
        warning_kind: dismissal.kind.as_storage_str().to_owned(),
        affected_relays_fingerprint: dismissal.affected_relays_fingerprint.clone(),
        severity: dismissal.severity.as_storage_str().to_owned(),
        dismissed_at_unix: dismissal.dismissed_at_unix,
        expires_at_unix: dismissal.expires_at_unix,
    }
}

impl crate::MarmotApp {
    fn relay_health_cache(&self, label: &str) -> Result<Option<DirectoryCache>, crate::AppError> {
        let account = self.account_home().account(label)?;
        if !account.is_active_signing() {
            return Ok(None);
        }
        DirectoryResources::cache_for_account(
            self,
            &DirectoryAccount {
                label: account.label,
                account_id_hex: account.account_id_hex,
                local_signing: account.local_signing,
                active_signing: true,
            },
        )
        .map(Some)
        .map_err(crate::AppError::from)
    }

    /// Load persisted per-relay, per-probe-kind observations for `label` from
    /// `app-cache.sqlite3`.
    pub(crate) fn load_relay_health_observations(
        &self,
        label: &str,
    ) -> Result<BTreeMap<(String, ProbeKind), RelayObservation>, crate::AppError> {
        let Some(cache) = self.relay_health_cache(label)? else {
            return Ok(BTreeMap::new());
        };
        let records = cache
            .relay_health_observations()
            .map_err(crate::AppError::from)?;
        Ok(observations_from_records(&records))
    }

    /// Persist updated per-relay, per-probe-kind observations for `label` into
    /// `app-cache.sqlite3`.
    pub(crate) fn save_relay_health_observations(
        &self,
        label: &str,
        observations: &BTreeMap<(String, ProbeKind), RelayObservation>,
    ) -> Result<(), crate::AppError> {
        if observations.is_empty() {
            return Ok(());
        }
        let Some(cache) = self.relay_health_cache(label)? else {
            return Ok(());
        };
        let records = observations
            .iter()
            .map(|((url, probe_kind), obs)| observation_to_record(url, *probe_kind, obs))
            .collect::<Vec<_>>();
        cache
            .upsert_relay_health_observations(&records)
            .map_err(crate::AppError::from)
    }

    /// Non-dialing projection of cached NIP-11 capabilities and effective
    /// limits for one canonical relay URL.
    pub(crate) fn relay_capabilities_summary(&self, endpoint: &str) -> RelayCapabilitiesSummary {
        self.cached_relay_info(endpoint).into()
    }

    /// Up to [`MAX_WARM_RELAYS`] unique policy-allowed relays to proactively
    /// warm NIP-11 documents for `label`: account inbox relays first, then
    /// NIP-65 relays, then deployment default relays (so repair eligibility
    /// checks also see fresh default capabilities).
    pub(crate) fn relay_caps_warm_targets(
        &self,
        label: &str,
    ) -> Result<Vec<String>, crate::AppError> {
        let lists = self.account_relay_list_status(label)?;
        let mut seen = BTreeSet::new();
        let mut ordered = Vec::new();
        for relay in lists
            .inbox
            .relays
            .iter()
            .chain(lists.nip65.relays.iter())
            .chain(lists.nip65.write_relays.iter())
            .chain(lists.nip65.read_relays.iter())
            .chain(self.inner.relay_urls.iter())
        {
            let url = canonical_relay(relay);
            if seen.insert(url.clone()) {
                ordered.push(url);
            }
        }
        let classified = self.inner.relay_plane.classify_relay_endpoints(ordered);
        Ok(classified
            .into_iter()
            .filter(|item| item.policy == RelayEndpointPolicy::Allowed)
            .map(|item| {
                item.normalized_endpoint
                    .map(|url| canonical_relay(&url))
                    .unwrap_or_else(|| canonical_relay(&item.endpoint))
            })
            .take(MAX_WARM_RELAYS)
            .collect())
    }

    /// Determine checkable inbox and NIP-65 relay targets for `label` from its
    /// cached relay lists and dial policy without reading or pruning persisted
    /// observations/dismissals.
    pub(crate) fn checkable_relays_for_account(
        &self,
        label: &str,
    ) -> Result<CheckTargets, crate::AppError> {
        let lists = self.account_relay_list_status(label)?;
        let (health, _) = account_relay_health_with_dismissals(
            &lists,
            |urls| self.inner.relay_plane.classify_relay_endpoints(urls),
            &CheckSnapshot::default(),
            |_| RelayCapabilitiesSummary::default(),
            &[],
            0,
        );
        Ok(health.checkable_relays())
    }

    fn project_relay_health(
        &self,
        lists: &AccountRelayListStatus,
        checks: &CheckSnapshot,
        dismissals: &[WarningDismissal],
        now_unix: u64,
    ) -> (AccountRelayHealth, Vec<WarningDismissal>) {
        account_relay_health_with_dismissals(
            lists,
            |urls| self.inner.relay_plane.classify_relay_endpoints(urls),
            checks,
            |url| self.relay_capabilities_summary(url),
            dismissals,
            now_unix,
        )
    }

    /// Pure read-only load of cached relay lists, merged persisted + live
    /// check observations, and projected relay health for repair planning and
    /// revalidation. Performs zero network I/O and writes nothing to SQLite.
    pub(crate) fn load_relay_health_for_repair(
        &self,
        label: &str,
        checks: &CheckSnapshot,
        now_unix: u64,
    ) -> Result<(AccountRelayListStatus, CheckSnapshot, AccountRelayHealth), crate::AppError> {
        let cache = self.relay_health_cache(label)?;
        let obs_rows = match &cache {
            Some(cache) => {
                cache
                    .relay_health_snapshot()
                    .map_err(crate::AppError::from)?
                    .0
            }
            None => Vec::new(),
        };
        let lists = self.account_relay_list_status(label)?;
        let merged_snapshot = merge_check_snapshot(&obs_rows, checks);
        let (health, _) = self.project_relay_health(&lists, &merged_snapshot, &[], now_unix);
        Ok((lists, merged_snapshot, health))
    }

    /// Pure in-memory health projection from an already-confirmed
    /// [`AccountRelayListStatus`] and live [`CheckSnapshot`], used when local
    /// directory cache persistence or reload fails after relay publication has
    /// already been acknowledged. Best-effort merges readable persisted
    /// observations and warning dismissals from `app-cache.sqlite3` without
    /// failing on storage errors or re-reading stale directory relay lists.
    pub(crate) fn evaluate_account_relay_health_from_status(
        &self,
        label: &str,
        lists: &AccountRelayListStatus,
        checks: &CheckSnapshot,
    ) -> AccountRelayHealth {
        let (obs_rows, dismissal_records) = self
            .relay_health_cache(label)
            .ok()
            .flatten()
            .and_then(|cache| cache.relay_health_snapshot().ok())
            .unwrap_or_default();
        let dismissals: Vec<_> = dismissal_records
            .iter()
            .filter_map(dismissal_from_record)
            .collect();
        let merged_snapshot = merge_check_snapshot(&obs_rows, checks);
        self.project_relay_health(
            lists,
            &merged_snapshot,
            &dismissals,
            self.wall_now_seconds(),
        )
        .0
    }

    /// Account relay health for a local account, merging persisted observations
    /// and warning dismissals from `app-cache.sqlite3` with any live check
    /// snapshot (`checks`, empty while no worker runs). Best-effort prunes any
    /// expired, escalated, or relay-set-changed dismissals and obsolete
    /// observations for relays that left a known list.
    pub(crate) fn account_relay_health(
        &self,
        label: &str,
        checks: &CheckSnapshot,
    ) -> Result<AccountRelayHealth, crate::AppError> {
        self.account_relay_health_with_list_presence(label, checks, self.wall_now_seconds())
            .map(|(health, _, _)| health)
    }

    /// Like [`Self::account_relay_health`], also returning whether the
    /// account's inbox and NIP-65 lists are known so the worker can prune
    /// obsolete in-memory check observations consistently with SQLite.
    ///
    /// The answer is as of `now_unix`. Pass the same value to
    /// [`AccountRelayHealth::next_local_wakeup_unix`]: with a later one, a
    /// threshold crossed in between is in neither the answer nor the wakeup.
    pub(crate) fn account_relay_health_with_list_presence(
        &self,
        label: &str,
        checks: &CheckSnapshot,
        now_unix: u64,
    ) -> Result<(AccountRelayHealth, bool, bool), crate::AppError> {
        // Load persisted observations and dismissals in one consistent SQLite
        // snapshot BEFORE reading relay lists so neither a concurrent relay-list
        // switch nor a completed check can cause a stale reader to delete a
        // newer dismissal or observation.
        let cache = self.relay_health_cache(label)?;
        let (observation_records, dismissal_records) = match &cache {
            Some(cache) => cache
                .relay_health_snapshot()
                .map_err(crate::AppError::from)?,
            None => (Vec::new(), Vec::new()),
        };
        let dismissals: Vec<_> = dismissal_records
            .iter()
            .filter_map(dismissal_from_record)
            .collect();
        let lists = self.account_relay_list_status(label)?;
        let inbox_known = lists.inbox.created_at > 0 || !lists.inbox.relays.is_empty();
        let nip65_known = lists.nip65.created_at > 0 || !lists.nip65.relays.is_empty();
        let merged_snapshot = merge_check_snapshot(&observation_records, checks);
        let (health, stale_dismissals) =
            self.project_relay_health(&lists, &merged_snapshot, &dismissals, now_unix);
        if let Some(cache) = &cache {
            if !stale_dismissals.is_empty() {
                let stale_records = stale_dismissals
                    .iter()
                    .map(dismissal_to_record)
                    .collect::<Vec<_>>();
                if let Err(error) = cache.delete_stale_relay_warning_dismissals(&stale_records) {
                    tracing::debug!(
                        target: "marmot_app::relay_health",
                        method = "account_relay_health",
                        error_kind = crate::AppError::from(error).privacy_safe_kind(),
                        "best-effort stale relay warning dismissal cleanup failed"
                    );
                }
            }
            if !observation_records.is_empty() && (inbox_known || nip65_known) {
                let active_keys: BTreeSet<(&str, ProbeKind)> = health
                    .rows
                    .iter()
                    .map(|row| {
                        let probe_kind = if row.roles.contains(&RelayRole::Inbox) {
                            ProbeKind::Inbox
                        } else {
                            ProbeKind::Nip65
                        };
                        (row.url.as_str(), probe_kind)
                    })
                    .collect();
                let obsolete: Vec<(String, String, u64)> = observation_records
                    .into_iter()
                    .filter_map(|record| {
                        let probe_kind = ProbeKind::from_storage_str(&record.probe_kind)?;
                        let list_known = match probe_kind {
                            ProbeKind::Inbox => inbox_known,
                            ProbeKind::Nip65 => nip65_known,
                        };
                        if list_known
                            && !active_keys.contains(&(record.relay_url.as_str(), probe_kind))
                        {
                            Some((record.relay_url, record.probe_kind, record.checked_at_unix))
                        } else {
                            None
                        }
                    })
                    .collect();
                if !obsolete.is_empty()
                    && let Err(error) = cache.delete_obsolete_relay_health_observations(&obsolete)
                {
                    tracing::debug!(
                        target: "marmot_app::relay_health",
                        method = "account_relay_health",
                        error_kind = crate::AppError::from(error).privacy_safe_kind(),
                        "best-effort obsolete relay health observation cleanup failed"
                    );
                }
            }
        }
        Ok((health, inbox_known, nip65_known))
    }

    fn inactive_account_error(&self, label: &str) -> crate::AppError {
        let account = match self.account_home().account(label) {
            Ok(account) => account,
            Err(error) => return crate::AppError::from(error),
        };
        match hex::decode(&account.account_id_hex) {
            Ok(bytes) => {
                crate::AppError::from(cgka_traits::TransportAdapterError::AccountNotActive(
                    cgka_traits::MemberId::new(bytes),
                ))
            }
            Err(_) => crate::AppError::InvalidPublicKey,
        }
    }

    /// Persist a dismissal (snooze) for `(kind, affected_relays_fingerprint)`
    /// on `label`. Rejects `Critical` warnings with
    /// [`crate::AppError::RelayWarningNotDismissible`]. Returns `true` when an
    /// active, non-dismissed warning matching both `kind` and
    /// `affected_relays_fingerprint` was dismissed, or `false` when the warning
    /// is absent, already dismissed, or its fingerprint changed concurrently.
    pub(crate) fn dismiss_relay_warning(
        &self,
        label: &str,
        kind: RelayWarningKind,
        affected_relays_fingerprint: &str,
        checks: &CheckSnapshot,
    ) -> Result<bool, crate::AppError> {
        if kind.is_critical_kind() {
            return Err(crate::AppError::RelayWarningNotDismissible);
        }
        let Some(cache) = self.relay_health_cache(label)? else {
            return Err(self.inactive_account_error(label));
        };
        let current = self.account_relay_health(label, checks)?;
        let Some(warning) = current.warnings.iter().find(|warning| {
            warning.kind == kind
                && !warning.dismissed
                && warning.affected_relays_fingerprint == affected_relays_fingerprint
        }) else {
            return Ok(false);
        };
        if warning.severity == RelayWarningSeverity::Critical {
            return Err(crate::AppError::RelayWarningNotDismissible);
        }
        let now = self.wall_now_seconds();
        let record = RelayWarningDismissalRecord {
            warning_kind: kind.as_storage_str().to_owned(),
            affected_relays_fingerprint: warning.affected_relays_fingerprint.clone(),
            severity: warning.severity.as_storage_str().to_owned(),
            dismissed_at_unix: now,
            expires_at_unix: now.saturating_add(DEFAULT_RELAY_WARNING_SNOOZE_SECS),
        };
        cache
            .put_relay_warning_dismissal(&record)
            .map_err(crate::AppError::from)?;
        Ok(true)
    }

    /// Clear all persisted relay warning dismissals for `label`.
    pub(crate) fn clear_dismissed_relay_warnings(
        &self,
        label: &str,
    ) -> Result<(), crate::AppError> {
        let Some(cache) = self.relay_health_cache(label)? else {
            return Err(self.inactive_account_error(label));
        };
        cache
            .clear_relay_warning_dismissals()
            .map_err(crate::AppError::from)
    }
}

#[cfg(test)]
mod tests {
    use super::checks::{CheckRecord, ProbeKind, ProbeOutcome, established_probes};
    use super::*;
    use transport_nostr::RelaySafetyPolicy;

    use RelayWarningKind::{
        AllInboxRelaysUnreachable, InboxListEmpty, InboxRelayFailing, InboxRelayUnreachable,
        InboxRelaysNotAllowed, Nip65RelayUnreachable, Nip65RelaysNotAllowed, NoAllowedInboxRelay,
        SingleInboxRelay, TooManyInboxRelays, TooManyRelays,
    };
    use RelayWarningSeverity::{Critical, Notice, Warning};

    fn retired() -> String {
        format!(
            "wss://{}",
            crate::retired_relay_hosts()
                .first()
                .expect("a configured retired host")
        )
    }

    /// Lists with `inbox` published, or none held when `None`, and one
    /// NIP-65 relay. A "legacy" case's inbox has no timestamp, as cache
    /// records written before timestamps were kept.
    fn lists(case: &str, inbox: Option<Vec<String>>) -> AccountRelayListStatus {
        let mut lists = AccountRelayListStatus::empty();
        lists.nip65.created_at = 10;
        lists.nip65.relays = vec!["wss://write.example".into()];
        lists.nip65.write_relays = lists.nip65.relays.clone();
        if let Some(inbox) = inbox {
            lists.inbox.created_at = if case.starts_with("legacy") { 0 } else { 10 };
            lists.inbox.relays = inbox;
        }
        lists.refresh();
        lists
    }

    fn health(lists: &AccountRelayListStatus) -> AccountRelayHealth {
        checked_health(lists, &CheckSnapshot::default())
    }

    fn checked_health(
        lists: &AccountRelayListStatus,
        checks: &CheckSnapshot,
    ) -> AccountRelayHealth {
        account_relay_health_with_dismissals(
            lists,
            |urls| RelaySafetyPolicy::default().classify_endpoints(urls),
            checks,
            |_| RelayCapabilitiesSummary::default(),
            &[],
            1_000,
        )
        .0
    }

    fn simple_obs(
        state: RelayHealthState,
        fault: Option<RelayHealthFault>,
        checked_at_unix: u64,
    ) -> RelayObservation {
        RelayObservation::merge(
            None,
            CheckRecord {
                state,
                fault,
                checked_at_unix,
            },
        )
    }

    /// Each inbox setup raises exactly the warnings its condition names, and
    /// an inbox list MDK does not hold raises none: a wrong Critical on a
    /// healthy account that has not loaded its list yet is the worst answer.
    /// A list whose every entry is refused raises a Critical where the device
    /// used to fall back to the defaults with no warning at all.
    #[test]
    fn inbox_setups_raise_exactly_their_warnings() {
        let a = "wss://a.example".to_owned();
        let b = "wss://b.example".to_owned();
        type Case<'a> = (
            &'a str,
            Option<Vec<String>>,
            RelayListPresence,
            bool,
            &'a [(RelayWarningKind, RelayWarningSeverity, Vec<String>)],
        );
        let cases: [Case; 8] = [
            ("not loaded", None, RelayListPresence::Unknown, true, &[]),
            (
                "empty",
                Some(vec![]),
                RelayListPresence::Published,
                true,
                &[(InboxListEmpty, Critical, vec![])],
            ),
            (
                "single",
                Some(vec![a.clone()]),
                RelayListPresence::Published,
                false,
                &[(SingleInboxRelay, Notice, vec![a.clone()])],
            ),
            (
                "one retired among several",
                Some(vec![a.clone(), retired(), b.clone()]),
                RelayListPresence::Published,
                false,
                &[(InboxRelaysNotAllowed, Warning, vec![retired()])],
            ),
            (
                "one retired beside a single allowed",
                Some(vec![retired(), a.clone()]),
                RelayListPresence::Published,
                false,
                &[
                    (InboxRelaysNotAllowed, Warning, vec![retired()]),
                    (SingleInboxRelay, Notice, vec![a.clone()]),
                ],
            ),
            (
                "none allowed",
                Some(vec![
                    retired(),
                    "ws://plain.example".into(),
                    "not a url".into(),
                ]),
                RelayListPresence::Published,
                true,
                &[(
                    NoAllowedInboxRelay,
                    Critical,
                    vec!["not a url".into(), "ws://plain.example".into(), retired()],
                )],
            ),
            (
                "healthy",
                Some(vec![a.clone(), b.clone()]),
                RelayListPresence::Published,
                false,
                &[],
            ),
            (
                "legacy, one retired",
                Some(vec![a.clone(), retired(), b.clone()]),
                RelayListPresence::Published,
                false,
                &[(InboxRelaysNotAllowed, Warning, vec![retired()])],
            ),
        ];
        for (case, inbox, presence, on_defaults, expected) in cases {
            let health = health(&lists(case, inbox));
            let warnings = health
                .warnings
                .iter()
                .map(|warning| (warning.kind, warning.severity, warning.relays.clone()))
                .collect::<Vec<_>>();
            assert_eq!(warnings, expected, "{case}");
            assert_eq!(health.inbox_list, presence, "{case}");
            assert_eq!(health.falls_back_to_defaults, on_defaults, "{case}");
            assert_eq!(
                health.highest_severity,
                expected.first().map(|(_, severity, _)| *severity),
                "{case}"
            );
            assert_eq!(
                health.active_highest_severity, health.highest_severity,
                "{case}"
            );
        }
    }

    /// A relay several lists name is one row with each role once, and a
    /// refused relay says why, whichever list names it.
    #[test]
    fn rows_join_roles_and_carry_the_policy_fault() {
        let mut lists = lists("rows", Some(vec!["wss://a.example/".into(), retired()]));
        lists.nip65.read_relays = vec!["wss://A.example".into(), "ws://plain.example".into()];
        let health = health(&lists);
        let rows = health
            .rows
            .iter()
            .map(|row| (row.url.as_str(), row.roles.clone(), row.state, row.fault))
            .collect::<Vec<_>>();
        let retired = retired();
        assert_eq!(
            rows,
            vec![
                (
                    "ws://plain.example",
                    vec![RelayRole::Read],
                    RelayHealthState::NotAllowed,
                    Some(RelayHealthFault::Unsafe)
                ),
                (
                    "wss://a.example",
                    vec![RelayRole::Inbox, RelayRole::Read],
                    RelayHealthState::Unchecked,
                    None
                ),
                (
                    retired.as_str(),
                    vec![RelayRole::Inbox],
                    RelayHealthState::NotAllowed,
                    Some(RelayHealthFault::Retired)
                ),
                (
                    "wss://write.example",
                    vec![RelayRole::Write],
                    RelayHealthState::Unchecked,
                    None
                ),
            ]
        );
    }

    /// What one check run establishes per relay. An answer decides at once;
    /// a refusal is `Failing` only under the account's own key on an inbox
    /// probe; a NIP-65 unauthenticated refusal is at most `Suspected`; a rate
    /// limit is never a fault; and silence counts only beside a relay of the
    /// same run that answered, so a run from an offline device changes nothing.
    #[test]
    fn a_check_run_establishes_only_what_an_answer_proves() {
        use RelayHealthFault as F;
        use RelayHealthState::{Failing, Healthy, Suspected};
        use transport_nostr::DirectoryInspectionError::*;

        let run = |results: &[(&str, Result<(), transport_nostr::DirectoryInspectionError>)],
                   local_key: bool| {
            checks::established(
                results
                    .iter()
                    .map(|(relay, result)| ((*relay).to_owned(), result.clone()))
                    .collect(),
                local_key,
                7,
            )
            .into_iter()
            .map(|((relay, kind), outcome)| {
                assert_eq!(kind, ProbeKind::Inbox);
                let summarized = match outcome {
                    ProbeOutcome::Established(record) => {
                        assert_eq!(record.checked_at_unix, 7);
                        Some((record.state, record.fault))
                    }
                    ProbeOutcome::AnsweredInconclusive { checked_at_unix } => {
                        assert_eq!(checked_at_unix, 7);
                        None
                    }
                    ProbeOutcome::NoEvidence => None,
                };
                (relay, summarized)
            })
            .collect::<Vec<_>>()
        };
        let results = [
            ("a-served", Ok(())),
            ("b-auth", Err(AuthenticationRequired)),
            ("c-pay", Err(PaymentRequired)),
            ("d-restricted", Err(Restricted)),
            ("e-rate-limited", Err(RateLimited)),
            ("e2-auth-rate-limited", Err(AuthenticationRateLimited)),
            ("e3-auth-unread", Err(AuthenticationUnconfirmed)),
            ("e4-auth-signing", Err(AuthenticationTimedOut)),
            ("f-unexplained", Err(Unexplained)),
            ("g-closed-port", Err(Unreachable)),
            ("h-silent", Err(TimedOut)),
        ];
        let owned = |relay: &str| relay.to_owned();
        for (local_key, refused) in [(true, Failing), (false, Suspected)] {
            assert_eq!(
                run(&results, local_key),
                vec![
                    (owned("a-served"), Some((Healthy, None))),
                    (
                        owned("b-auth"),
                        Some((refused, Some(F::AuthenticationRequired)))
                    ),
                    (owned("c-pay"), Some((refused, Some(F::PaymentRequired)))),
                    (owned("d-restricted"), Some((refused, Some(F::Restricted)))),
                    (owned("e-rate-limited"), None),
                    (owned("e2-auth-rate-limited"), None),
                    (
                        owned("e3-auth-unread"),
                        Some((Suspected, Some(F::AuthenticationRequired)))
                    ),
                    (
                        owned("e4-auth-signing"),
                        Some((Suspected, Some(F::AuthenticationRequired)))
                    ),
                    (
                        owned("f-unexplained"),
                        Some((Suspected, Some(F::Unexplained)))
                    ),
                    (
                        owned("g-closed-port"),
                        Some((Suspected, Some(F::Unreachable)))
                    ),
                    (owned("h-silent"), Some((Suspected, Some(F::TimedOut)))),
                ],
                "local key: {local_key}"
            );
        }
        // NIP-65 unauthenticated probes never produce `Failing`, even under local key,
        // and still participate in the shared offline-device rule.
        let mixed = BTreeMap::from([
            (
                owned("a-nip65-auth"),
                (ProbeKind::Nip65, Err(AuthenticationRequired)),
            ),
            (owned("b-nip65-dead"), (ProbeKind::Nip65, Err(Unreachable))),
            (owned("c-inbox-dead"), (ProbeKind::Inbox, Err(TimedOut))),
        ]);
        let mixed_out = established_probes(mixed, true, 11);
        assert_eq!(
            mixed_out[&(owned("a-nip65-auth"), ProbeKind::Nip65)],
            ProbeOutcome::Established(CheckRecord {
                state: Suspected,
                fault: Some(F::AuthenticationRequired),
                checked_at_unix: 11,
            })
        );
        assert_eq!(
            mixed_out[&(owned("b-nip65-dead"), ProbeKind::Nip65)],
            ProbeOutcome::Established(CheckRecord {
                state: Suspected,
                fault: Some(F::Unreachable),
                checked_at_unix: 11,
            })
        );
        assert_eq!(
            mixed_out[&(owned("c-inbox-dead"), ProbeKind::Inbox)],
            ProbeOutcome::Established(CheckRecord {
                state: Suspected,
                fault: Some(F::TimedOut),
                checked_at_unix: 11,
            })
        );

        // A rate limit is an answer: the relay is there.
        assert_eq!(
            run(&[("a", Err(RateLimited)), ("b", Err(Unreachable))], true),
            vec![
                (owned("a"), None),
                (owned("b"), Some((Suspected, Some(F::Unreachable))))
            ]
        );
        // Local queue backpressure says nothing of the relay AND does not count
        // as an answer that would blame an unreachable peer on an offline device.
        assert_eq!(
            run(&[("a", Ok(())), ("b", Err(LocalBusy))], true),
            vec![(owned("a"), Some((Healthy, None))), (owned("b"), None)]
        );
        assert_eq!(
            run(&[("a", Err(LocalBusy)), ("b", Err(Unreachable))], true),
            vec![(owned("a"), None), (owned("b"), None)]
        );
        // No relay answered: nothing is established.
        assert_eq!(
            run(&[("a", Err(Unreachable)), ("b", Err(TimedOut))], true),
            vec![(owned("a"), None), (owned("b"), None)]
        );
        assert_eq!(
            run(&[("a", Err(Unreachable))], true),
            vec![(owned("a"), None)]
        );
    }

    /// Check states raise their warnings: a failing relay beside a usable
    /// one is a Warning, and the Critical fires once every entry is refused
    /// or failing. An unchecked or transient suspected entry keeps the list
    /// usable, so it never makes a Critical.
    #[test]
    fn failing_inbox_relays_raise_warnings_and_unverified_ones_none() {
        use RelayHealthState::{Failing, Healthy, Suspected};
        let a = "wss://a.example".to_owned();
        let b = "wss://b.example".to_owned();
        let checks = |states: &[(&str, RelayHealthState)]| CheckSnapshot {
            results: states
                .iter()
                .map(|(url, state)| {
                    let fault = match state {
                        Failing => Some(RelayHealthFault::AuthenticationRequired),
                        Suspected => Some(RelayHealthFault::Unreachable),
                        _ => None,
                    };
                    (
                        ((*url).to_owned(), ProbeKind::Inbox),
                        simple_obs(*state, fault, 9),
                    )
                })
                .collect(),
            checking: Default::default(),
        };
        type Case<'a> = (
            &'a str,
            Vec<String>,
            CheckSnapshot,
            Vec<(RelayWarningKind, RelayWarningSeverity, Vec<String>)>,
        );
        let cases: [Case; 6] = [
            (
                "one failing beside a healthy",
                vec![a.clone(), b.clone()],
                checks(&[(&a, Failing), (&b, Healthy)]),
                vec![
                    (InboxRelayFailing, Warning, vec![a.clone()]),
                    (SingleInboxRelay, Notice, vec![b.clone()]),
                ],
            ),
            (
                "one failing beside an unchecked",
                vec![a.clone(), b.clone()],
                checks(&[(&a, Failing)]),
                vec![
                    (InboxRelayFailing, Warning, vec![a.clone()]),
                    (SingleInboxRelay, Notice, vec![b.clone()]),
                ],
            ),
            (
                "every entry failing",
                vec![a.clone(), b.clone()],
                checks(&[(&a, Failing), (&b, Failing)]),
                vec![(NoAllowedInboxRelay, Critical, vec![a.clone(), b.clone()])],
            ),
            (
                "failing beside a retired relay",
                vec![a.clone(), retired()],
                checks(&[(&a, Failing)]),
                vec![(NoAllowedInboxRelay, Critical, vec![a.clone(), retired()])],
            ),
            (
                "every entry suspected transiently",
                vec![a.clone(), b.clone()],
                checks(&[(&a, Suspected), (&b, Suspected)]),
                vec![],
            ),
            (
                "suspected beside a retired relay",
                vec![a.clone(), retired()],
                checks(&[(&a, Suspected)]),
                vec![
                    (InboxRelaysNotAllowed, Warning, vec![retired()]),
                    (SingleInboxRelay, Notice, vec![a.clone()]),
                ],
            ),
        ];
        for (case, inbox, checks, expected) in cases {
            let health = checked_health(&lists(case, Some(inbox)), &checks);
            let warnings = health
                .warnings
                .iter()
                .map(|warning| (warning.kind, warning.severity, warning.relays.clone()))
                .collect::<Vec<_>>();
            assert_eq!(warnings, expected, "{case}");
            assert!(!health.falls_back_to_defaults, "{case}");
        }
    }

    /// Check results reach allowed inbox AND NIP-65 rows (never NotAllowed);
    /// the announced answer scrubs check timestamps, streak counters, and
    /// checks in progress so confirmations announce nothing.
    #[test]
    fn check_results_reach_allowed_rows_and_confirmations_announce_nothing() {
        let a = "wss://a.example".to_owned();
        let mut lists = lists("rows", Some(vec![a.clone(), retired()]));
        lists.nip65.read_relays = vec!["wss://read.example".into()];
        let snapshot = |checked_at_unix, checking: &[&str]| CheckSnapshot {
            results: [
                (&a, ProbeKind::Inbox),
                (&retired(), ProbeKind::Inbox),
                (&"wss://read.example".to_owned(), ProbeKind::Nip65),
            ]
            .into_iter()
            .map(|(url, kind)| {
                (
                    (url.clone(), kind),
                    simple_obs(RelayHealthState::Healthy, None, checked_at_unix),
                )
            })
            .collect(),
            checking: checking.iter().map(|url| (*url).to_owned()).collect(),
        };
        let first = checked_health(&lists, &snapshot(5, &[]));
        let rows = first
            .rows
            .iter()
            .map(|row| {
                (
                    row.url.clone(),
                    row.state,
                    row.checked_at_unix,
                    row.last_healthy_unix,
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            rows,
            vec![
                (a.clone(), RelayHealthState::Healthy, Some(5), Some(5)),
                (
                    "wss://read.example".into(),
                    RelayHealthState::Healthy,
                    Some(5),
                    Some(5)
                ),
                (retired(), RelayHealthState::NotAllowed, None, None),
                (
                    "wss://write.example".into(),
                    RelayHealthState::Unchecked,
                    None,
                    None
                ),
            ]
        );
        let again = checked_health(
            &lists,
            &snapshot(6, &[&a, "wss://read.example", &retired()]),
        );
        let checking = again
            .rows
            .iter()
            .filter(|row| row.checking)
            .map(|row| row.url.clone())
            .collect::<Vec<_>>();
        assert_eq!(checking, vec![a.clone(), "wss://read.example".into()]);
        assert_ne!(first, again);
        assert_eq!(first.announced(), again.announced());
    }

    /// Observation merge resets failure streaks on a clean answer, tracks
    /// unreachable streaks across checks, and never conflates reachable
    /// refusals with unreachability hysteresis.
    #[test]
    fn observation_merge_tracks_hysteresis_and_resets_on_healthy() {
        let obs1 = RelayObservation::merge(
            None,
            CheckRecord {
                state: RelayHealthState::Healthy,
                fault: None,
                checked_at_unix: 100,
            },
        );
        assert_eq!(obs1.last_healthy_unix, Some(100));
        assert_eq!(obs1.first_unhealthy_unix, None);
        assert_eq!(obs1.consecutive_failures, 0);

        let obs2 = RelayObservation::merge(
            Some(&obs1),
            CheckRecord {
                state: RelayHealthState::Suspected,
                fault: Some(RelayHealthFault::Unreachable),
                checked_at_unix: 1_000,
            },
        );
        assert_eq!(obs2.last_healthy_unix, Some(100));
        assert_eq!(obs2.first_unhealthy_unix, Some(1_000));
        assert_eq!(obs2.consecutive_failures, 1);

        let obs3 = RelayObservation::merge(
            Some(&obs2),
            CheckRecord {
                state: RelayHealthState::Suspected,
                fault: Some(RelayHealthFault::TimedOut),
                checked_at_unix: 1_000 + PERSISTENT_UNREACHABLE_MIN_SECS,
            },
        );
        assert_eq!(obs3.last_healthy_unix, Some(100));
        assert_eq!(obs3.first_unhealthy_unix, Some(1_000));
        assert_eq!(obs3.consecutive_failures, 2);

        // Switching from a reachable refusal to a single timeout starts a fresh streak.
        let auth_obs = RelayObservation::merge(
            Some(&obs1),
            CheckRecord {
                state: RelayHealthState::Suspected,
                fault: Some(RelayHealthFault::AuthenticationRequired),
                checked_at_unix: 1_000,
            },
        );
        let timeout_after_auth = RelayObservation::merge(
            Some(&auth_obs),
            CheckRecord {
                state: RelayHealthState::Suspected,
                fault: Some(RelayHealthFault::TimedOut),
                checked_at_unix: 1_000 + PERSISTENT_UNREACHABLE_MIN_SECS,
            },
        );
        assert_eq!(
            timeout_after_auth.first_unhealthy_unix,
            Some(1_000 + PERSISTENT_UNREACHABLE_MIN_SECS)
        );
        assert_eq!(timeout_after_auth.consecutive_failures, 1);

        // A clean answer resets the unhealthy streak and updates last_healthy_unix.
        let recovered = RelayObservation::merge(
            Some(&obs3),
            CheckRecord {
                state: RelayHealthState::Healthy,
                fault: None,
                checked_at_unix: 90_000,
            },
        );
        assert_eq!(recovered.last_healthy_unix, Some(90_000));
        assert_eq!(recovered.first_unhealthy_unix, None);
        assert_eq!(recovered.consecutive_failures, 0);
    }

    /// Persistent unreachability warnings fire only at >= 12 hours AND >= 2
    /// consecutive failed checks, escalate to Critical when all usable inbox
    /// relays are persistently unreachable, and cover NIP-65 relays too.
    #[test]
    fn persistent_unreachability_hysteresis_and_escalation() {
        let a = "wss://a.example".to_owned();
        let b = "wss://b.example".to_owned();
        let nip65_a = "wss://write.example".to_owned();
        let nip65_b = "wss://read.example".to_owned();
        let mut status = lists("hysteresis", Some(vec![a.clone(), b.clone()]));
        status.nip65.read_relays = vec![nip65_b.clone()];
        status.refresh();

        // < 12h with 2 failures -> no warning.
        let under_12h = RelayObservation {
            state: RelayHealthState::Suspected,
            fault: Some(RelayHealthFault::Unreachable),
            checked_at_unix: 1_000 + PERSISTENT_UNREACHABLE_MIN_SECS - 1,
            last_healthy_unix: Some(500),
            first_unhealthy_unix: Some(1_000),
            consecutive_failures: 2,
        };
        let health_under = checked_health(
            &status,
            &CheckSnapshot {
                results: BTreeMap::from([((a.clone(), ProbeKind::Inbox), under_12h)]),
                checking: Default::default(),
            },
        );
        assert!(health_under.warnings.is_empty());

        // >= 12h with only 1 failure -> no warning.
        let one_failure = RelayObservation {
            checked_at_unix: 1_000 + PERSISTENT_UNREACHABLE_MIN_SECS,
            consecutive_failures: 1,
            ..under_12h
        };
        let health_one = checked_health(
            &status,
            &CheckSnapshot {
                results: BTreeMap::from([((a.clone(), ProbeKind::Inbox), one_failure)]),
                checking: Default::default(),
            },
        );
        assert!(health_one.warnings.is_empty());

        // >= 12h with 2 failures on one inbox relay + one of two NIP-65-only relays:
        // InboxRelayUnreachable (Warning), Nip65RelayUnreachable (Warning), and
        // SingleInboxRelay (Notice) because the persistently unreachable inbox relay
        // no longer counts as usable (leaving only `b`).
        let persistent = RelayObservation {
            checked_at_unix: 1_000 + PERSISTENT_UNREACHABLE_MIN_SECS,
            consecutive_failures: 2,
            ..under_12h
        };
        let partial = checked_health(
            &status,
            &CheckSnapshot {
                results: BTreeMap::from([
                    ((a.clone(), ProbeKind::Inbox), persistent),
                    ((nip65_a.clone(), ProbeKind::Nip65), persistent),
                ]),
                checking: Default::default(),
            },
        );
        assert_eq!(
            partial
                .warnings
                .iter()
                .map(|w| (
                    w.kind,
                    w.severity,
                    w.relays.clone(),
                    w.observed_value,
                    w.recommended_value
                ))
                .collect::<Vec<_>>(),
            vec![
                (
                    InboxRelayUnreachable,
                    Warning,
                    vec![a.clone()],
                    Some(PERSISTENT_UNREACHABLE_MIN_SECS),
                    Some(PERSISTENT_UNREACHABLE_MIN_SECS),
                ),
                (
                    Nip65RelayUnreachable,
                    Warning,
                    vec![nip65_a.clone()],
                    Some(PERSISTENT_UNREACHABLE_MIN_SECS),
                    Some(PERSISTENT_UNREACHABLE_MIN_SECS),
                ),
                (SingleInboxRelay, Notice, vec![b.clone()], Some(1), Some(2),),
            ]
        );
        assert_eq!(
            partial.warnings[1].actions,
            vec![RelayRepairAction::RemoveNip65Relay]
        );
        // Subsequent check confirming persistent unreachability later does not fire RelayHealthChanged.
        let persistent_later = RelayObservation {
            checked_at_unix: 1_000 + PERSISTENT_UNREACHABLE_MIN_SECS + 3_600,
            consecutive_failures: 3,
            ..persistent
        };
        let partial_later = checked_health(
            &status,
            &CheckSnapshot {
                results: BTreeMap::from([
                    ((a.clone(), ProbeKind::Inbox), persistent_later),
                    ((nip65_a.clone(), ProbeKind::Nip65), persistent_later),
                ]),
                checking: Default::default(),
            },
        );
        assert_eq!(partial.announced(), partial_later.announced());

        // Every inbox relay + every NIP-65 relay persistently unreachable:
        // AllInboxRelaysUnreachable (Critical, shortest outage among relays) +
        // Nip65RelayUnreachable (Warning, longest outage).
        let longer_persistent = RelayObservation {
            checked_at_unix: 1_000 + PERSISTENT_UNREACHABLE_MIN_SECS + 7_200,
            consecutive_failures: 3,
            ..persistent
        };
        let all_down = checked_health(
            &status,
            &CheckSnapshot {
                results: BTreeMap::from([
                    ((a.clone(), ProbeKind::Inbox), persistent),
                    ((b.clone(), ProbeKind::Inbox), longer_persistent),
                    ((nip65_a.clone(), ProbeKind::Nip65), persistent),
                    ((nip65_b.clone(), ProbeKind::Nip65), longer_persistent),
                ]),
                checking: Default::default(),
            },
        );
        assert_eq!(
            all_down
                .warnings
                .iter()
                .map(|w| (w.kind, w.severity, w.relays.clone(), w.observed_value))
                .collect::<Vec<_>>(),
            vec![
                (
                    AllInboxRelaysUnreachable,
                    Critical,
                    vec![a.clone(), b.clone()],
                    Some(PERSISTENT_UNREACHABLE_MIN_SECS),
                ),
                (
                    Nip65RelayUnreachable,
                    Warning,
                    vec![nip65_b.clone(), nip65_a.clone()],
                    Some(PERSISTENT_UNREACHABLE_MIN_SECS + 7_200),
                ),
            ]
        );

        // Mixed critical outage (one Failing + one persistently unreachable, plus
        // one NotAllowed): zero usable inbox relays -> AllInboxRelaysUnreachable
        // only (omits redundant InboxRelaysNotAllowed, InboxRelayFailing,
        // InboxRelayUnreachable, SingleInboxRelay).
        let mixed_critical = lists("mixed-crit", Some(vec![a.clone(), b.clone(), retired()]));
        let mixed_health = checked_health(
            &mixed_critical,
            &CheckSnapshot {
                results: BTreeMap::from([
                    (
                        (a.clone(), ProbeKind::Inbox),
                        simple_obs(
                            RelayHealthState::Failing,
                            Some(RelayHealthFault::AuthenticationRequired),
                            1_000,
                        ),
                    ),
                    ((b.clone(), ProbeKind::Inbox), persistent),
                ]),
                checking: Default::default(),
            },
        );
        assert_eq!(
            mixed_health
                .warnings
                .iter()
                .map(|w| (w.kind, w.severity, w.relays.clone()))
                .collect::<Vec<_>>(),
            vec![(AllInboxRelaysUnreachable, Critical, vec![b.clone()])]
        );

        // Dual-role relay (in both Inbox and NIP-65) persistently unreachable
        // must NOT be duplicated under Nip65RelayUnreachable.
        let mut dual = lists("dual-role", Some(vec![a.clone(), b.clone()]));
        dual.nip65.relays = vec![a.clone(), nip65_a.clone()];
        dual.nip65.write_relays = dual.nip65.relays.clone();
        dual.refresh();
        let dual_health = checked_health(
            &dual,
            &CheckSnapshot {
                results: BTreeMap::from([((a.clone(), ProbeKind::Inbox), persistent)]),
                checking: Default::default(),
            },
        );
        assert_eq!(
            dual_health
                .warnings
                .iter()
                .map(|w| (w.kind, w.severity, w.relays.clone()))
                .collect::<Vec<_>>(),
            vec![
                (InboxRelayUnreachable, Warning, vec![a]),
                (SingleInboxRelay, Notice, vec![b]),
            ]
        );
    }

    /// Relay count thresholds and NIP-65 policy-refused warnings produce the
    /// expected severities and metrics.
    #[test]
    fn relay_count_and_nip65_policy_warnings() {
        let make = |n: usize, prefix: &str| -> Vec<String> {
            (0..n)
                .map(|i| format!("wss://{prefix}-{i:02}.example"))
                .collect()
        };

        // 5 inbox relays -> TooManyInboxRelays (Notice, 5 vs 4, TrimInboxRelays).
        let status_5 = lists("5-inbox", Some(make(5, "in")));
        let h5 = health(&status_5);
        assert_eq!(
            h5.warnings
                .iter()
                .map(|w| (
                    w.kind,
                    w.severity,
                    w.observed_value,
                    w.recommended_value,
                    w.actions.clone()
                ))
                .collect::<Vec<_>>(),
            vec![(
                TooManyInboxRelays,
                Notice,
                Some(5),
                Some(4),
                vec![RelayRepairAction::TrimInboxRelays]
            )]
        );

        // 11 inbox relays (+1 nip65 = 12 total) -> TooManyInboxRelays (Warning, 11 vs 4)
        // + TooManyRelays (Notice, 12 vs 8).
        let status_11 = lists("11-inbox", Some(make(11, "in")));
        let h11 = health(&status_11);
        assert_eq!(
            h11.warnings
                .iter()
                .map(|w| (
                    w.kind,
                    w.severity,
                    w.observed_value,
                    w.recommended_value,
                    w.actions.clone()
                ))
                .collect::<Vec<_>>(),
            vec![
                (
                    TooManyInboxRelays,
                    Warning,
                    Some(11),
                    Some(4),
                    vec![RelayRepairAction::TrimInboxRelays]
                ),
                (
                    TooManyRelays,
                    Notice,
                    Some(12),
                    Some(8),
                    vec![RelayRepairAction::TrimRelays]
                ),
            ]
        );

        // 2 inbox + 15 nip65 = 17 total -> TooManyRelays (Warning, 17 vs 8, TrimRelays).
        let mut status_17 = lists("17-total", Some(make(2, "in")));
        status_17.nip65.relays = make(15, "n65");
        status_17.nip65.write_relays = status_17.nip65.relays.clone();
        status_17.refresh();
        let h17 = health(&status_17);
        assert_eq!(
            h17.warnings
                .iter()
                .map(|w| (
                    w.kind,
                    w.severity,
                    w.observed_value,
                    w.recommended_value,
                    w.actions.clone()
                ))
                .collect::<Vec<_>>(),
            vec![(
                TooManyRelays,
                Warning,
                Some(17),
                Some(8),
                vec![RelayRepairAction::TrimRelays]
            )]
        );

        // 4 allowed inbox relays + 1 retired -> allowed count is 4, so NO
        // TooManyInboxRelays (only InboxRelaysNotAllowed).
        let mut four_plus_retired = make(4, "in");
        four_plus_retired.push(retired());
        let status_4_retired = lists("4-plus-retired", Some(four_plus_retired));
        let h4r = health(&status_4_retired);
        assert_eq!(
            h4r.warnings
                .iter()
                .map(|w| (w.kind, w.severity))
                .collect::<Vec<_>>(),
            vec![(InboxRelaysNotAllowed, Warning)]
        );

        // NIP-65 with one refused beside one allowed -> Warning (metrics None/None,
        // RemoveNip65Relay); all refused -> Warning as well.
        assert_eq!(Nip65RelayUnreachable.severity(), Warning);
        assert_eq!(Nip65RelaysNotAllowed.severity(), Warning);
        let mut nip65_partial = lists("nip65-partial", Some(make(2, "in")));
        nip65_partial.nip65.relays = vec!["wss://ok.example".into(), "ws://plain.example".into()];
        nip65_partial.nip65.write_relays = nip65_partial.nip65.relays.clone();
        nip65_partial.refresh();
        let hp = health(&nip65_partial);
        assert_eq!(
            hp.warnings
                .iter()
                .map(|w| (
                    w.kind,
                    w.severity,
                    w.relays.clone(),
                    w.observed_value,
                    w.recommended_value,
                    w.actions.clone()
                ))
                .collect::<Vec<_>>(),
            vec![(
                Nip65RelaysNotAllowed,
                Warning,
                vec!["ws://plain.example".into()],
                None,
                None,
                vec![RelayRepairAction::RemoveNip65Relay],
            )]
        );

        let mut nip65_all_refused = lists("nip65-all-refused", Some(make(2, "in")));
        nip65_all_refused.nip65.relays = vec!["ws://plain.example".into(), retired()];
        nip65_all_refused.nip65.write_relays = nip65_all_refused.nip65.relays.clone();
        nip65_all_refused.refresh();
        let ha = health(&nip65_all_refused);
        assert_eq!(
            ha.warnings
                .iter()
                .map(|w| (
                    w.kind,
                    w.severity,
                    w.observed_value,
                    w.recommended_value,
                    w.actions.clone()
                ))
                .collect::<Vec<_>>(),
            vec![(
                Nip65RelaysNotAllowed,
                Warning,
                None,
                None,
                vec![RelayRepairAction::RemoveNip65Relay]
            )]
        );
    }

    /// Warning dismissals suppress matching warnings within their TTL, lower
    /// `active_highest_severity` while preserving `highest_severity`, and
    /// auto-clear when expired, when severity escalates, or when the affected
    /// relay set changes.
    #[test]
    fn dismissals_suppress_matching_warnings_and_auto_clear_on_escalation_change_or_expiry() {
        let make = |n: usize| -> Vec<String> {
            (0..n).map(|i| format!("wss://in-{i:02}.example")).collect()
        };
        let status_5 = lists("5", Some(make(5)));
        let base_relays = make(5);
        let fp5 = affected_relays_fingerprint(&base_relays);
        let dismissal = WarningDismissal {
            kind: TooManyInboxRelays,
            affected_relays_fingerprint: fp5,
            severity: Notice,
            dismissed_at_unix: 1_000,
            expires_at_unix: 10_000,
        };

        // Active dismissal within TTL.
        let (dismissed_health, stale) = account_relay_health_with_dismissals(
            &status_5,
            |urls| RelaySafetyPolicy::default().classify_endpoints(urls),
            &CheckSnapshot::default(),
            |_| RelayCapabilitiesSummary::default(),
            std::slice::from_ref(&dismissal),
            5_000,
        );
        assert!(stale.is_empty());
        assert_eq!(dismissed_health.warnings.len(), 1);
        assert!(dismissed_health.warnings[0].dismissed);
        assert_eq!(
            dismissed_health.warnings[0].affected_relays_fingerprint,
            dismissal.affected_relays_fingerprint
        );
        assert_eq!(
            dismissed_health.warnings[0].dismissed_until_unix,
            Some(10_000)
        );
        assert_eq!(dismissed_health.highest_severity, Some(Notice));
        assert_eq!(dismissed_health.active_highest_severity, None);

        // Persisted Critical dismissals are ignored and flagged as stale.
        let empty_inbox = lists("empty", Some(Vec::new()));
        let critical_dismissal = WarningDismissal {
            kind: InboxListEmpty,
            affected_relays_fingerprint: affected_relays_fingerprint(&[]),
            severity: Critical,
            dismissed_at_unix: 1_000,
            expires_at_unix: 10_000,
        };
        let (crit_health, crit_stale) = account_relay_health_with_dismissals(
            &empty_inbox,
            |urls| RelaySafetyPolicy::default().classify_endpoints(urls),
            &CheckSnapshot::default(),
            |_| RelayCapabilitiesSummary::default(),
            std::slice::from_ref(&critical_dismissal),
            5_000,
        );
        assert_eq!(crit_stale, vec![critical_dismissal]);
        assert!(!crit_health.warnings[0].dismissed);
        assert_eq!(crit_health.warnings[0].dismissed_until_unix, None);
        assert_eq!(crit_health.active_highest_severity, Some(Critical));

        // Announced differs between dismissed and active so RelayHealthChanged fires.
        let active_health = health(&status_5);
        assert_ne!(active_health.announced(), dismissed_health.announced());

        // Expired dismissal -> active again and flagged for auto-clear.
        let (expired_health, stale) = account_relay_health_with_dismissals(
            &status_5,
            |urls| RelaySafetyPolicy::default().classify_endpoints(urls),
            &CheckSnapshot::default(),
            |_| RelayCapabilitiesSummary::default(),
            std::slice::from_ref(&dismissal),
            10_000,
        );
        assert_eq!(stale, vec![dismissal.clone()]);
        assert!(!expired_health.warnings[0].dismissed);
        assert_eq!(expired_health.active_highest_severity, Some(Notice));

        // Changed relay set (6 inbox relays) -> auto-cleared.
        let status_6 = lists("6", Some(make(6)));
        let (changed_health, stale) = account_relay_health_with_dismissals(
            &status_6,
            |urls| RelaySafetyPolicy::default().classify_endpoints(urls),
            &CheckSnapshot::default(),
            |_| RelayCapabilitiesSummary::default(),
            std::slice::from_ref(&dismissal),
            5_000,
        );
        assert_eq!(stale, vec![dismissal.clone()]);
        assert!(!changed_health.warnings[0].dismissed);

        // Escalated severity (even with same fingerprint) -> auto-cleared.
        let status_11 = lists("11", Some(make(11)));
        let dismissal_11_notice = WarningDismissal {
            kind: TooManyInboxRelays,
            affected_relays_fingerprint: affected_relays_fingerprint(&make(11)),
            severity: Notice,
            dismissed_at_unix: 1_000,
            expires_at_unix: 10_000,
        };
        let (escalated_health, stale) = account_relay_health_with_dismissals(
            &status_11,
            |urls| RelaySafetyPolicy::default().classify_endpoints(urls),
            &CheckSnapshot::default(),
            |_| RelayCapabilitiesSummary::default(),
            std::slice::from_ref(&dismissal_11_notice),
            5_000,
        );
        assert_eq!(stale, vec![dismissal_11_notice]);
        assert!(!escalated_health.warnings[0].dismissed);
        assert_eq!(escalated_health.active_highest_severity, Some(Warning));
    }

    /// A `rate-limited:` answer proves the relay is reachable: it must reset an
    /// active unreachability streak without claiming `Healthy`, so a timeout
    /// before and another timeout 12+ hours after a rate-limited response cannot
    /// combine into a false persistent unreachability warning.
    #[test]
    fn rate_limit_interrupts_unreachable_streak_without_claiming_healthy() {
        use transport_nostr::DirectoryInspectionError::{RateLimited, TimedOut};

        let a = "wss://a.example".to_owned();
        let b = "wss://b.example".to_owned();
        let status = lists("rate-limit-streak", Some(vec![a.clone(), b.clone()]));

        // Fresh rate limit establishes nothing (stays Unchecked).
        let a_key = (a.clone(), ProbeKind::Inbox);
        let fresh_rl =
            checks::established(BTreeMap::from([(a.clone(), Err(RateLimited))]), true, 100);
        assert_eq!(
            RelayObservation::apply(None, fresh_rl[&a_key]),
            None,
            "fresh rate-limited relay must stay Unchecked"
        );

        // Check 1 (t=1000): a times out while b answers -> streak starts at 1.
        let run1 = checks::established(
            BTreeMap::from([(a.clone(), Err(TimedOut)), (b.clone(), Ok(()))]),
            true,
            1_000,
        );
        let obs1 = RelayObservation::apply(None, run1[&a_key]).unwrap();
        assert_eq!(obs1.first_unhealthy_unix, Some(1_000));
        assert_eq!(obs1.consecutive_failures, 1);

        // Check 2 (t=1000 + 6h): a answers rate-limited -> streak resets without becoming Healthy.
        let t2 = 1_000 + 6 * 60 * 60;
        let run2 = checks::established(
            BTreeMap::from([(a.clone(), Err(RateLimited)), (b.clone(), Ok(()))]),
            true,
            t2,
        );
        let obs2 = RelayObservation::apply(Some(&obs1), run2[&a_key]).unwrap();
        assert_eq!(obs2.state, RelayHealthState::Unchecked);
        assert_eq!(obs2.fault, None);
        assert_eq!(obs2.last_healthy_unix, None);
        assert_eq!(obs2.first_unhealthy_unix, None);
        assert_eq!(obs2.consecutive_failures, 0);

        // Check 3 (t=1000 + 13h): a times out again -> fresh streak (failures=1, since=t3),
        // so NO InboxRelayUnreachable warning is raised.
        let t3 = 1_000 + 13 * 60 * 60;
        let run3 = checks::established(
            BTreeMap::from([(a.clone(), Err(TimedOut)), (b.clone(), Ok(()))]),
            true,
            t3,
        );
        let obs3 = RelayObservation::apply(Some(&obs2), run3[&a_key]).unwrap();
        assert_eq!(obs3.first_unhealthy_unix, Some(t3));
        assert_eq!(obs3.consecutive_failures, 1);

        let projection = checked_health(
            &status,
            &CheckSnapshot {
                results: BTreeMap::from([(a_key, obs3)]),
                checking: Default::default(),
            },
        );
        assert!(
            projection
                .warnings
                .iter()
                .all(|w| w.kind != InboxRelayUnreachable && w.kind != AllInboxRelaysUnreachable)
        );
    }

    #[test]
    fn repeated_dismiss_preserves_original_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let account = marmot_account::AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let app = crate::MarmotApp::with_relay_and_config(
            dir.path(),
            "wss://a.example".to_owned(),
            crate::MarmotAppConfig::default(),
        );
        let mut lists = AccountRelayListStatus::empty();
        lists.nip65.created_at = crate::unix_now_seconds();
        lists.nip65.relays = vec!["wss://a.example".to_owned()];
        lists.inbox.created_at = lists.nip65.created_at;
        lists.inbox.relays = vec!["wss://a.example".to_owned()];
        lists.refresh();
        app.directory()
            .remember_directory_relay_lists(&account.account_id_hex, &lists)
            .unwrap();

        let checks = CheckSnapshot::default();
        let initial = app.account_relay_health(&account.label, &checks).unwrap();
        let fp = initial
            .warnings
            .iter()
            .find(|w| w.kind == SingleInboxRelay)
            .unwrap()
            .affected_relays_fingerprint
            .clone();

        // Critical warning kinds are always rejected with RelayWarningNotDismissible.
        for critical_kind in [
            InboxListEmpty,
            NoAllowedInboxRelay,
            AllInboxRelaysUnreachable,
        ] {
            let err = app
                .dismiss_relay_warning(&account.label, critical_kind, &fp, &checks)
                .expect_err("critical warning must not be dismissible");
            assert!(matches!(err, crate::AppError::RelayWarningNotDismissible));
        }

        // A stale fingerprint never snoozes the active warning.
        assert!(
            !app.dismiss_relay_warning(&account.label, SingleInboxRelay, "stale-fp", &checks)
                .unwrap()
        );
        assert!(
            !app.account_relay_health(&account.label, &checks)
                .unwrap()
                .warnings
                .iter()
                .find(|w| w.kind == SingleInboxRelay)
                .unwrap()
                .dismissed
        );

        assert!(
            app.dismiss_relay_warning(&account.label, SingleInboxRelay, &fp, &checks)
                .unwrap()
        );
        // Rewrite the stored record's expiry to a distinct future timestamp to
        // verify a repeated dismissal is a no-op that does not extend expiry.
        let cache = app.directory_cache_for_account(&account).unwrap();
        let mut record = cache
            .relay_warning_dismissals()
            .unwrap()
            .into_iter()
            .find(|r| r.warning_kind == SingleInboxRelay.as_storage_str())
            .unwrap();
        let original_expiry = crate::unix_now_seconds().saturating_add(3_600);
        record.expires_at_unix = original_expiry;
        cache.put_relay_warning_dismissal(&record).unwrap();

        assert!(
            !app.dismiss_relay_warning(&account.label, SingleInboxRelay, &fp, &checks)
                .unwrap()
        );
        let after = cache
            .relay_warning_dismissals()
            .unwrap()
            .into_iter()
            .find(|r| r.warning_kind == SingleInboxRelay.as_storage_str())
            .unwrap();
        assert_eq!(after.expires_at_unix, original_expiry);
    }

    /// Persisted observations are keyed by `(relay_url, probe_kind)` so:
    /// - A relay that passed an unauthenticated NIP-65 probe does NOT appear
    ///   `Healthy` when promoted to the inbox list until an inbox check passes.
    /// - A relay that was `Failing` on an authenticated inbox check does NOT
    ///   appear `Failing` when removed from the inbox list while staying on
    ///   NIP-65.
    #[test]
    fn probe_kind_isolates_inbox_and_nip65_observations_across_role_transitions() {
        let dir = tempfile::tempdir().unwrap();
        let account = marmot_account::AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let app = crate::MarmotApp::with_relay_and_config(
            dir.path(),
            "wss://promoted.example".to_owned(),
            crate::MarmotAppConfig::default(),
        );
        let promoted = "wss://promoted.example".to_owned();
        let demoted = "wss://demoted.example".to_owned();

        // Seed persisted observations: `promoted` passed a NIP-65 probe,
        // while `demoted` failed an authenticated inbox probe.
        app.save_relay_health_observations(
            &account.label,
            &BTreeMap::from([
                (
                    (promoted.clone(), ProbeKind::Nip65),
                    simple_obs(RelayHealthState::Healthy, None, 1_000),
                ),
                (
                    (demoted.clone(), ProbeKind::Inbox),
                    simple_obs(
                        RelayHealthState::Failing,
                        Some(RelayHealthFault::AuthenticationRequired),
                        1_000,
                    ),
                ),
            ]),
        )
        .unwrap();

        // Phase 1: `promoted` is NIP-65-only -> Healthy; `demoted` is Inbox + NIP-65 -> Failing.
        let mut phase1 = AccountRelayListStatus::empty();
        phase1.nip65.created_at = 1_000;
        phase1.nip65.relays = vec![promoted.clone(), demoted.clone()];
        phase1.inbox.created_at = 1_000;
        phase1.inbox.relays = vec![demoted.clone()];
        phase1.refresh();
        app.directory()
            .remember_directory_relay_lists(&account.account_id_hex, &phase1)
            .unwrap();

        let h1 = app
            .account_relay_health(&account.label, &CheckSnapshot::default())
            .unwrap();
        assert_eq!(
            h1.rows.iter().find(|r| r.url == promoted).unwrap().state,
            RelayHealthState::Healthy
        );
        assert_eq!(
            h1.rows.iter().find(|r| r.url == demoted).unwrap().state,
            RelayHealthState::Failing
        );

        // Phase 2: swap roles — `promoted` is now on Inbox (and NIP-65),
        // `demoted` is removed from Inbox and kept on NIP-65 only.
        // Neither relay may inherit the other probe kind's persisted state.
        let mut phase2 = AccountRelayListStatus::empty();
        phase2.nip65.created_at = 2_000;
        phase2.nip65.relays = vec![promoted.clone(), demoted.clone()];
        phase2.inbox.created_at = 2_000;
        phase2.inbox.relays = vec![promoted.clone()];
        phase2.refresh();
        app.directory()
            .remember_directory_relay_lists(&account.account_id_hex, &phase2)
            .unwrap();

        let h2 = app
            .account_relay_health(&account.label, &CheckSnapshot::default())
            .unwrap();
        let promoted_row = h2.rows.iter().find(|r| r.url == promoted).unwrap();
        assert!(promoted_row.roles.contains(&RelayRole::Inbox));
        assert_eq!(promoted_row.state, RelayHealthState::Unchecked);
        assert_eq!(promoted_row.last_healthy_unix, None);

        let demoted_row = h2.rows.iter().find(|r| r.url == demoted).unwrap();
        assert!(!demoted_row.roles.contains(&RelayRole::Inbox));
        assert_eq!(demoted_row.state, RelayHealthState::Unchecked);
        assert_eq!(demoted_row.fault, None);

        // Phase 3: because Phase 2 pruned obsolete `(promoted, Nip65)` and
        // `(demoted, Inbox)` observations from SQLite, switching back to
        // Phase 1 must NOT resurrect old observations or failure streaks.
        let mut phase3 = phase1;
        phase3.inbox.created_at = 3_000;
        phase3.nip65.created_at = 3_000;
        phase3.refresh();
        app.directory()
            .remember_directory_relay_lists(&account.account_id_hex, &phase3)
            .unwrap();
        let h3 = app
            .account_relay_health(&account.label, &CheckSnapshot::default())
            .unwrap();
        let restored_promoted = h3.rows.iter().find(|r| r.url == promoted).unwrap();
        assert!(!restored_promoted.roles.contains(&RelayRole::Inbox));
        assert_eq!(restored_promoted.state, RelayHealthState::Unchecked);
        assert_eq!(restored_promoted.last_healthy_unix, None);
        let restored_demoted = h3.rows.iter().find(|r| r.url == demoted).unwrap();
        assert!(restored_demoted.roles.contains(&RelayRole::Inbox));
        assert_eq!(restored_demoted.state, RelayHealthState::Unchecked);
        assert_eq!(restored_demoted.fault, None);
    }

    /// Two corroborated failures 6h apart surface at `now_unix = first + 13h`
    /// without needing a 3rd probe, and `next_local_wakeup_unix` reports the
    /// exact 12-hour threshold crossing while still under 12 hours.
    #[test]
    fn hysteresis_elapsed_duration_uses_now_unix_and_schedules_threshold_wakeup() {
        let a = "wss://a.example".to_owned();
        let b = "wss://b.example".to_owned();
        let status = lists("now-unix-hysteresis", Some(vec![a.clone(), b.clone()]));
        let t0 = 10_000;
        let t_6h = t0 + 6 * 60 * 60;
        let t_12h = t0 + PERSISTENT_UNREACHABLE_MIN_SECS;
        let t_13h = t0 + 13 * 60 * 60;

        let checks = CheckSnapshot {
            results: BTreeMap::from([
                (
                    (a.clone(), ProbeKind::Inbox),
                    RelayObservation {
                        state: RelayHealthState::Suspected,
                        fault: Some(RelayHealthFault::Unreachable),
                        checked_at_unix: t_6h,
                        last_healthy_unix: None,
                        first_unhealthy_unix: Some(t0),
                        consecutive_failures: 2,
                    },
                ),
                (
                    (b.clone(), ProbeKind::Inbox),
                    RelayObservation {
                        state: RelayHealthState::Healthy,
                        fault: None,
                        checked_at_unix: t_6h,
                        last_healthy_unix: Some(t_6h),
                        first_unhealthy_unix: None,
                        consecutive_failures: 0,
                    },
                ),
            ]),
            checking: BTreeSet::new(),
        };

        // At 6h: still below 12h, so no warning yet, and next_local_wakeup_unix
        // schedules wakeup right at `t0 + 12h`.
        let (at_6h, _) = account_relay_health_with_dismissals(
            &status,
            |urls| RelaySafetyPolicy::default().classify_endpoints(urls),
            &checks,
            |_| RelayCapabilitiesSummary::default(),
            &[],
            t_6h,
        );
        assert!(at_6h.warnings.is_empty());
        assert_eq!(at_6h.next_local_wakeup_unix(t_6h), Some(t_12h));

        // At 13h with NO 3rd probe (`checked_at_unix` is still `t_6h`): warning
        // fires with `observed_value == 13h` and no further hysteresis wakeup.
        let (at_13h, _) = account_relay_health_with_dismissals(
            &status,
            |urls| RelaySafetyPolicy::default().classify_endpoints(urls),
            &checks,
            |_| RelayCapabilitiesSummary::default(),
            &[],
            t_13h,
        );
        assert_eq!(
            at_13h
                .warnings
                .iter()
                .map(|w| (w.kind, w.observed_value, w.recommended_value))
                .collect::<Vec<_>>(),
            vec![
                (
                    InboxRelayUnreachable,
                    Some(13 * 60 * 60),
                    Some(PERSISTENT_UNREACHABLE_MIN_SECS),
                ),
                (SingleInboxRelay, Some(1), Some(2)),
            ]
        );
        assert_eq!(at_13h.next_local_wakeup_unix(t_13h), None);
    }

    /// An outage that crosses 12 hours after the caller read the clock is not
    /// in the answer, so its crossing must still be the next wakeup. Judging
    /// the answer by a second clock read would leave the two out of step.
    #[test]
    fn stored_outage_is_judged_at_the_callers_time_not_a_later_clock_read() {
        let dir = tempfile::tempdir().unwrap();
        let account = marmot_account::AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let clock = crate::ManualSessionClock::from_system_now();
        let crossing = clock.wall_secs();
        let dead = "wss://dead.example".to_owned();
        let app = crate::MarmotApp::with_relay_and_config(
            dir.path(),
            dead.clone(),
            crate::MarmotAppConfig::default(),
        )
        .with_session_clock_for_test(clock);
        let mut lists = AccountRelayListStatus::empty();
        lists.inbox.created_at = crossing;
        lists.inbox.relays = vec![dead.clone()];
        lists.refresh();
        app.directory()
            .remember_directory_relay_lists(&account.account_id_hex, &lists)
            .unwrap();
        app.directory_cache_for_account(&account)
            .unwrap()
            .upsert_relay_health_observations(&[RelayHealthObservationRecord {
                relay_url: dead,
                probe_kind: "inbox".into(),
                last_healthy_unix: None,
                first_unhealthy_unix: Some(crossing - PERSISTENT_UNREACHABLE_MIN_SECS),
                consecutive_failures: 2,
                last_state: "suspected".into(),
                last_fault: Some("unreachable".into()),
                checked_at_unix: crossing - 60,
            }])
            .unwrap();

        // Whether the outage is announced, and the next wakeup, as of `now`.
        let as_of = |now| {
            let (health, _, _) = app
                .account_relay_health_with_list_presence(
                    &account.label,
                    &CheckSnapshot::default(),
                    now,
                )
                .unwrap();
            let announced = health
                .warnings
                .iter()
                .any(|w| w.kind == AllInboxRelaysUnreachable);
            (announced, health.next_local_wakeup_unix(now))
        };
        assert_eq!(as_of(crossing - 1), (false, Some(crossing)));
        assert_eq!(as_of(crossing), (true, None));
    }

    /// Snoozing `SingleInboxRelay` for relay A, adding relay B (resolving the
    /// warning), and then removing B (across a restart) must NOT resurrect the
    /// old dismissal when A becomes the sole inbox relay again.
    #[test]
    fn resolved_warning_dismissal_is_pruned_and_resurfaces_after_remove_and_restore() {
        let dir = tempfile::tempdir().unwrap();
        let home = marmot_account::AccountHome::open(dir.path());
        let account = home.create_account("alice").unwrap();
        let app = crate::MarmotApp::with_relay(dir.path(), "wss://default.example");

        let a = "wss://a.example".to_owned();
        let b = "wss://b.example".to_owned();

        // Phase 1: sole inbox relay A -> dismiss SingleInboxRelay.
        let single_a = lists("single-a", Some(vec![a.clone()]));
        app.directory()
            .remember_directory_relay_lists(&account.account_id_hex, &single_a)
            .unwrap();
        let before = app
            .account_relay_health(&account.label, &CheckSnapshot::default())
            .unwrap();
        let fp_a = before
            .warnings
            .iter()
            .find(|w| w.kind == SingleInboxRelay)
            .expect("SingleInboxRelay emitted")
            .affected_relays_fingerprint
            .clone();
        assert!(
            app.dismiss_relay_warning(
                &account.label,
                SingleInboxRelay,
                &fp_a,
                &CheckSnapshot::default(),
            )
            .unwrap()
        );
        let dismissed = app
            .account_relay_health(&account.label, &CheckSnapshot::default())
            .unwrap();
        assert!(dismissed.warnings[0].dismissed);

        // Phase 2: add relay B -> SingleInboxRelay resolves and its stored
        // dismissal is pruned from SQLite.
        let mut pair_ab = lists("pair-ab", Some(vec![a.clone(), b]));
        pair_ab.inbox.created_at = 20;
        pair_ab.refresh();
        app.directory()
            .remember_directory_relay_lists(&account.account_id_hex, &pair_ab)
            .unwrap();
        let resolved = app
            .account_relay_health(&account.label, &CheckSnapshot::default())
            .unwrap();
        assert!(resolved.warnings.is_empty());

        // Phase 3: restart (fresh MarmotApp over the same data dir) and remove B
        // -> SingleInboxRelay for A resurfaces active (not silently dismissed).
        drop(app);
        let restarted = crate::MarmotApp::with_relay(dir.path(), "wss://default.example");
        let mut restored_a = lists("single-a-restored", Some(vec![a]));
        restored_a.inbox.created_at = 30;
        restored_a.refresh();
        restarted
            .directory()
            .remember_directory_relay_lists(&account.account_id_hex, &restored_a)
            .unwrap();
        let restored = restarted
            .account_relay_health(&account.label, &CheckSnapshot::default())
            .unwrap();
        let single = restored
            .warnings
            .iter()
            .find(|w| w.kind == SingleInboxRelay)
            .expect("SingleInboxRelay emitted after removing B");
        assert!(
            !single.dismissed,
            "dismissal pruned when warning resolved must not resurface"
        );
        assert_eq!(restored.active_highest_severity, Some(Notice));
    }

    /// NIP-11 capability projection, exact threshold boundaries for
    /// `RelayEventLimitTooSmall`, `InboxRelayRestrictsSenders`, and
    /// `RelayRequiresHighPow`, role-derived actions, `NotAllowed` stripping,
    /// `announced()` capability transitions, and `Debug` redaction.
    #[test]
    fn nip11_capabilities_and_warnings_project_thresholds_actions_and_debug_redaction() {
        use RelayWarningKind::{
            InboxRelayRestrictsSenders, RelayEventLimitTooSmall, RelayRequiresHighPow,
        };

        let small_warn_inbox = "wss://a-small-warn.example".to_owned();
        let small_notice_nip65 = "wss://b-small-notice.example".to_owned();
        let restricted_inbox = "wss://c-restricted.example".to_owned();
        let high_pow_both = "wss://d-high-pow.example".to_owned();
        let mod_pow_nip65 = "wss://e-mod-pow.example".to_owned();
        let healthy_unknown_limit = "wss://f-unknown-limit.example".to_owned();
        let exact_ok_limit = "wss://g-exact-ok.example".to_owned();
        let retired_relay = retired();

        let mut status = AccountRelayListStatus::empty();
        status.inbox.created_at = 10;
        status.inbox.relays = vec![
            small_warn_inbox.clone(),
            restricted_inbox.clone(),
            high_pow_both.clone(),
            healthy_unknown_limit.clone(),
            retired_relay.clone(),
        ];
        status.nip65.created_at = 10;
        status.nip65.relays = vec![
            small_notice_nip65.clone(),
            high_pow_both.clone(),
            mod_pow_nip65.clone(),
            exact_ok_limit.clone(),
        ];
        status.nip65.write_relays = status.nip65.relays.clone();
        status.nip65.read_relays = status.nip65.relays.clone();
        status.refresh();

        let caps_map = BTreeMap::from([
            (
                small_warn_inbox.clone(),
                RelayCapabilitiesSummary {
                    nip11_status: RelayNip11Status::Available,
                    effective_max_event_bytes: Some(RELAY_EVENT_LIMIT_WARNING_EVENT_BYTES - 1),
                    max_content_length: Some(RELAY_EVENT_LIMIT_WARNING_EVENT_BYTES - 1),
                    min_pow_difficulty: Some(15), // below 16 -> no PoW warning
                    supports_negentropy: true,
                    name: Some("Secret Name".into()),
                    software: Some("https://git.example/secret".into()),
                    version: Some("9.9.9-secret".into()),
                    ..RelayCapabilitiesSummary::default()
                },
            ),
            (
                small_notice_nip65.clone(),
                RelayCapabilitiesSummary {
                    nip11_status: RelayNip11Status::Available,
                    effective_max_event_bytes: Some(RELAY_EVENT_LIMIT_WARNING_EVENT_BYTES),
                    auth_required: true, // NIP-65-only -> must NOT raise InboxRelayRestrictsSenders or Notice
                    ..RelayCapabilitiesSummary::default()
                },
            ),
            (
                restricted_inbox.clone(),
                RelayCapabilitiesSummary {
                    nip11_status: RelayNip11Status::Available,
                    effective_max_event_bytes: Some(RELAY_EVENT_LIMIT_NOTICE_EVENT_BYTES - 1),
                    restricted_writes: true,
                    ..RelayCapabilitiesSummary::default()
                },
            ),
            (
                high_pow_both.clone(),
                RelayCapabilitiesSummary {
                    nip11_status: RelayNip11Status::Available,
                    effective_max_event_bytes: Some(RELAY_EVENT_LIMIT_NOTICE_EVENT_BYTES), // == 512 KiB - 10 -> no size warning
                    min_pow_difficulty: Some(RELAY_POW_WARNING_MAX_BITS + 1), // 23 -> Warning
                    ..RelayCapabilitiesSummary::default()
                },
            ),
            (
                mod_pow_nip65.clone(),
                RelayCapabilitiesSummary {
                    nip11_status: RelayNip11Status::Available,
                    min_pow_difficulty: Some(RELAY_POW_NOTICE_MIN_BITS), // 16 -> Notice
                    ..RelayCapabilitiesSummary::default()
                },
            ),
            (
                healthy_unknown_limit.clone(),
                RelayCapabilitiesSummary {
                    nip11_status: RelayNip11Status::Available,
                    // Unknown limit (None) must never raise RelayEventLimitTooSmall.
                    effective_max_event_bytes: None,
                    ..RelayCapabilitiesSummary::default()
                },
            ),
            (
                exact_ok_limit.clone(),
                RelayCapabilitiesSummary {
                    nip11_status: RelayNip11Status::Available,
                    effective_max_event_bytes: Some(RELAY_EVENT_LIMIT_NOTICE_BYTES),
                    min_pow_difficulty: Some(15),
                    ..RelayCapabilitiesSummary::default()
                },
            ),
            (
                retired_relay.clone(),
                RelayCapabilitiesSummary {
                    nip11_status: RelayNip11Status::Available,
                    effective_max_event_bytes: Some(1_024),
                    min_pow_difficulty: Some(30),
                    auth_required: true,
                    ..RelayCapabilitiesSummary::default()
                },
            ),
        ]);

        let (projected, stale) = account_relay_health_with_dismissals(
            &status,
            |urls| RelaySafetyPolicy::default().classify_endpoints(urls),
            &CheckSnapshot::default(),
            |url| caps_map.get(url).cloned().unwrap_or_default(),
            &[],
            1_000,
        );
        assert!(stale.is_empty());

        // NotAllowed rows strip capabilities to default and do not emit NIP-11 warnings.
        let retired_row = projected
            .rows
            .iter()
            .find(|r| r.url == retired_relay)
            .unwrap();
        assert_eq!(retired_row.state, RelayHealthState::NotAllowed);
        assert_eq!(
            retired_row.capabilities,
            RelayCapabilitiesSummary::default()
        );

        // Debug redacts display strings (`name`, `software`, `version`).
        let small_row = projected
            .rows
            .iter()
            .find(|r| r.url == small_warn_inbox)
            .unwrap();
        let debug_str = format!("{small_row:?}");
        for secret in ["Secret Name", "git.example/secret", "9.9.9-secret"] {
            assert!(!debug_str.contains(secret), "{debug_str}");
        }
        assert!(debug_str.contains("has_name: true"), "{debug_str}");

        let summary: Vec<_> = projected
            .warnings
            .iter()
            .map(|w| {
                (
                    w.kind,
                    w.severity,
                    w.relays.clone(),
                    w.actions.clone(),
                    w.observed_value,
                    w.recommended_value,
                )
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                (
                    InboxRelaysNotAllowed,
                    Warning,
                    vec![retired_relay.clone()],
                    vec![RelayRepairAction::RemoveInboxRelay],
                    None,
                    None,
                ),
                (
                    InboxRelayRestrictsSenders,
                    Warning,
                    vec![restricted_inbox.clone()],
                    vec![RelayRepairAction::RemoveInboxRelay],
                    None,
                    None,
                ),
                (
                    RelayEventLimitTooSmall,
                    Warning,
                    vec![small_warn_inbox.clone()],
                    vec![RelayRepairAction::RemoveInboxRelay],
                    Some(RELAY_EVENT_LIMIT_WARNING_EVENT_BYTES - 1),
                    Some(RELAY_EVENT_LIMIT_WARNING_BYTES),
                ),
                (
                    RelayRequiresHighPow,
                    Warning,
                    vec![high_pow_both.clone()],
                    vec![
                        RelayRepairAction::RemoveInboxRelay,
                        RelayRepairAction::RemoveNip65Relay,
                    ],
                    Some(23),
                    Some(22),
                ),
                (
                    RelayEventLimitTooSmall,
                    Notice,
                    vec![restricted_inbox.clone()],
                    vec![RelayRepairAction::RemoveInboxRelay],
                    Some(RELAY_EVENT_LIMIT_NOTICE_EVENT_BYTES - 1),
                    Some(RELAY_EVENT_LIMIT_NOTICE_BYTES),
                ),
                (
                    RelayRequiresHighPow,
                    Notice,
                    vec![mod_pow_nip65.clone()],
                    vec![RelayRepairAction::RemoveNip65Relay],
                    Some(16),
                    Some(15),
                ),
            ]
        );

        // Capability transition changes `announced()`; confirming same capabilities does not.
        let (baseline, _) = account_relay_health_with_dismissals(
            &status,
            |urls| RelaySafetyPolicy::default().classify_endpoints(urls),
            &CheckSnapshot::default(),
            |_| RelayCapabilitiesSummary::default(),
            &[],
            1_000,
        );
        assert_ne!(baseline.clone().announced(), projected.clone().announced());
        // Transient negative NIP-11 fetch outcomes (`Unavailable` / `Malformed`)
        // without learned limits or warnings must not flap `announced()`.
        let (negative_only, _) = account_relay_health_with_dismissals(
            &status,
            |urls| RelaySafetyPolicy::default().classify_endpoints(urls),
            &CheckSnapshot::default(),
            |url| {
                if url == small_warn_inbox {
                    RelayCapabilitiesSummary {
                        nip11_status: RelayNip11Status::Unavailable,
                        ..RelayCapabilitiesSummary::default()
                    }
                } else {
                    RelayCapabilitiesSummary {
                        nip11_status: RelayNip11Status::Malformed,
                        ..RelayCapabilitiesSummary::default()
                    }
                }
            },
            &[],
            1_500,
        );
        assert_eq!(
            baseline.announced(),
            negative_only.announced(),
            "Unknown <-> Unavailable/Malformed without capability changes must not flap announced()"
        );
        let (confirmed, _) = account_relay_health_with_dismissals(
            &status,
            |urls| RelaySafetyPolicy::default().classify_endpoints(urls),
            &CheckSnapshot::default(),
            |url| caps_map.get(url).cloned().unwrap_or_default(),
            &[],
            2_000,
        );
        assert_eq!(projected.announced(), confirmed.announced());
    }

    /// Dual-bucket NIP-11 warnings (`Warning` + `Notice` for
    /// `RelayEventLimitTooSmall` and `RelayRequiresHighPow`) dismiss
    /// independently, auto-resurface on severity escalation over the same
    /// relay set, and preserve stored snoozes across cold-start expired NIP-11
    /// (`Unknown`) until fresh `Available` NIP-11 confirms clearance.
    #[test]
    fn nip11_warning_dismissals_track_dual_buckets_resurface_on_escalation_and_survive_cold_cache()
    {
        use RelayWarningKind::{
            InboxRelayRestrictsSenders, RelayEventLimitTooSmall, RelayRequiresHighPow,
        };

        let a = "wss://a.example".to_owned();
        let b = "wss://b.example".to_owned();
        let status = lists("nip11-dismissals", Some(vec![a.clone(), b.clone()]));
        let w = "wss://write.example".to_owned();

        let dual_caps = |url: &str| {
            if url == a {
                RelayCapabilitiesSummary {
                    nip11_status: RelayNip11Status::Available,
                    effective_max_event_bytes: Some(64 * 1024),
                    min_pow_difficulty: Some(24),
                    auth_required: true,
                    ..RelayCapabilitiesSummary::default()
                }
            } else if url == b {
                RelayCapabilitiesSummary {
                    nip11_status: RelayNip11Status::Available,
                    effective_max_event_bytes: Some(256 * 1024),
                    min_pow_difficulty: Some(18),
                    ..RelayCapabilitiesSummary::default()
                }
            } else {
                RelayCapabilitiesSummary {
                    nip11_status: RelayNip11Status::Available,
                    effective_max_event_bytes: Some(1024 * 1024),
                    ..RelayCapabilitiesSummary::default()
                }
            }
        };

        let fp_a = affected_relays_fingerprint(std::slice::from_ref(&a));
        let fp_b = affected_relays_fingerprint(std::slice::from_ref(&b));
        let dismiss_limit_notice = WarningDismissal {
            kind: RelayEventLimitTooSmall,
            affected_relays_fingerprint: fp_b.clone(),
            severity: Notice,
            dismissed_at_unix: 1_000,
            expires_at_unix: 10_000,
        };
        let dismiss_limit_warning = WarningDismissal {
            kind: RelayEventLimitTooSmall,
            affected_relays_fingerprint: fp_a.clone(),
            severity: Warning,
            dismissed_at_unix: 1_000,
            expires_at_unix: 10_000,
        };
        let dismiss_pow_notice = WarningDismissal {
            kind: RelayRequiresHighPow,
            affected_relays_fingerprint: fp_b.clone(),
            severity: Notice,
            dismissed_at_unix: 1_000,
            expires_at_unix: 10_000,
        };
        let dismiss_restricts = WarningDismissal {
            kind: InboxRelayRestrictsSenders,
            affected_relays_fingerprint: fp_a.clone(),
            severity: Warning,
            dismissed_at_unix: 1_000,
            expires_at_unix: 10_000,
        };

        // Dismissing Notice bucket of RelayEventLimitTooSmall does NOT suppress
        // Warning bucket and is NOT falsely pruned as stale.
        let (notice_only, stale) = account_relay_health_with_dismissals(
            &status,
            |urls| RelaySafetyPolicy::default().classify_endpoints(urls),
            &CheckSnapshot::default(),
            dual_caps,
            std::slice::from_ref(&dismiss_limit_notice),
            5_000,
        );
        assert!(stale.is_empty());
        fn buckets(
            health: &AccountRelayHealth,
        ) -> Vec<(RelayWarningKind, RelayWarningSeverity, &[String], bool)> {
            health
                .warnings
                .iter()
                .map(|w| (w.kind, w.severity, w.relays.as_slice(), w.dismissed))
                .collect()
        }
        let relay_a = std::slice::from_ref(&a);
        let relay_b = std::slice::from_ref(&b);
        let expected = |restricted, limit_warning, limit_notice| {
            [
                (InboxRelayRestrictsSenders, Warning, relay_a, restricted),
                (RelayEventLimitTooSmall, Warning, relay_a, limit_warning),
                (RelayRequiresHighPow, Warning, relay_a, false),
                (RelayEventLimitTooSmall, Notice, relay_b, limit_notice),
                (RelayRequiresHighPow, Notice, relay_b, false),
            ]
        };
        assert_eq!(buckets(&notice_only), expected(false, false, true));

        // Both Warning and Notice buckets can be dismissed simultaneously.
        let (both_dismissed, stale) = account_relay_health_with_dismissals(
            &status,
            |urls| RelaySafetyPolicy::default().classify_endpoints(urls),
            &CheckSnapshot::default(),
            dual_caps,
            &[dismiss_limit_notice.clone(), dismiss_limit_warning.clone()],
            5_000,
        );
        assert!(stale.is_empty());
        assert_eq!(buckets(&both_dismissed), expected(false, true, true));

        // Severity escalation on same relay `b`: limit drops 256 KiB -> 64 KiB
        // and PoW rises 18 -> 24 bits -> both Notice dismissals auto-resurface
        // and are returned in `stale`.
        let escalated_caps = |url: &str| {
            if url == b {
                RelayCapabilitiesSummary {
                    nip11_status: RelayNip11Status::Available,
                    effective_max_event_bytes: Some(64 * 1024),
                    min_pow_difficulty: Some(24),
                    ..RelayCapabilitiesSummary::default()
                }
            } else {
                RelayCapabilitiesSummary {
                    nip11_status: RelayNip11Status::Available,
                    effective_max_event_bytes: Some(1024 * 1024),
                    ..RelayCapabilitiesSummary::default()
                }
            }
        };
        let (escalated, stale) = account_relay_health_with_dismissals(
            &status,
            |urls| RelaySafetyPolicy::default().classify_endpoints(urls),
            &CheckSnapshot::default(),
            escalated_caps,
            &[dismiss_limit_notice.clone(), dismiss_pow_notice.clone()],
            5_000,
        );
        assert_eq!(stale.len(), 2);
        assert!(stale.contains(&dismiss_limit_notice));
        assert!(stale.contains(&dismiss_pow_notice));
        assert_eq!(
            buckets(&escalated),
            [
                (RelayEventLimitTooSmall, Warning, relay_b, false),
                (RelayRequiresHighPow, Warning, relay_b, false),
            ]
        );

        // Cold start with expired NIP-11 cache (`Unknown`): stored NIP-11
        // dismissals must NOT be pruned until fresh `Available` NIP-11 loads.
        let (cold_start, stale) = account_relay_health_with_dismissals(
            &status,
            |urls| RelaySafetyPolicy::default().classify_endpoints(urls),
            &CheckSnapshot::default(),
            |_| RelayCapabilitiesSummary::default(),
            &[dismiss_limit_warning.clone(), dismiss_restricts.clone()],
            5_000,
        );
        assert!(cold_start.warnings.is_empty());
        assert!(
            stale.is_empty(),
            "expired/unwarmed NIP-11 cache must not wipe stored snoozes: {stale:?}"
        );

        // Transient fetch failure (`Unavailable` / `Malformed`) on a dismissed
        // relay must NOT prune its 14-day snooze, so when connectivity returns
        // with unchanged restrictions the warning stays dismissed.
        let (transient_unavailable, stale) = account_relay_health_with_dismissals(
            &status,
            |urls| RelaySafetyPolicy::default().classify_endpoints(urls),
            &CheckSnapshot::default(),
            |url| {
                if url == a {
                    RelayCapabilitiesSummary {
                        nip11_status: RelayNip11Status::Unavailable,
                        ..RelayCapabilitiesSummary::default()
                    }
                } else {
                    RelayCapabilitiesSummary {
                        nip11_status: RelayNip11Status::Available,
                        effective_max_event_bytes: Some(1024 * 1024),
                        ..RelayCapabilitiesSummary::default()
                    }
                }
            },
            &[dismiss_limit_warning.clone(), dismiss_restricts.clone()],
            5_000,
        );
        assert!(transient_unavailable.warnings.is_empty());
        assert!(
            stale.is_empty(),
            "transient Unavailable NIP-11 fetch must not erase stored snoozes: {stale:?}"
        );
        // When relay A returns `Available` with the same restrictions, both
        // preserved snoozes still suppress the warnings.
        let (recovered, stale) = account_relay_health_with_dismissals(
            &status,
            |urls| RelaySafetyPolicy::default().classify_endpoints(urls),
            &CheckSnapshot::default(),
            dual_caps,
            &[dismiss_limit_warning.clone(), dismiss_restricts.clone()],
            5_500,
        );
        assert!(stale.is_empty());
        assert_eq!(buckets(&recovered), expected(true, true, false));

        // Once fresh `Available` NIP-11 proves all relays clean, stale snoozes prune.
        let (cleared, stale) = account_relay_health_with_dismissals(
            &status,
            |urls| RelaySafetyPolicy::default().classify_endpoints(urls),
            &CheckSnapshot::default(),
            |url| {
                let _ = url == w;
                RelayCapabilitiesSummary {
                    nip11_status: RelayNip11Status::Available,
                    effective_max_event_bytes: Some(1024 * 1024),
                    ..RelayCapabilitiesSummary::default()
                }
            },
            &[dismiss_limit_warning.clone(), dismiss_restricts.clone()],
            6_000,
        );
        assert!(cleared.warnings.is_empty());
        assert_eq!(stale.len(), 2);
        assert!(stale.contains(&dismiss_limit_warning));
        assert!(stale.contains(&dismiss_restricts));
    }

    /// Dismissing a `Warning` bucket must not wipe an active sibling dismissal
    /// whose warning downgraded from `Warning` to `Notice` (retaining its
    /// originally stored `Warning` severity in `app-cache.sqlite3`).
    #[test]
    fn dismissing_warning_bucket_preserves_downgraded_sibling_notice_dismissal() {
        let dir = tempfile::tempdir().unwrap();
        let account = marmot_account::AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let relay_a = "wss://a.example".to_owned();
        let relay_b = "wss://b.example".to_owned();

        let make_app = |limit_a: u64, limit_b: u64| {
            let mut deployment = crate::MarmotDeployment::neutral();
            deployment.relay_event_limits = vec![
                crate::RelayEventLimit {
                    relay: relay_a.clone(),
                    max_event_bytes: limit_a,
                },
                crate::RelayEventLimit {
                    relay: relay_b.clone(),
                    max_event_bytes: limit_b,
                },
            ];
            crate::MarmotApp::with_relays_and_config(
                dir.path(),
                vec![relay_a.clone(), relay_b.clone()],
                crate::MarmotAppConfig::default().with_deployment(deployment),
            )
        };

        let app1 = make_app(64 * 1024, 1024 * 1024);
        let mut lists = crate::AccountRelayListStatus::empty();
        lists.inbox.created_at = crate::unix_now_seconds();
        lists.inbox.relays = vec![relay_a.clone(), relay_b.clone()];
        lists.nip65.created_at = lists.inbox.created_at;
        lists.nip65.relays = vec![relay_a.clone(), relay_b.clone()];
        lists.nip65.write_relays = lists.nip65.relays.clone();
        lists.nip65.read_relays = lists.nip65.relays.clone();
        lists.refresh();
        app1.directory()
            .remember_directory_relay_lists(&account.account_id_hex, &lists)
            .unwrap();

        let before = app1
            .account_relay_health(&account.label, &CheckSnapshot::default())
            .unwrap();
        let warn_a = before
            .warnings
            .iter()
            .find(|w| {
                w.kind == RelayWarningKind::RelayEventLimitTooSmall
                    && w.severity == Warning
                    && w.relays == vec![relay_a.clone()]
            })
            .expect("relay A starts in Warning tier");
        assert!(
            app1.dismiss_relay_warning(
                &account.label,
                RelayWarningKind::RelayEventLimitTooSmall,
                &warn_a.affected_relays_fingerprint,
                &CheckSnapshot::default(),
            )
            .unwrap()
        );
        drop(app1);

        // Relay A improves into Notice tier (< 512 KiB) while Relay B drops into
        // Warning tier (< 128 KiB). Relay A remains dismissed via stored Warning >= Notice.
        let app2 = make_app(256 * 1024, 64 * 1024);
        let mid = app2
            .account_relay_health(&account.label, &CheckSnapshot::default())
            .unwrap();
        let notice_a = mid
            .warnings
            .iter()
            .find(|w| {
                w.kind == RelayWarningKind::RelayEventLimitTooSmall
                    && w.severity == Notice
                    && w.relays == vec![relay_a.clone()]
            })
            .expect("relay A moved to Notice tier");
        assert!(
            notice_a.dismissed,
            "downgraded Warning -> Notice on relay A must remain dismissed"
        );
        let warn_b = mid
            .warnings
            .iter()
            .find(|w| {
                w.kind == RelayWarningKind::RelayEventLimitTooSmall
                    && w.severity == Warning
                    && w.relays == vec![relay_b.clone()]
            })
            .expect("relay B entered Warning tier");
        assert!(!warn_b.dismissed);

        // Dismissing relay B's Warning must NOT delete relay A's active dismissal.
        assert!(
            app2.dismiss_relay_warning(
                &account.label,
                RelayWarningKind::RelayEventLimitTooSmall,
                &warn_b.affected_relays_fingerprint,
                &CheckSnapshot::default(),
            )
            .unwrap()
        );
        let after = app2
            .account_relay_health(&account.label, &CheckSnapshot::default())
            .unwrap();
        let after_a = after
            .warnings
            .iter()
            .find(|w| {
                w.kind == RelayWarningKind::RelayEventLimitTooSmall
                    && w.severity == Notice
                    && w.relays == vec![relay_a.clone()]
            })
            .expect("relay A Notice warning still present");
        let after_b = after
            .warnings
            .iter()
            .find(|w| {
                w.kind == RelayWarningKind::RelayEventLimitTooSmall
                    && w.severity == Warning
                    && w.relays == vec![relay_b.clone()]
            })
            .expect("relay B Warning still present");
        assert!(
            after_a.dismissed,
            "dismissing sibling Warning on relay B must preserve downgraded dismissal on relay A"
        );
        assert!(after_b.dismissed);
        assert_eq!(after.active_highest_severity, None);
    }

    #[test]
    fn merge_check_snapshot_prefers_live_on_equal_or_newer_timestamp() {
        let persisted = vec![
            observation_to_record(
                "wss://persisted-newer.example",
                ProbeKind::Inbox,
                &simple_obs(RelayHealthState::Healthy, None, 200),
            ),
            observation_to_record(
                "wss://tie.example",
                ProbeKind::Inbox,
                &simple_obs(RelayHealthState::Healthy, None, 150),
            ),
            observation_to_record(
                "wss://live-newer.example",
                ProbeKind::Nip65,
                &simple_obs(RelayHealthState::Healthy, None, 100),
            ),
            RelayHealthObservationRecord {
                relay_url: "wss://invalid.example".into(),
                probe_kind: "unknown-kind".into(),
                last_healthy_unix: None,
                first_unhealthy_unix: None,
                consecutive_failures: 0,
                last_state: "healthy".into(),
                last_fault: None,
                checked_at_unix: 300,
            },
        ];
        let mut live_results = BTreeMap::new();
        live_results.insert(
            ("wss://persisted-newer.example".into(), ProbeKind::Inbox),
            simple_obs(
                RelayHealthState::Suspected,
                Some(RelayHealthFault::Unreachable),
                199,
            ),
        );
        live_results.insert(
            ("wss://tie.example".into(), ProbeKind::Inbox),
            simple_obs(
                RelayHealthState::Failing,
                Some(RelayHealthFault::Restricted),
                150,
            ),
        );
        live_results.insert(
            ("wss://live-newer.example".into(), ProbeKind::Nip65),
            simple_obs(
                RelayHealthState::Suspected,
                Some(RelayHealthFault::Unreachable),
                101,
            ),
        );
        let live = CheckSnapshot {
            results: live_results,
            checking: BTreeSet::from(["wss://in-flight.example".into()]),
        };

        let merged = merge_check_snapshot(&persisted, &live);
        assert_eq!(
            merged
                .results
                .get(&("wss://persisted-newer.example".into(), ProbeKind::Inbox))
                .map(|o| (o.state, o.checked_at_unix)),
            Some((RelayHealthState::Healthy, 200))
        );
        assert_eq!(
            merged
                .results
                .get(&("wss://tie.example".into(), ProbeKind::Inbox))
                .map(|o| (o.state, o.checked_at_unix)),
            Some((RelayHealthState::Failing, 150))
        );
        assert_eq!(
            merged
                .results
                .get(&("wss://live-newer.example".into(), ProbeKind::Nip65))
                .map(|o| (o.state, o.checked_at_unix)),
            Some((RelayHealthState::Suspected, 101))
        );
        assert!(
            !merged
                .results
                .keys()
                .any(|(url, _)| url == "wss://invalid.example")
        );
        assert_eq!(merged.checking, live.checking);
    }

    /// Regression test for mdk#4947:
    /// - Advertising strfry's default `max_message_length` (128 KiB ->
    ///   `effective_max_event_bytes = 131_062` after 10-byte framing) or
    ///   `512 KiB` (`524_278`) must pass the 128 KiB / 512 KiB thresholds.
    /// - NIP-65-only relays use a 64 KiB floor (`Warning` only, no 512 KiB
    ///   `Notice`): 128 KiB and 64 KiB (`65_526`) raise no warning, while
    ///   `< 64 KiB` (`65_525`) raises a NIP-65 `Warning` (`recommended = 64 KiB`).
    /// - Dual-role relays carry `RemoveNip65Relay` only when below the NIP-65
    ///   floor too.
    #[test]
    fn strfry_default_128kib_and_nip65_64kib_event_limit_floors_account_for_framing() {
        use RelayWarningKind::RelayEventLimitTooSmall;

        let framing = crate::relay_caps::EVENT_MESSAGE_FRAMING_BYTES;
        let inbox_strfry = "wss://a-inbox-strfry.example".to_owned();
        let inbox_512k = "wss://b-inbox-512k.example".to_owned();
        let inbox_64k = "wss://c-inbox-64k.example".to_owned();
        let dual_64k = "wss://d-dual-64k.example".to_owned();
        let dual_32k = "wss://e-dual-32k.example".to_owned();
        let nip65_strfry = "wss://f-nip65-strfry.example".to_owned();
        let nip65_64k = "wss://g-nip65-64k.example".to_owned();
        let nip65_below_64k = "wss://h-nip65-below-64k.example".to_owned();

        // 1. Account with only strfry-default NIP-65 relays (131_072 - 10 = 131_062)
        //    and 64 KiB NIP-65 relays (65_536 - 10 = 65_526) plus 512 KiB inbox relays
        //    must raise zero RelayEventLimitTooSmall warnings or notices.
        let mut clean_status = AccountRelayListStatus::empty();
        clean_status.inbox.created_at = 10;
        clean_status.inbox.relays = vec![inbox_512k.clone(), "wss://b2-inbox-512k.example".into()];
        clean_status.nip65.created_at = 10;
        clean_status.nip65.relays = vec![nip65_strfry.clone(), nip65_64k.clone()];
        clean_status.nip65.write_relays = clean_status.nip65.relays.clone();
        clean_status.nip65.read_relays = clean_status.nip65.relays.clone();
        clean_status.refresh();

        let (clean_health, _) = account_relay_health_with_dismissals(
            &clean_status,
            |urls| RelaySafetyPolicy::default().classify_endpoints(urls),
            &CheckSnapshot::default(),
            |url| {
                let effective = if url == nip65_strfry {
                    Some(131_072 - framing)
                } else if url == nip65_64k {
                    Some(65_536 - framing)
                } else {
                    Some(524_288 - framing)
                };
                RelayCapabilitiesSummary {
                    nip11_status: RelayNip11Status::Available,
                    effective_max_event_bytes: effective,
                    ..RelayCapabilitiesSummary::default()
                }
            },
            &[],
            1_000,
        );
        assert!(
            clean_health.warnings.is_empty(),
            "strfry 128 KiB / 64 KiB NIP-65 and 512 KiB inbox must raise no warnings: {:?}",
            clean_health.warnings
        );

        // 2. Inbox relay advertising strfry's 128 KiB (`131_062`) raises Notice
        //    (not Warning); Inbox & dual-role relays advertising 64 KiB (`65_526`)
        //    raise a single Warning with RemoveInboxRelay only (64 KiB passes NIP-65).
        let mut inbox_and_dual_status = AccountRelayListStatus::empty();
        inbox_and_dual_status.inbox.created_at = 10;
        inbox_and_dual_status.inbox.relays =
            vec![inbox_strfry.clone(), inbox_64k.clone(), dual_64k.clone()];
        inbox_and_dual_status.nip65.created_at = 10;
        inbox_and_dual_status.nip65.relays = vec![dual_64k.clone(), nip65_strfry.clone()];
        inbox_and_dual_status.nip65.write_relays = inbox_and_dual_status.nip65.relays.clone();
        inbox_and_dual_status.nip65.read_relays = inbox_and_dual_status.nip65.relays.clone();
        inbox_and_dual_status.refresh();

        let caps = |url: &str| {
            let effective = if url == inbox_strfry || url == nip65_strfry {
                Some(131_072 - framing)
            } else if url == inbox_64k || url == dual_64k {
                Some(65_536 - framing)
            } else if url == nip65_below_64k {
                Some(65_535 - framing)
            } else {
                Some(1_048_576)
            };
            RelayCapabilitiesSummary {
                nip11_status: RelayNip11Status::Available,
                effective_max_event_bytes: effective,
                ..RelayCapabilitiesSummary::default()
            }
        };
        let (inbox_dual_health, _) = account_relay_health_with_dismissals(
            &inbox_and_dual_status,
            |urls| RelaySafetyPolicy::default().classify_endpoints(urls),
            &CheckSnapshot::default(),
            caps,
            &[],
            1_000,
        );
        let size_warnings = |health: &AccountRelayHealth| -> Vec<_> {
            health
                .warnings
                .iter()
                .filter(|w| w.kind == RelayEventLimitTooSmall)
                .map(|w| {
                    (
                        w.severity,
                        w.relays.clone(),
                        w.actions.clone(),
                        w.observed_value,
                        w.recommended_value,
                    )
                })
                .collect()
        };
        assert_eq!(
            size_warnings(&inbox_dual_health),
            vec![
                (
                    Warning,
                    vec![inbox_64k.clone(), dual_64k.clone()],
                    vec![RelayRepairAction::RemoveInboxRelay],
                    Some(65_536 - framing),
                    Some(131_072),
                ),
                (
                    Notice,
                    vec![inbox_strfry.clone()],
                    vec![RelayRepairAction::RemoveInboxRelay],
                    Some(131_072 - framing),
                    Some(524_288),
                ),
            ]
        );

        // 3. NIP-65-only relay strictly below 64 KiB (`65_525`) with healthy
        //    inbox relays emits a single Warning recommending 64 KiB (`65_536`).
        let mut nip65_only_small_status = AccountRelayListStatus::empty();
        nip65_only_small_status.inbox.created_at = 10;
        nip65_only_small_status.inbox.relays =
            vec![inbox_512k.clone(), "wss://b2-inbox-512k.example".into()];
        nip65_only_small_status.nip65.created_at = 10;
        nip65_only_small_status.nip65.relays = vec![nip65_strfry.clone(), nip65_below_64k.clone()];
        nip65_only_small_status.nip65.write_relays = nip65_only_small_status.nip65.relays.clone();
        nip65_only_small_status.nip65.read_relays = nip65_only_small_status.nip65.relays.clone();
        nip65_only_small_status.refresh();
        let (nip65_only_health, _) = account_relay_health_with_dismissals(
            &nip65_only_small_status,
            |urls| RelaySafetyPolicy::default().classify_endpoints(urls),
            &CheckSnapshot::default(),
            caps,
            &[],
            1_000,
        );
        assert_eq!(
            size_warnings(&nip65_only_health),
            vec![(
                Warning,
                vec![nip65_below_64k.clone()],
                vec![RelayRepairAction::RemoveNip65Relay],
                Some(65_535 - framing),
                Some(65_536),
            )]
        );

        // 4. Mixed Inbox (< 128 KiB) + NIP-65-only (< 64 KiB) emits a single
        //    Warning entry (preserving `(kind, severity)` uniqueness for hosts)
        //    plus the Inbox Notice entry.
        let mut mixed_status = inbox_and_dual_status.clone();
        mixed_status.nip65.relays.push(nip65_below_64k.clone());
        mixed_status.nip65.write_relays = mixed_status.nip65.relays.clone();
        mixed_status.nip65.read_relays = mixed_status.nip65.relays.clone();
        mixed_status.refresh();
        let (mixed_health, _) = account_relay_health_with_dismissals(
            &mixed_status,
            |urls| RelaySafetyPolicy::default().classify_endpoints(urls),
            &CheckSnapshot::default(),
            caps,
            &[],
            1_000,
        );
        assert_eq!(
            size_warnings(&mixed_health),
            vec![
                (
                    Warning,
                    vec![inbox_64k.clone(), dual_64k.clone(), nip65_below_64k.clone(),],
                    vec![
                        RelayRepairAction::RemoveInboxRelay,
                        RelayRepairAction::RemoveNip65Relay,
                    ],
                    Some(65_535 - framing),
                    Some(131_072),
                ),
                (
                    Notice,
                    vec![inbox_strfry.clone()],
                    vec![RelayRepairAction::RemoveInboxRelay],
                    Some(131_072 - framing),
                    Some(524_288),
                ),
            ]
        );

        // 5. Dual-role relay below 64 KiB (`32 KiB`) includes both RemoveInboxRelay
        //    and RemoveNip65Relay in the Warning actions.
        let mut dual_tiny_status = AccountRelayListStatus::empty();
        dual_tiny_status.inbox.created_at = 10;
        dual_tiny_status.inbox.relays = vec![dual_32k.clone(), inbox_512k.clone()];
        dual_tiny_status.nip65.created_at = 10;
        dual_tiny_status.nip65.relays = vec![dual_32k.clone()];
        dual_tiny_status.nip65.write_relays = dual_tiny_status.nip65.relays.clone();
        dual_tiny_status.nip65.read_relays = dual_tiny_status.nip65.relays.clone();
        dual_tiny_status.refresh();
        let (dual_tiny_health, _) = account_relay_health_with_dismissals(
            &dual_tiny_status,
            |urls| RelaySafetyPolicy::default().classify_endpoints(urls),
            &CheckSnapshot::default(),
            |url| RelayCapabilitiesSummary {
                nip11_status: RelayNip11Status::Available,
                effective_max_event_bytes: Some(if url == dual_32k {
                    32 * 1024
                } else {
                    1_048_576
                }),
                ..RelayCapabilitiesSummary::default()
            },
            &[],
            1_000,
        );
        let warn = dual_tiny_health
            .warnings
            .iter()
            .find(|w| w.kind == RelayEventLimitTooSmall && w.severity == Warning)
            .expect("dual-role 32 KiB relay emits Warning");
        assert_eq!(
            warn.actions,
            vec![
                RelayRepairAction::RemoveInboxRelay,
                RelayRepairAction::RemoveNip65Relay,
            ]
        );
    }
}
