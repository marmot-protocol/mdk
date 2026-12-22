//! Relay telemetry, relay-list, and relay-health FFI conversions.

use marmot_app::{
    AccountRelayListState, AccountRelayListStatus, MissingRelayListKind,
    RelayEndpointClassification, RelayEndpointPolicy, RelayPlaneHealth, RelayTelemetryResource,
    RelayTelemetryRuntimeConfig, RelayTelemetrySettings,
};

#[derive(Clone, Debug, uniffi::Record)]
pub struct RelayTelemetrySettingsFfi {
    pub export_enabled: bool,
    pub export_interval_seconds: u64,
}

impl From<RelayTelemetrySettings> for RelayTelemetrySettingsFfi {
    fn from(value: RelayTelemetrySettings) -> Self {
        Self {
            export_enabled: value.export_enabled,
            export_interval_seconds: value.export_interval_seconds,
        }
    }
}

impl From<RelayTelemetrySettingsFfi> for RelayTelemetrySettings {
    fn from(value: RelayTelemetrySettingsFfi) -> Self {
        Self {
            export_enabled: value.export_enabled,
            export_interval_seconds: value.export_interval_seconds,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct RelayTelemetryResourceFfi {
    pub service_version: String,
    pub service_instance_id: String,
    pub deployment_environment: String,
    pub tenant: String,
    pub os_type: String,
    pub os_version: String,
    pub device_model_identifier: Option<String>,
}

impl From<RelayTelemetryResourceFfi> for RelayTelemetryResource {
    fn from(value: RelayTelemetryResourceFfi) -> Self {
        Self {
            service_version: value.service_version,
            service_instance_id: value.service_instance_id,
            deployment_environment: value.deployment_environment,
            tenant: value.tenant,
            os_type: value.os_type,
            os_version: value.os_version,
            device_model_identifier: value.device_model_identifier,
        }
    }
}

/// Relay-telemetry runtime config supplied by the host app. The hand-written
/// `Debug` impl below redacts `authorization_bearer_token` (the OTLP push
/// credential) so a `{:?}` never prints it.
#[derive(Clone, uniffi::Record)]
pub struct RelayTelemetryRuntimeConfigFfi {
    pub otlp_endpoint: Option<String>,
    pub authorization_bearer_token: Option<String>,
    pub resource: Option<RelayTelemetryResourceFfi>,
}

impl std::fmt::Debug for RelayTelemetryRuntimeConfigFfi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayTelemetryRuntimeConfigFfi")
            .field("otlp_endpoint", &self.otlp_endpoint)
            .field(
                "authorization_bearer_token",
                &self
                    .authorization_bearer_token
                    .as_ref()
                    .map(|_| "<redacted>"),
            )
            .field("resource", &self.resource)
            .finish()
    }
}

impl From<RelayTelemetryRuntimeConfigFfi> for RelayTelemetryRuntimeConfig {
    fn from(value: RelayTelemetryRuntimeConfigFfi) -> Self {
        Self {
            otlp_endpoint: value.otlp_endpoint,
            authorization_bearer_token: value.authorization_bearer_token,
            resource: value.resource.map(Into::into),
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct RelayListFfi {
    pub kind: u64,
    pub relays: Vec<String>,
}

impl From<AccountRelayListState> for RelayListFfi {
    fn from(value: AccountRelayListState) -> Self {
        Self {
            kind: value.kind,
            relays: value.relays,
        }
    }
}

/// A relay list the account is missing, as a stable typed variant clients
/// localize without parsing strings (mdk#565).
#[derive(Clone, Copy, Debug, uniffi::Enum)]
pub enum MissingRelayListKindFfi {
    /// NIP-65 relay list — where this account publishes (outbox/write-side).
    Nip65,
    /// Marmot inbox relay list — where this account receives (inbox/read-side).
    Inbox,
}

impl From<MissingRelayListKind> for MissingRelayListKindFfi {
    fn from(value: MissingRelayListKind) -> Self {
        match value {
            MissingRelayListKind::Nip65 => Self::Nip65,
            MissingRelayListKind::Inbox => Self::Inbox,
        }
    }
}

/// One relay account setup may contact, with every reason it may do so.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct AccountSetupDestinationFfi {
    pub endpoint: String,
    /// The account's published relay lists will name this relay.
    pub declared: bool,
    /// The host chose this relay for lookup or for the first publication.
    pub selected: bool,
    /// The deployment lists this relay as a public indexer, or did when an
    /// unfinished setup saved its relays. Without
    /// `declared` or `selected`, setup contacts it only for that reason.
    pub public_indexer: bool,
}

impl From<marmot_app::AccountSetupDestination> for AccountSetupDestinationFfi {
    fn from(value: marmot_app::AccountSetupDestination) -> Self {
        Self {
            endpoint: value.endpoint,
            declared: value.declared,
            selected: value.selected,
            public_indexer: value.public_indexer,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct AccountRelayListsFfi {
    pub complete: bool,
    pub missing: Vec<MissingRelayListKindFfi>,
    pub default_relays: Vec<String>,
    pub bootstrap_relays: Vec<String>,
    pub nip65: RelayListFfi,
    pub inbox: RelayListFfi,
}

impl From<AccountRelayListStatus> for AccountRelayListsFfi {
    fn from(value: AccountRelayListStatus) -> Self {
        Self {
            complete: value.complete,
            missing: super::convert_vec(value.missing),
            default_relays: value.default_relays,
            bootstrap_relays: value.bootstrap_relays,
            nip65: value.nip65.into(),
            inbox: value.inbox.into(),
        }
    }
}

/// Stable relay-policy result for settings and remediation UI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum RelayEndpointPolicyFfi {
    Allowed,
    Retired,
    Invalid,
    Unsafe,
}

impl From<RelayEndpointPolicy> for RelayEndpointPolicyFfi {
    fn from(value: RelayEndpointPolicy) -> Self {
        match value {
            RelayEndpointPolicy::Allowed => Self::Allowed,
            RelayEndpointPolicy::Retired => Self::Retired,
            RelayEndpointPolicy::Invalid => Self::Invalid,
            RelayEndpointPolicy::Unsafe => Self::Unsafe,
        }
    }
}

/// Policy classification for one caller-supplied relay endpoint.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct RelayEndpointClassificationFfi {
    pub endpoint: String,
    pub normalized_endpoint: Option<String>,
    pub policy: RelayEndpointPolicyFfi,
}

impl From<RelayEndpointClassification> for RelayEndpointClassificationFfi {
    fn from(value: RelayEndpointClassification) -> Self {
        Self {
            endpoint: value.endpoint,
            normalized_endpoint: value.normalized_endpoint,
            policy: value.policy.into(),
        }
    }
}

/// Stable connection states for localized relay settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum RelayStatusFfi {
    Unknown,
    Connecting,
    Connected,
    Offline,
}

impl From<marmot_app::RelayLivenessStatus> for RelayStatusFfi {
    fn from(value: marmot_app::RelayLivenessStatus) -> Self {
        match value {
            marmot_app::RelayLivenessStatus::Unknown => Self::Unknown,
            marmot_app::RelayLivenessStatus::Connecting => Self::Connecting,
            marmot_app::RelayLivenessStatus::Connected => Self::Connected,
            marmot_app::RelayLivenessStatus::Offline => Self::Offline,
        }
    }
}

/// Session-local state of one configured relay. Details can be unavailable.
#[derive(Clone, uniffi::Record)]
pub struct RelayLivenessFfi {
    pub url: String,
    pub status: RelayStatusFfi,
    pub last_attempt_unix: Option<u64>,
    pub last_error: Option<String>,
}

redact!(RelayLivenessFfi);

impl From<marmot_app::RelayLiveness> for RelayLivenessFfi {
    fn from(value: marmot_app::RelayLiveness) -> Self {
        Self {
            url: value.url,
            status: value.status.into(),
            last_attempt_unix: value.last_attempt_unix,
            last_error: value.last_error,
        }
    }
}

/// Live relay-plane connection health for the diagnostics view.
#[derive(Clone, Debug, uniffi::Record)]
pub struct RelayHealthFfi {
    pub sdk_backed: bool,
    pub total_relays: u32,
    pub initialized: u32,
    pub pending: u32,
    pub connecting: u32,
    pub connected: u32,
    pub disconnected: u32,
    pub terminated: u32,
    pub banned: u32,
    pub sleeping: u32,
    pub connection_attempts: u32,
    pub connection_successes: u32,
    pub notification_forwarder_running: bool,
    pub notification_forwarder_restarts: u64,
    pub notification_forwarder_lag_incidents: u64,
    pub notification_forwarder_lagged_notifications: u64,
    pub notification_forwarder_panics: u64,
    pub notification_forwarder_unexpected_exits: u64,
}

impl From<RelayPlaneHealth> for RelayHealthFfi {
    fn from(value: RelayPlaneHealth) -> Self {
        Self {
            sdk_backed: value.sdk_backed,
            total_relays: super::saturating_u32(value.total_relays),
            initialized: super::saturating_u32(value.initialized),
            pending: super::saturating_u32(value.pending),
            connecting: super::saturating_u32(value.connecting),
            connected: super::saturating_u32(value.connected),
            disconnected: super::saturating_u32(value.disconnected),
            terminated: super::saturating_u32(value.terminated),
            banned: super::saturating_u32(value.banned),
            sleeping: super::saturating_u32(value.sleeping),
            connection_attempts: super::saturating_u32(value.connection_attempts),
            connection_successes: super::saturating_u32(value.connection_successes),
            notification_forwarder_running: value.notification_forwarder_running,
            notification_forwarder_restarts: value.notification_forwarder_restarts,
            notification_forwarder_lag_incidents: value.notification_forwarder_lag_incidents,
            notification_forwarder_lagged_notifications: value
                .notification_forwarder_lagged_notifications,
            notification_forwarder_panics: value.notification_forwarder_panics,
            notification_forwarder_unexpected_exits: value.notification_forwarder_unexpected_exits,
        }
    }
}

/// Whether MDK holds one of the account's relay lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum RelayListPresenceFfi {
    /// No copy is held: not loaded yet, or none was published. MDK cannot
    /// tell which, so it raises no warning for it.
    Unknown,
    /// A published list is held, possibly an empty one.
    Published,
}

/// A list that names a relay. Later versions may add roles: keep a default
/// branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum RelayRoleFfi {
    /// The inbox list (kind 10050), where senders send invitations.
    Inbox,
    /// A NIP-65 (kind 10002) write relay, marked write or unmarked.
    Write,
    /// A NIP-65 read relay, marked read or unmarked.
    Read,
}

/// What MDK knows of a relay. `Healthy`, `Suspected` and `Failing` come from
/// a relay check (`check_account_relays`, or the account worker's own check
/// at its start) and describe the latest established probe at the row's
/// `checked_at_unix` (an authenticated kind-1059 inbox read for inbox rows, or
/// a bounded unauthenticated kind-10002 reachability probe for NIP-65-only
/// rows); observations persist in the account's cache across restarts. Later
/// versions may add states: keep a default branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum RelayHealthStateFfi {
    /// Allowed, and no check matching the relay's current role has established
    /// anything about it.
    Unchecked,
    /// The relay answered the check cleanly with EOSE (retrying after
    /// authenticating when an inbox relay asked for that) without withholding
    /// events behind authentication; an EOSE carrying NIP-67 `auth` projects
    /// as `Suspected`.
    Healthy,
    /// The check could not verify the relay; `fault` says why. Render it as
    /// "could not verify", never as a failure.
    Suspected,
    /// The relay refused to serve this account's inbox when checked, with the
    /// account's own key answering any authentication challenge; `fault` says
    /// how. Asking again does not change a refusal like that.
    Failing,
    /// The relay policy refuses it: this device never dials it.
    NotAllowed,
}

/// Why a row is not `Unchecked` or `Healthy`. Later versions may add faults:
/// keep a default branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum RelayHealthFaultFfi {
    /// `NotAllowed`: on the retired-relay list.
    Retired,
    /// `NotAllowed`: not a relay URL.
    Invalid,
    /// `NotAllowed`: a host this device refuses to dial: plaintext, a private
    /// address, localhost or onion.
    Unsafe,
    /// `Failing`, or `Suspected` under a remote or host signer: the relay
    /// required authentication and did not accept the account's.
    AuthenticationRequired,
    /// `Failing`, or `Suspected` under a remote or host signer: the relay
    /// required payment.
    PaymentRequired,
    /// `Failing`, or `Suspected` under a remote or host signer: the relay
    /// restricted or blocked the account.
    Restricted,
    /// `Suspected`: no connection, while another relay of the same check
    /// answered.
    Unreachable,
    /// `Suspected`: no answer in time, while another relay of the same check
    /// answered.
    TimedOut,
    /// `Suspected`: the relay ended the query without naming a refusal, or
    /// sent more than it was asked for.
    Unexplained,
}

/// Outcome of the latest NIP-11 relay information document fetch.
/// Later versions may add statuses: keep a default branch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, uniffi::Enum)]
pub enum RelayNip11StatusFfi {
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

impl From<marmot_app::RelayNip11Status> for RelayNip11StatusFfi {
    fn from(status: marmot_app::RelayNip11Status) -> Self {
        match status {
            marmot_app::RelayNip11Status::Unknown => Self::Unknown,
            marmot_app::RelayNip11Status::Available => Self::Available,
            marmot_app::RelayNip11Status::Unavailable => Self::Unavailable,
            marmot_app::RelayNip11Status::Malformed => Self::Malformed,
        }
    }
}

/// Cached NIP-11 capability summary and effective limits for one relay.
///
/// `name`, `software`, and `version` are untrusted operator-supplied metadata
/// sanitized by MDK to bounded plain text; render them as static plain text
/// only (never Markdown, HTML, auto-linked URLs, or terminal escapes) and keep
/// the canonical relay URL as the primary row title.
#[derive(Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct RelayCapabilitiesSummaryFfi {
    /// Outcome of the latest NIP-11 fetch.
    pub nip11_status: RelayNip11StatusFfi,
    /// Effective overall event limit in bytes (minimum of deployment override,
    /// `max_message_length - 10`, `max_content_length`, and fresh learned
    /// `TooLarge` refusal). `None` when unknown.
    pub effective_max_event_bytes: Option<u64>,
    /// Raw NIP-11 `limitation.max_content_length`, when advertised.
    pub max_content_length: Option<u64>,
    /// Effective NIP-13 PoW difficulty (maximum of NIP-11 `min_pow_difficulty`
    /// and fresh learned `pow:` refusal). `None` when 0 or absent.
    pub min_pow_difficulty: Option<u8>,
    /// `true` when NIP-11 `limitation.auth_required` is true.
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

redact!(RelayCapabilitiesSummaryFfi);

impl From<marmot_app::RelayCapabilitiesSummary> for RelayCapabilitiesSummaryFfi {
    fn from(caps: marmot_app::RelayCapabilitiesSummary) -> Self {
        Self {
            nip11_status: caps.nip11_status.into(),
            effective_max_event_bytes: caps.effective_max_event_bytes,
            max_content_length: caps.max_content_length,
            min_pow_difficulty: caps.min_pow_difficulty,
            auth_required: caps.auth_required,
            payment_required: caps.payment_required,
            restricted_writes: caps.restricted_writes,
            supports_negentropy: caps.supports_negentropy,
            name: caps.name,
            software: caps.software,
            version: caps.version,
        }
    }
}

/// The problem a relay warning reports. Inbox-specific kinds need a published
/// inbox list; NIP-65, total-count, and NIP-11 capability kinds apply whenever
/// matching rows exist. Later versions may add kinds: keep a default branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum RelayWarningKindFfi {
    /// Critical: the published inbox list names no relay, so an invitation
    /// sent through it has nowhere to go. A sender on this same install
    /// (another local account, or this account linking a new device) resolves
    /// the route through the same fallback to the defaults and may still get
    /// through. `relays` is empty.
    InboxListEmpty,
    /// Critical: the published inbox list names relays and each is refused
    /// by the policy or `Failing`. This device never listens on a refused
    /// one, and each failing one refused to serve this account's inbox when
    /// checked. When the policy allows none, a sender on this same install
    /// (another local account, or this account linking a new device)
    /// resolves the route through the same fallback to the defaults and may
    /// still get through. `relays` are every entry. An `Unchecked` or
    /// `Suspected` entry never raises it.
    NoAllowedInboxRelay,
    /// Warning: some entries are refused beside at least one allowed entry
    /// that is not `Failing`; an invitation sent only to the refused ones does
    /// not reach this device. `relays` are the refused entries.
    InboxRelaysNotAllowed,
    /// Notice: exactly one entry is allowed and not `Failing`, so an
    /// invitation sent through the list reaches this device at most there.
    /// `relays` is that relay.
    SingleInboxRelay,
    /// Warning: some entries are `Failing` beside at least one allowed entry
    /// that is not: each failing relay refused to serve this account's inbox
    /// when checked (see its row's `checked_at_unix`). `relays` are the
    /// failing entries.
    InboxRelayFailing,
    /// Notice (> 4) or Warning (> 10): the published inbox list names more
    /// relays than recommended. `observed_value` is the inbox relay count;
    /// `recommended_value` is 4.
    TooManyInboxRelays,
    /// Notice (> 8) or Warning (> 16): the account's combined inbox and NIP-65
    /// lists name more distinct relays than recommended. `observed_value` is
    /// the total distinct relay count; `recommended_value` is 8.
    TooManyRelays,
    /// Warning: one or more inbox relays have been persistently unreachable or
    /// timing out for at least 12 hours across at least 2 failed checks (under
    /// the offline-device rule), beside at least one other usable inbox relay.
    /// `observed_value` is the longest observed unreachability span in seconds;
    /// `recommended_value` is 43200 (12 hours).
    InboxRelayUnreachable,
    /// Critical: zero usable inbox relays remain and at least one allowed,
    /// non-failing inbox relay has been persistently unreachable or timing out
    /// for at least 12 hours across at least 2 corroborated failed checks
    /// (covers both all-unreachable lists and mixed broken lists).
    /// `observed_value` is the shortest observed unreachability span in seconds
    /// among `relays`; `recommended_value` is 43200 (12 hours).
    AllInboxRelaysUnreachable,
    /// Warning: one or more NIP-65-only relays (not also in the inbox list)
    /// have been persistently unreachable or timing out for at least 12 hours
    /// across at least 2 corroborated failed checks. `observed_value` is the
    /// longest observed unreachability span in seconds; `recommended_value` is
    /// 43200 (12 hours).
    Nip65RelayUnreachable,
    /// Warning: the NIP-65 list names relays refused by policy.
    /// `observed_value` and `recommended_value` are `None`.
    Nip65RelaysNotAllowed,
    /// Warning (< 128 KiB) or Notice (128 KiB .. 512 KiB): one or more allowed
    /// account relays advertise or enforce an effective max event size below
    /// recommended limits. `observed_value` is the smallest limit among `relays`
    /// in bytes; `recommended_value` is `131_072` (`Warning`) or `524_288`
    /// (`Notice`). Emitted separately per severity tier when relays fall into
    /// both buckets. Never emitted when the limit is unknown.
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

impl From<RelayWarningKindFfi> for marmot_app::RelayWarningKind {
    fn from(kind: RelayWarningKindFfi) -> Self {
        match kind {
            RelayWarningKindFfi::InboxListEmpty => Self::InboxListEmpty,
            RelayWarningKindFfi::NoAllowedInboxRelay => Self::NoAllowedInboxRelay,
            RelayWarningKindFfi::InboxRelaysNotAllowed => Self::InboxRelaysNotAllowed,
            RelayWarningKindFfi::SingleInboxRelay => Self::SingleInboxRelay,
            RelayWarningKindFfi::InboxRelayFailing => Self::InboxRelayFailing,
            RelayWarningKindFfi::TooManyInboxRelays => Self::TooManyInboxRelays,
            RelayWarningKindFfi::TooManyRelays => Self::TooManyRelays,
            RelayWarningKindFfi::InboxRelayUnreachable => Self::InboxRelayUnreachable,
            RelayWarningKindFfi::AllInboxRelaysUnreachable => Self::AllInboxRelaysUnreachable,
            RelayWarningKindFfi::Nip65RelayUnreachable => Self::Nip65RelayUnreachable,
            RelayWarningKindFfi::Nip65RelaysNotAllowed => Self::Nip65RelaysNotAllowed,
            RelayWarningKindFfi::RelayEventLimitTooSmall => Self::RelayEventLimitTooSmall,
            RelayWarningKindFfi::InboxRelayRestrictsSenders => Self::InboxRelayRestrictsSenders,
            RelayWarningKindFfi::RelayRequiresHighPow => Self::RelayRequiresHighPow,
        }
    }
}

/// How loudly to present a relay warning, from the least severe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum RelayWarningSeverityFfi {
    Notice,
    Warning,
    Critical,
}

/// A change to the account's relay lists that would fix a warning; the user
/// makes it. When a warning lists both actions, make them one list edit: removing every
/// entry first would save an empty inbox list, which `set_account_inbox_relays`
/// rejects.
/// Later versions may add actions: keep a default branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum RelayRepairActionFfi {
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

/// One relay the account's inbox and NIP-65 lists name.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct RelayHealthRowFfi {
    /// Canonical URL, matching `account_relay_liveness` rows; an entry that
    /// does not parse appears as published.
    pub url: String,
    /// In the order Inbox, Write, Read.
    pub roles: Vec<RelayRoleFfi>,
    pub state: RelayHealthStateFfi,
    /// Set when `state` is `NotAllowed`, `Failing` or `Suspected`.
    pub fault: Option<RelayHealthFaultFfi>,
    /// The connection state `account_relay_liveness` reports.
    pub liveness: RelayStatusFfi,
    /// When the check that decided `state` asked the relay, in Unix
    /// seconds; `None` while no check has established anything about it.
    pub checked_at_unix: Option<u64>,
    /// A check of this relay is running.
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
    pub capabilities: RelayCapabilitiesSummaryFfi,
}

redact!(RelayHealthRowFfi);

/// A problem with the account's relay setup.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct AccountRelayWarningFfi {
    pub kind: RelayWarningKindFfi,
    pub severity: RelayWarningSeverityFfi,
    /// The relays it is about, as row URLs.
    pub relays: Vec<String>,
    /// What would fix it, in order.
    pub actions: Vec<RelayRepairActionFfi>,
    /// MDK-observed metric for this warning, in the same unit as
    /// `recommended_value` (relay count or unreachability duration in seconds).
    pub observed_value: Option<u64>,
    /// MDK-recommended threshold for this warning, in the same unit as
    /// `observed_value`.
    pub recommended_value: Option<u64>,
    /// Whether the user has dismissed (snoozed) this exact warning within its
    /// snooze window without severity escalation or a change to `relays`.
    pub dismissed: bool,
    /// Deterministic SHA-256 hex digest of sorted, deduplicated canonical URLs
    /// in `relays`. Pass alongside `kind` to `dismiss_relay_warning` so a
    /// concurrent relay-set change cannot snooze a warning the user never saw.
    pub affected_relays_fingerprint: String,
    /// Unix timestamp when an active snooze expires (`Some` iff `dismissed`).
    pub dismissed_until_unix: Option<u64>,
}

redact!(AccountRelayWarningFfi);

/// The account's relay health from its held lists, the relay policy, persisted
/// reachability observations and warning dismissals.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct AccountRelayHealthFfi {
    /// Inbox warnings need a published inbox list; `Unknown` raises none.
    pub inbox_list: RelayListPresenceFfi,
    /// One per relay, ordered by URL.
    pub rows: Vec<RelayHealthRowFfi>,
    /// Ordered from the most severe.
    pub warnings: Vec<AccountRelayWarningFfi>,
    /// Highest severity across all warnings (including dismissed ones),
    /// `None` without warnings.
    pub highest_severity: Option<RelayWarningSeverityFfi>,
    /// The inbox route MDK builds from the held lists is the configured
    /// defaults, because no inbox relay it holds is allowed. Also true while
    /// `inbox_list` is `Unknown`, so on its own it says nothing about
    /// invitations; the warnings do.
    pub falls_back_to_defaults: bool,
    /// Highest severity among active (non-dismissed) warnings, `None` when
    /// there are no active warnings.
    pub active_highest_severity: Option<RelayWarningSeverityFfi>,
}

redact!(AccountRelayHealthFfi);

impl From<marmot_app::AccountRelayHealth> for AccountRelayHealthFfi {
    fn from(value: marmot_app::AccountRelayHealth) -> Self {
        use marmot_app::{
            RelayListPresence as Presence, RelayRepairAction as Action, RelayWarningKind as Kind,
            RelayWarningSeverity as Severity,
        };
        let severity = |severity| match severity {
            Severity::Notice => RelayWarningSeverityFfi::Notice,
            Severity::Warning => RelayWarningSeverityFfi::Warning,
            Severity::Critical => RelayWarningSeverityFfi::Critical,
        };
        Self {
            inbox_list: match value.inbox_list {
                Presence::Unknown => RelayListPresenceFfi::Unknown,
                Presence::Published => RelayListPresenceFfi::Published,
            },
            rows: super::convert_vec(value.rows),
            warnings: value
                .warnings
                .into_iter()
                .map(|warning| AccountRelayWarningFfi {
                    kind: match warning.kind {
                        Kind::InboxListEmpty => RelayWarningKindFfi::InboxListEmpty,
                        Kind::NoAllowedInboxRelay => RelayWarningKindFfi::NoAllowedInboxRelay,
                        Kind::InboxRelaysNotAllowed => RelayWarningKindFfi::InboxRelaysNotAllowed,
                        Kind::InboxRelayFailing => RelayWarningKindFfi::InboxRelayFailing,
                        Kind::SingleInboxRelay => RelayWarningKindFfi::SingleInboxRelay,
                        Kind::TooManyInboxRelays => RelayWarningKindFfi::TooManyInboxRelays,
                        Kind::TooManyRelays => RelayWarningKindFfi::TooManyRelays,
                        Kind::InboxRelayUnreachable => RelayWarningKindFfi::InboxRelayUnreachable,
                        Kind::AllInboxRelaysUnreachable => {
                            RelayWarningKindFfi::AllInboxRelaysUnreachable
                        }
                        Kind::Nip65RelayUnreachable => RelayWarningKindFfi::Nip65RelayUnreachable,
                        Kind::Nip65RelaysNotAllowed => RelayWarningKindFfi::Nip65RelaysNotAllowed,
                        Kind::RelayEventLimitTooSmall => {
                            RelayWarningKindFfi::RelayEventLimitTooSmall
                        }
                        Kind::InboxRelayRestrictsSenders => {
                            RelayWarningKindFfi::InboxRelayRestrictsSenders
                        }
                        Kind::RelayRequiresHighPow => RelayWarningKindFfi::RelayRequiresHighPow,
                    },
                    severity: severity(warning.severity),
                    relays: warning.relays,
                    actions: warning
                        .actions
                        .into_iter()
                        .map(|action| match action {
                            Action::AddInboxRelay => RelayRepairActionFfi::AddInboxRelay,
                            Action::RemoveInboxRelay => RelayRepairActionFfi::RemoveInboxRelay,
                            Action::RemoveNip65Relay => RelayRepairActionFfi::RemoveNip65Relay,
                            Action::TrimInboxRelays => RelayRepairActionFfi::TrimInboxRelays,
                            Action::TrimRelays => RelayRepairActionFfi::TrimRelays,
                        })
                        .collect(),
                    observed_value: warning.observed_value,
                    recommended_value: warning.recommended_value,
                    dismissed: warning.dismissed,
                    affected_relays_fingerprint: warning.affected_relays_fingerprint,
                    dismissed_until_unix: warning.dismissed_until_unix,
                })
                .collect(),
            highest_severity: value.highest_severity.map(severity),
            falls_back_to_defaults: value.falls_back_to_defaults,
            active_highest_severity: value.active_highest_severity.map(severity),
        }
    }
}

impl From<marmot_app::RelayHealthRow> for RelayHealthRowFfi {
    fn from(row: marmot_app::RelayHealthRow) -> Self {
        use marmot_app::{RelayHealthFault as Fault, RelayHealthState as State, RelayRole as Role};
        Self {
            url: row.url,
            roles: row
                .roles
                .into_iter()
                .map(|role| match role {
                    Role::Inbox => RelayRoleFfi::Inbox,
                    Role::Write => RelayRoleFfi::Write,
                    Role::Read => RelayRoleFfi::Read,
                })
                .collect(),
            state: match row.state {
                State::Unchecked => RelayHealthStateFfi::Unchecked,
                State::Healthy => RelayHealthStateFfi::Healthy,
                State::Suspected => RelayHealthStateFfi::Suspected,
                State::Failing => RelayHealthStateFfi::Failing,
                State::NotAllowed => RelayHealthStateFfi::NotAllowed,
            },
            fault: row.fault.map(|fault| match fault {
                Fault::Retired => RelayHealthFaultFfi::Retired,
                Fault::Invalid => RelayHealthFaultFfi::Invalid,
                Fault::Unsafe => RelayHealthFaultFfi::Unsafe,
                Fault::AuthenticationRequired => RelayHealthFaultFfi::AuthenticationRequired,
                Fault::PaymentRequired => RelayHealthFaultFfi::PaymentRequired,
                Fault::Restricted => RelayHealthFaultFfi::Restricted,
                Fault::Unreachable => RelayHealthFaultFfi::Unreachable,
                Fault::TimedOut => RelayHealthFaultFfi::TimedOut,
                Fault::Unexplained => RelayHealthFaultFfi::Unexplained,
            }),
            liveness: row.liveness.into(),
            checked_at_unix: row.checked_at_unix,
            checking: row.checking,
            last_healthy_unix: row.last_healthy_unix,
            unhealthy_since_unix: row.unhealthy_since_unix,
            consecutive_failures: row.consecutive_failures,
            capabilities: row.capabilities.into(),
        }
    }
}

impl From<RelayRoleFfi> for marmot_app::RelayRole {
    fn from(role: RelayRoleFfi) -> Self {
        match role {
            RelayRoleFfi::Inbox => Self::Inbox,
            RelayRoleFfi::Write => Self::Write,
            RelayRoleFfi::Read => Self::Read,
        }
    }
}

/// Which account-owned relay list(s) a repair proposal evaluates and modifies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum RelayRepairScopeFfi {
    /// Propose repairs for both Inbox (kind 10050) and NIP-65 (kind 10002) lists.
    All,
    /// Propose repairs for the Inbox (kind 10050) list only.
    InboxOnly,
    /// Propose repairs for the NIP-65 (kind 10002) general relay list only.
    Nip65Only,
}

impl From<marmot_app::RelayRepairScope> for RelayRepairScopeFfi {
    fn from(scope: marmot_app::RelayRepairScope) -> Self {
        match scope {
            marmot_app::RelayRepairScope::All => Self::All,
            marmot_app::RelayRepairScope::InboxOnly => Self::InboxOnly,
            marmot_app::RelayRepairScope::Nip65Only => Self::Nip65Only,
        }
    }
}

impl From<RelayRepairScopeFfi> for marmot_app::RelayRepairScope {
    fn from(scope: RelayRepairScopeFfi) -> Self {
        match scope {
            RelayRepairScopeFfi::All => Self::All,
            RelayRepairScopeFfi::InboxOnly => Self::InboxOnly,
            RelayRepairScopeFfi::Nip65Only => Self::Nip65Only,
        }
    }
}

/// Whether a computed relay repair proposal can be applied automatically.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum RelayRepairModeFfi {
    /// Safe concrete edits are ready for explicit user confirmation.
    Applicable,
    /// Evaluated lists in scope need no automatic changes.
    NoChanges,
    /// Malformed/truncated tags or insufficient repair-eligible defaults
    /// prevent safe automatic repair; direct the user to edit relays manually.
    ManualReview,
}

impl From<marmot_app::RelayRepairMode> for RelayRepairModeFfi {
    fn from(mode: marmot_app::RelayRepairMode) -> Self {
        match mode {
            marmot_app::RelayRepairMode::Applicable => Self::Applicable,
            marmot_app::RelayRepairMode::NoChanges => Self::NoChanges,
            marmot_app::RelayRepairMode::ManualReview => Self::ManualReview,
        }
    }
}

impl From<RelayRepairModeFfi> for marmot_app::RelayRepairMode {
    fn from(mode: RelayRepairModeFfi) -> Self {
        match mode {
            RelayRepairModeFfi::Applicable => Self::Applicable,
            RelayRepairModeFfi::NoChanges => Self::NoChanges,
            RelayRepairModeFfi::ManualReview => Self::ManualReview,
        }
    }
}

/// Whether a lossless tag diff entry retains, removes, or adds a tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum RelayRepairTagDispositionFfi {
    Retained,
    Removed,
    Added,
}

impl From<marmot_app::RelayRepairTagDisposition> for RelayRepairTagDispositionFfi {
    fn from(disposition: marmot_app::RelayRepairTagDisposition) -> Self {
        match disposition {
            marmot_app::RelayRepairTagDisposition::Retained => Self::Retained,
            marmot_app::RelayRepairTagDisposition::Removed => Self::Removed,
            marmot_app::RelayRepairTagDisposition::Added => Self::Added,
        }
    }
}

impl From<RelayRepairTagDispositionFfi> for marmot_app::RelayRepairTagDisposition {
    fn from(disposition: RelayRepairTagDispositionFfi) -> Self {
        match disposition {
            RelayRepairTagDispositionFfi::Retained => Self::Retained,
            RelayRepairTagDispositionFfi::Removed => Self::Removed,
            RelayRepairTagDispositionFfi::Added => Self::Added,
        }
    }
}

/// Per-relay diagnosis or repair reason. Later versions may add reasons: keep
/// a default branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum RelayRepairReasonFfi {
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

impl From<marmot_app::RelayRepairReason> for RelayRepairReasonFfi {
    fn from(reason: marmot_app::RelayRepairReason) -> Self {
        match reason {
            marmot_app::RelayRepairReason::Retired => Self::Retired,
            marmot_app::RelayRepairReason::Invalid => Self::Invalid,
            marmot_app::RelayRepairReason::Unsafe => Self::Unsafe,
            marmot_app::RelayRepairReason::Failing => Self::Failing,
            marmot_app::RelayRepairReason::PersistentlyUnreachable => Self::PersistentlyUnreachable,
            marmot_app::RelayRepairReason::EventLimitTooSmall => Self::EventLimitTooSmall,
            marmot_app::RelayRepairReason::RestrictsSenders => Self::RestrictsSenders,
            marmot_app::RelayRepairReason::RequiresHighPow => Self::RequiresHighPow,
            marmot_app::RelayRepairReason::ExcessCount => Self::ExcessCount,
            marmot_app::RelayRepairReason::RestoresMinimumRedundancy => {
                Self::RestoresMinimumRedundancy
            }
        }
    }
}

impl From<RelayRepairReasonFfi> for marmot_app::RelayRepairReason {
    fn from(reason: RelayRepairReasonFfi) -> Self {
        match reason {
            RelayRepairReasonFfi::Retired => Self::Retired,
            RelayRepairReasonFfi::Invalid => Self::Invalid,
            RelayRepairReasonFfi::Unsafe => Self::Unsafe,
            RelayRepairReasonFfi::Failing => Self::Failing,
            RelayRepairReasonFfi::PersistentlyUnreachable => Self::PersistentlyUnreachable,
            RelayRepairReasonFfi::EventLimitTooSmall => Self::EventLimitTooSmall,
            RelayRepairReasonFfi::RestrictsSenders => Self::RestrictsSenders,
            RelayRepairReasonFfi::RequiresHighPow => Self::RequiresHighPow,
            RelayRepairReasonFfi::ExcessCount => Self::ExcessCount,
            RelayRepairReasonFfi::RestoresMinimumRedundancy => Self::RestoresMinimumRedundancy,
        }
    }
}

/// One exact tag entry in a per-list lossless repair diff.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct RelayRepairTagChangeFfi {
    pub disposition: RelayRepairTagDispositionFfi,
    /// Canonical relay URL when this tag declares a relay route; `None` for
    /// preserved unknown / non-relay tags.
    pub url: Option<String>,
    /// Raw Nostr tag fields in exact event order, preserved losslessly.
    pub raw_fields: Vec<String>,
    /// Relay roles declared by this tag (ordered Inbox, Write, Read; empty for
    /// preserved unknown tags).
    pub roles: Vec<RelayRoleFfi>,
    /// Why this tag is removed or added; `None` for retained tags.
    pub reason: Option<RelayRepairReasonFfi>,
}

redact!(RelayRepairTagChangeFfi);

impl From<marmot_app::RelayRepairTagChange> for RelayRepairTagChangeFfi {
    fn from(value: marmot_app::RelayRepairTagChange) -> Self {
        Self {
            disposition: value.disposition.into(),
            url: value.url,
            raw_fields: value.raw_fields,
            roles: value
                .roles
                .into_iter()
                .map(|role| match role {
                    marmot_app::RelayRole::Inbox => RelayRoleFfi::Inbox,
                    marmot_app::RelayRole::Write => RelayRoleFfi::Write,
                    marmot_app::RelayRole::Read => RelayRoleFfi::Read,
                })
                .collect(),
            reason: value.reason.map(Into::into),
        }
    }
}

impl From<RelayRepairTagChangeFfi> for marmot_app::RelayRepairTagChange {
    fn from(value: RelayRepairTagChangeFfi) -> Self {
        Self {
            disposition: value.disposition.into(),
            url: value.url,
            raw_fields: value.raw_fields,
            roles: value.roles.into_iter().map(Into::into).collect(),
            reason: value.reason.map(Into::into),
        }
    }
}

/// One deduplicated relay entry in a repair proposal's summary lists
/// (`adding`, `removing`, `retaining`).
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct RelayRepairEntryFfi {
    /// Canonical relay URL (or trimmed raw endpoint if unparseable).
    pub url: String,
    /// Relay roles affected by this entry (ordered Inbox, Write, Read).
    pub roles: Vec<RelayRoleFfi>,
    /// Why this relay is removed or added; `None` for retained entries.
    pub reason: Option<RelayRepairReasonFfi>,
}

redact!(RelayRepairEntryFfi);

impl From<marmot_app::RelayRepairEntry> for RelayRepairEntryFfi {
    fn from(value: marmot_app::RelayRepairEntry) -> Self {
        Self {
            url: value.url,
            roles: value
                .roles
                .into_iter()
                .map(|role| match role {
                    marmot_app::RelayRole::Inbox => RelayRoleFfi::Inbox,
                    marmot_app::RelayRole::Write => RelayRoleFfi::Write,
                    marmot_app::RelayRole::Read => RelayRoleFfi::Read,
                })
                .collect(),
            reason: value.reason.map(Into::into),
        }
    }
}

impl From<RelayRepairEntryFfi> for marmot_app::RelayRepairEntry {
    fn from(value: RelayRepairEntryFfi) -> Self {
        Self {
            url: value.url,
            roles: value.roles.into_iter().map(Into::into).collect(),
            reason: value.reason.map(Into::into),
        }
    }
}

/// Consent-gated relay-list repair proposal returned by `propose_relay_repair`
/// and passed back unchanged to `apply_relay_repair` after explicit user
/// confirmation.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct RelayRepairProposalFfi {
    pub scope: RelayRepairScopeFfi,
    pub mode: RelayRepairModeFfi,
    /// Deterministic SHA-256 hex digest over scope, mode, staleness guards, and
    /// exact resulting tag lists and content.
    pub proposal_id: String,
    pub base_inbox_event_id: Option<String>,
    pub base_nip65_event_id: Option<String>,
    pub base_inbox_created_at: Option<u64>,
    pub base_nip65_created_at: Option<u64>,
    pub inbox_changes: Vec<RelayRepairTagChangeFfi>,
    pub nip65_changes: Vec<RelayRepairTagChangeFfi>,
    pub adding: Vec<RelayRepairEntryFfi>,
    pub removing: Vec<RelayRepairEntryFfi>,
    pub retaining: Vec<RelayRepairEntryFfi>,
}

redact!(RelayRepairProposalFfi);

impl From<marmot_app::RelayRepairProposal> for RelayRepairProposalFfi {
    fn from(value: marmot_app::RelayRepairProposal) -> Self {
        Self {
            scope: value.scope.into(),
            mode: value.mode.into(),
            proposal_id: value.proposal_id,
            base_inbox_event_id: value.base_inbox_event_id,
            base_nip65_event_id: value.base_nip65_event_id,
            base_inbox_created_at: value.base_inbox_created_at,
            base_nip65_created_at: value.base_nip65_created_at,
            inbox_changes: value.inbox_changes.into_iter().map(Into::into).collect(),
            nip65_changes: value.nip65_changes.into_iter().map(Into::into).collect(),
            adding: value.adding.into_iter().map(Into::into).collect(),
            removing: value.removing.into_iter().map(Into::into).collect(),
            retaining: value.retaining.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<RelayRepairProposalFfi> for marmot_app::RelayRepairProposal {
    fn from(value: RelayRepairProposalFfi) -> Self {
        Self {
            scope: value.scope.into(),
            mode: value.mode.into(),
            proposal_id: value.proposal_id,
            base_inbox_event_id: value.base_inbox_event_id,
            base_nip65_event_id: value.base_nip65_event_id,
            base_inbox_created_at: value.base_inbox_created_at,
            base_nip65_created_at: value.base_nip65_created_at,
            inbox_changes: value.inbox_changes.into_iter().map(Into::into).collect(),
            nip65_changes: value.nip65_changes.into_iter().map(Into::into).collect(),
            adding: value.adding.into_iter().map(Into::into).collect(),
            removing: value.removing.into_iter().map(Into::into).collect(),
            retaining: value.retaining.into_iter().map(Into::into).collect(),
        }
    }
}

/// Outcome of `apply_relay_repair`, reporting per-list publication truth and
/// updated account relay health.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct RelayRepairApplyOutcomeFfi {
    pub inbox_published: bool,
    pub nip65_published: bool,
    pub inbox_event_id: Option<String>,
    pub nip65_event_id: Option<String>,
    pub inbox_error: Option<String>,
    pub nip65_error: Option<String>,
    pub health: AccountRelayHealthFfi,
}

redact!(RelayRepairApplyOutcomeFfi);

impl From<marmot_app::RelayRepairApplyOutcome> for RelayRepairApplyOutcomeFfi {
    fn from(value: marmot_app::RelayRepairApplyOutcome) -> Self {
        Self {
            inbox_published: value.inbox_published,
            nip65_published: value.nip65_published,
            inbox_event_id: value.inbox_event_id,
            nip65_event_id: value.nip65_event_id,
            inbox_error: value.inbox_error,
            nip65_error: value.nip65_error,
            health: value.health.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every field of a relay health answer reaches the host as MDK read it,
    /// and its `Debug` shows no relay URL.
    #[test]
    fn relay_health_converts_every_field_and_debug_hides_urls() {
        use marmot_app::{
            AccountRelayHealth, AccountRelayWarning, RelayCapabilitiesSummary, RelayHealthFault,
            RelayHealthRow, RelayHealthState, RelayListPresence, RelayLivenessStatus,
            RelayNip11Status, RelayRepairAction, RelayRole, RelayWarningKind, RelayWarningSeverity,
        };
        let health = AccountRelayHealthFfi::from(AccountRelayHealth {
            inbox_list: RelayListPresence::Published,
            rows: vec![
                RelayHealthRow {
                    url: "wss://refused.example".into(),
                    roles: vec![RelayRole::Inbox, RelayRole::Read],
                    state: RelayHealthState::NotAllowed,
                    fault: Some(RelayHealthFault::Unsafe),
                    liveness: RelayLivenessStatus::Offline,
                    checked_at_unix: None,
                    checking: false,
                    last_healthy_unix: None,
                    unhealthy_since_unix: None,
                    consecutive_failures: 0,
                    capabilities: RelayCapabilitiesSummary::default(),
                },
                RelayHealthRow {
                    url: "wss://failing.example".into(),
                    roles: vec![RelayRole::Inbox],
                    state: RelayHealthState::Failing,
                    fault: Some(RelayHealthFault::AuthenticationRequired),
                    liveness: RelayLivenessStatus::Connected,
                    checked_at_unix: Some(1_700_000_000),
                    checking: true,
                    last_healthy_unix: Some(1_699_900_000),
                    unhealthy_since_unix: Some(1_699_950_000),
                    consecutive_failures: 3,
                    capabilities: RelayCapabilitiesSummary {
                        nip11_status: RelayNip11Status::Available,
                        effective_max_event_bytes: Some(65_536),
                        max_content_length: Some(65_536),
                        min_pow_difficulty: Some(24),
                        auth_required: true,
                        payment_required: false,
                        restricted_writes: true,
                        supports_negentropy: true,
                        name: Some("Secret Relay Name".into()),
                        software: Some("https://git.example/secret-relay".into()),
                        version: Some("1.2.3-secret".into()),
                    },
                },
            ],
            warnings: vec![
                AccountRelayWarning {
                    kind: RelayWarningKind::NoAllowedInboxRelay,
                    severity: RelayWarningSeverity::Critical,
                    relays: vec!["wss://refused.example".into()],
                    actions: vec![
                        RelayRepairAction::RemoveInboxRelay,
                        RelayRepairAction::AddInboxRelay,
                    ],
                    observed_value: None,
                    recommended_value: None,
                    dismissed: false,
                    affected_relays_fingerprint: "fp-refused".into(),
                    dismissed_until_unix: None,
                },
                AccountRelayWarning {
                    kind: RelayWarningKind::InboxRelayUnreachable,
                    severity: RelayWarningSeverity::Warning,
                    relays: vec!["wss://failing.example".into()],
                    actions: vec![RelayRepairAction::RemoveInboxRelay],
                    observed_value: Some(50_000),
                    recommended_value: Some(43_200),
                    dismissed: true,
                    affected_relays_fingerprint: "fp-failing".into(),
                    dismissed_until_unix: Some(1_701_209_600),
                },
            ],
            highest_severity: Some(RelayWarningSeverity::Critical),
            falls_back_to_defaults: true,
            active_highest_severity: Some(RelayWarningSeverity::Critical),
        });
        assert_eq!(
            health,
            AccountRelayHealthFfi {
                inbox_list: RelayListPresenceFfi::Published,
                rows: vec![
                    RelayHealthRowFfi {
                        url: "wss://refused.example".into(),
                        roles: vec![RelayRoleFfi::Inbox, RelayRoleFfi::Read],
                        state: RelayHealthStateFfi::NotAllowed,
                        fault: Some(RelayHealthFaultFfi::Unsafe),
                        liveness: RelayStatusFfi::Offline,
                        checked_at_unix: None,
                        checking: false,
                        last_healthy_unix: None,
                        unhealthy_since_unix: None,
                        consecutive_failures: 0,
                        capabilities: RelayCapabilitiesSummaryFfi::default(),
                    },
                    RelayHealthRowFfi {
                        url: "wss://failing.example".into(),
                        roles: vec![RelayRoleFfi::Inbox],
                        state: RelayHealthStateFfi::Failing,
                        fault: Some(RelayHealthFaultFfi::AuthenticationRequired),
                        liveness: RelayStatusFfi::Connected,
                        checked_at_unix: Some(1_700_000_000),
                        checking: true,
                        last_healthy_unix: Some(1_699_900_000),
                        unhealthy_since_unix: Some(1_699_950_000),
                        consecutive_failures: 3,
                        capabilities: RelayCapabilitiesSummaryFfi {
                            nip11_status: RelayNip11StatusFfi::Available,
                            effective_max_event_bytes: Some(65_536),
                            max_content_length: Some(65_536),
                            min_pow_difficulty: Some(24),
                            auth_required: true,
                            payment_required: false,
                            restricted_writes: true,
                            supports_negentropy: true,
                            name: Some("Secret Relay Name".into()),
                            software: Some("https://git.example/secret-relay".into()),
                            version: Some("1.2.3-secret".into()),
                        },
                    },
                ],
                warnings: vec![
                    AccountRelayWarningFfi {
                        kind: RelayWarningKindFfi::NoAllowedInboxRelay,
                        severity: RelayWarningSeverityFfi::Critical,
                        relays: vec!["wss://refused.example".into()],
                        actions: vec![
                            RelayRepairActionFfi::RemoveInboxRelay,
                            RelayRepairActionFfi::AddInboxRelay,
                        ],
                        observed_value: None,
                        recommended_value: None,
                        dismissed: false,
                        affected_relays_fingerprint: "fp-refused".into(),
                        dismissed_until_unix: None,
                    },
                    AccountRelayWarningFfi {
                        kind: RelayWarningKindFfi::InboxRelayUnreachable,
                        severity: RelayWarningSeverityFfi::Warning,
                        relays: vec!["wss://failing.example".into()],
                        actions: vec![RelayRepairActionFfi::RemoveInboxRelay],
                        observed_value: Some(50_000),
                        recommended_value: Some(43_200),
                        dismissed: true,
                        affected_relays_fingerprint: "fp-failing".into(),
                        dismissed_until_unix: Some(1_701_209_600),
                    },
                ],
                highest_severity: Some(RelayWarningSeverityFfi::Critical),
                falls_back_to_defaults: true,
                active_highest_severity: Some(RelayWarningSeverityFfi::Critical),
            }
        );
        // Round-trip every RelayWarningKindFfi variant into core RelayWarningKind.
        for (ffi, core) in [
            (
                RelayWarningKindFfi::InboxListEmpty,
                RelayWarningKind::InboxListEmpty,
            ),
            (
                RelayWarningKindFfi::NoAllowedInboxRelay,
                RelayWarningKind::NoAllowedInboxRelay,
            ),
            (
                RelayWarningKindFfi::InboxRelaysNotAllowed,
                RelayWarningKind::InboxRelaysNotAllowed,
            ),
            (
                RelayWarningKindFfi::SingleInboxRelay,
                RelayWarningKind::SingleInboxRelay,
            ),
            (
                RelayWarningKindFfi::InboxRelayFailing,
                RelayWarningKind::InboxRelayFailing,
            ),
            (
                RelayWarningKindFfi::TooManyInboxRelays,
                RelayWarningKind::TooManyInboxRelays,
            ),
            (
                RelayWarningKindFfi::TooManyRelays,
                RelayWarningKind::TooManyRelays,
            ),
            (
                RelayWarningKindFfi::InboxRelayUnreachable,
                RelayWarningKind::InboxRelayUnreachable,
            ),
            (
                RelayWarningKindFfi::AllInboxRelaysUnreachable,
                RelayWarningKind::AllInboxRelaysUnreachable,
            ),
            (
                RelayWarningKindFfi::Nip65RelayUnreachable,
                RelayWarningKind::Nip65RelayUnreachable,
            ),
            (
                RelayWarningKindFfi::Nip65RelaysNotAllowed,
                RelayWarningKind::Nip65RelaysNotAllowed,
            ),
            (
                RelayWarningKindFfi::RelayEventLimitTooSmall,
                RelayWarningKind::RelayEventLimitTooSmall,
            ),
            (
                RelayWarningKindFfi::InboxRelayRestrictsSenders,
                RelayWarningKind::InboxRelayRestrictsSenders,
            ),
            (
                RelayWarningKindFfi::RelayRequiresHighPow,
                RelayWarningKind::RelayRequiresHighPow,
            ),
        ] {
            assert_eq!(RelayWarningKind::from(ffi), core);
        }
        let rendered = format!(
            "{health:?} {:?} {:?} {:?}",
            health.rows, health.rows[1].capabilities, health.warnings
        );
        for secret in [
            "refused.example",
            "failing.example",
            "Secret Relay Name",
            "secret-relay",
            "1.2.3-secret",
        ] {
            assert!(!rendered.contains(secret), "{rendered}");
        }
    }

    #[test]
    fn relay_telemetry_config_debug_redacts_bearer_token() {
        let config = RelayTelemetryRuntimeConfigFfi {
            otlp_endpoint: Some("https://otlp.example/v1/metrics".to_owned()),
            authorization_bearer_token: Some("super-secret-otlp-token".to_owned()),
            resource: None,
        };
        let rendered = format!("{config:?}");
        assert!(!rendered.contains("super-secret-otlp-token"), "{rendered}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
        assert!(rendered.contains("otlp.example"), "{rendered}");
    }

    #[test]
    fn relay_repair_dtos_round_trip_and_redact_debug() {
        let core_proposal = marmot_app::RelayRepairProposal {
            scope: marmot_app::RelayRepairScope::All,
            mode: marmot_app::RelayRepairMode::Applicable,
            proposal_id: "proposal-digest-1".into(),
            base_inbox_event_id: Some("secret-inbox-event".into()),
            base_nip65_event_id: Some("secret-nip65-event".into()),
            base_inbox_created_at: Some(1_700_000_100),
            base_nip65_created_at: Some(1_700_000_200),
            inbox_changes: vec![
                marmot_app::RelayRepairTagChange {
                    disposition: marmot_app::RelayRepairTagDisposition::Removed,
                    url: Some("wss://secret-retired.example".into()),
                    raw_fields: vec!["relay".into(), "wss://secret-retired.example".into()],
                    roles: vec![marmot_app::RelayRole::Inbox],
                    reason: Some(marmot_app::RelayRepairReason::Retired),
                },
                marmot_app::RelayRepairTagChange {
                    disposition: marmot_app::RelayRepairTagDisposition::Added,
                    url: Some("wss://secret-added.example".into()),
                    raw_fields: vec!["relay".into(), "wss://secret-added.example".into()],
                    roles: vec![marmot_app::RelayRole::Inbox],
                    reason: Some(marmot_app::RelayRepairReason::RestoresMinimumRedundancy),
                },
            ],
            nip65_changes: vec![marmot_app::RelayRepairTagChange {
                disposition: marmot_app::RelayRepairTagDisposition::Retained,
                url: None,
                raw_fields: vec!["client".into(), "secret-custom-tag".into()],
                roles: Vec::new(),
                reason: None,
            }],
            adding: vec![marmot_app::RelayRepairEntry {
                url: "wss://secret-added.example".into(),
                roles: vec![marmot_app::RelayRole::Inbox],
                reason: Some(marmot_app::RelayRepairReason::RestoresMinimumRedundancy),
            }],
            removing: vec![marmot_app::RelayRepairEntry {
                url: "wss://secret-retired.example".into(),
                roles: vec![marmot_app::RelayRole::Inbox],
                reason: Some(marmot_app::RelayRepairReason::Retired),
            }],
            retaining: vec![marmot_app::RelayRepairEntry {
                url: "wss://secret-kept.example".into(),
                roles: vec![marmot_app::RelayRole::Write, marmot_app::RelayRole::Read],
                reason: None,
            }],
        };

        let ffi_proposal = RelayRepairProposalFfi::from(core_proposal.clone());
        assert_eq!(
            marmot_app::RelayRepairProposal::from(ffi_proposal.clone()),
            core_proposal
        );

        let debug_proposal = format!(
            "{ffi_proposal:?} {:?} {:?}",
            ffi_proposal.inbox_changes, ffi_proposal.adding
        );
        for secret in [
            "secret-retired.example",
            "secret-added.example",
            "secret-kept.example",
            "secret-custom-tag",
            "secret-inbox-event",
            "secret-nip65-event",
        ] {
            assert!(!debug_proposal.contains(secret), "{debug_proposal}");
        }

        for (ffi_reason, core_reason) in [
            (
                RelayRepairReasonFfi::Retired,
                marmot_app::RelayRepairReason::Retired,
            ),
            (
                RelayRepairReasonFfi::Invalid,
                marmot_app::RelayRepairReason::Invalid,
            ),
            (
                RelayRepairReasonFfi::Unsafe,
                marmot_app::RelayRepairReason::Unsafe,
            ),
            (
                RelayRepairReasonFfi::Failing,
                marmot_app::RelayRepairReason::Failing,
            ),
            (
                RelayRepairReasonFfi::PersistentlyUnreachable,
                marmot_app::RelayRepairReason::PersistentlyUnreachable,
            ),
            (
                RelayRepairReasonFfi::EventLimitTooSmall,
                marmot_app::RelayRepairReason::EventLimitTooSmall,
            ),
            (
                RelayRepairReasonFfi::RestrictsSenders,
                marmot_app::RelayRepairReason::RestrictsSenders,
            ),
            (
                RelayRepairReasonFfi::RequiresHighPow,
                marmot_app::RelayRepairReason::RequiresHighPow,
            ),
            (
                RelayRepairReasonFfi::ExcessCount,
                marmot_app::RelayRepairReason::ExcessCount,
            ),
            (
                RelayRepairReasonFfi::RestoresMinimumRedundancy,
                marmot_app::RelayRepairReason::RestoresMinimumRedundancy,
            ),
        ] {
            assert_eq!(RelayRepairReasonFfi::from(core_reason), ffi_reason);
            assert_eq!(marmot_app::RelayRepairReason::from(ffi_reason), core_reason);
        }

        let outcome = RelayRepairApplyOutcomeFfi::from(marmot_app::RelayRepairApplyOutcome {
            inbox_published: true,
            nip65_published: false,
            inbox_event_id: Some("secret-published-event".into()),
            nip65_event_id: None,
            inbox_error: None,
            nip65_error: Some("publish".into()),
            health: marmot_app::AccountRelayHealth {
                inbox_list: marmot_app::RelayListPresence::Published,
                falls_back_to_defaults: false,
                highest_severity: None,
                active_highest_severity: None,
                rows: Vec::new(),
                warnings: Vec::new(),
            },
        });
        let debug_outcome = format!("{outcome:?}");
        assert!(
            !debug_outcome.contains("secret-published-event"),
            "{debug_outcome}"
        );
    }
}
