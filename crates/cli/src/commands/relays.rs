//! `relays` command namespace handlers and relay-type helpers.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cgka_traits::TransportEndpoint;
use marmot_account::AccountHome;
use marmot_app::{
    AccountRelayHealth, AccountRelayListState, AccountRelayListStatus, AccountRelayWarning,
    AppError, MarmotApp, MarmotAppRuntime, RelayCapabilitiesSummary, RelayHealthFault,
    RelayHealthRow, RelayHealthState, RelayListPresence, RelayLivenessStatus, RelayNip11Status,
    RelayRepairAction, RelayRepairApplyOutcome, RelayRepairEntry, RelayRepairMode,
    RelayRepairProposal, RelayRepairReason, RelayRepairScope, RelayRepairTagChange,
    RelayRepairTagDisposition, RelayRole, RelayWarningKind, RelayWarningSeverity,
};
use serde_json::{Value, json};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

use crate::{
    CommandOutput, RelayRepairScopeArg, RelaysCommand, WnError, ensure_signing_capable,
    ensure_signing_ready, npub_for_account_id, relay_endpoints, relay_lists_json,
    replaceable_list_inconclusive, resolve_account, terminal_safe_text, validate_relay_url,
};

#[derive(Default)]
pub(crate) struct RelayListEdits(Mutex<HashMap<String, Arc<AsyncMutex<()>>>>);

impl RelayListEdits {
    async fn lock(&self, account_id: &str) -> OwnedMutexGuard<()> {
        let lock = {
            let mut locks = self
                .0
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(lock) = locks.get(account_id) {
                Arc::clone(lock)
            } else {
                locks.entry(account_id.to_owned()).or_default().clone()
            }
        };
        lock.lock_owned().await
    }
}

pub(crate) async fn relays_command(
    account_home: &AccountHome,
    app: &MarmotApp,
    command: RelaysCommand,
    account_flag: Option<String>,
    relay: Option<String>,
) -> Result<CommandOutput, WnError> {
    let runtime = app.runtime();
    let result = match command {
        RelaysCommand::Health { check: true } => {
            check_relay_health_one_shot(account_home, app, &runtime, account_flag).await
        }
        other => {
            relays_command_with_runtime(
                account_home,
                app,
                &runtime,
                other,
                account_flag,
                relay,
                None,
            )
            .await
        }
    };
    // Shut down before the process exits: a recovery request the exit cut
    // would settle as the relay's unreachable verdict for the next process.
    runtime.shutdown().await;
    result
}

pub(crate) async fn relays_command_with_runtime(
    account_home: &AccountHome,
    app: &MarmotApp,
    runtime: &MarmotAppRuntime,
    command: RelaysCommand,
    account_flag: Option<String>,
    relay: Option<String>,
    edits: Option<&RelayListEdits>,
) -> Result<CommandOutput, WnError> {
    let account = resolve_account(account_home, account_flag)?;
    let (url, relay_type, add) = match command {
        RelaysCommand::List { relay_type } => {
            ensure_signing_capable(&account)?;
            let status = app.account_relay_list_status(&account.label)?;
            let relays = relays_for_type(&status, relay_type.as_deref())?;
            return Ok(CommandOutput {
                plain: relay_list_plain(&relays),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "relay_type": relay_type,
                    "relays": relays,
                    "relay_lists": relay_lists_json(status),
                }),
            });
        }
        RelaysCommand::Health { check } => {
            let health = if check {
                ensure_signing_ready(runtime, &account).await?;
                let _ = runtime.check_account_relays(&account.label).await?;
                let _ = tokio::time::timeout(
                    ONE_SHOT_NIP11_WARM_TIMEOUT,
                    app.warm_account_relay_caps(&account.label),
                )
                .await;
                runtime.account_relay_health(&account.label).await?
            } else {
                runtime.account_relay_health(&account.label).await?
            };
            return relay_health_output(&account, health);
        }
        RelaysCommand::Repair {
            scope,
            apply,
            proposal_id,
        } => {
            let repair_scope = relay_repair_scope_from_arg(scope);
            if !apply {
                let proposal = runtime
                    .propose_relay_repair(&account.label, repair_scope)
                    .await?;
                return relay_repair_output(&account, proposal, None);
            }
            let expected_proposal_id = proposal_id
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or(WnError::App(AppError::StaleRelayRepairProposal))?;
            ensure_signing_ready(runtime, &account).await?;
            let _edit = match edits {
                Some(edits) => Some(edits.lock(&account.account_id_hex).await),
                None => None,
            };
            let proposal = runtime
                .propose_relay_repair(&account.label, repair_scope)
                .await?;
            // Enforce consent binding to the exact previewed proposal so drift
            // between preview and `--apply` never signs unreviewed edits.
            if proposal.proposal_id != expected_proposal_id {
                return Err(WnError::App(AppError::StaleRelayRepairProposal));
            }
            let outcome = if proposal.mode == RelayRepairMode::Applicable {
                Some(
                    runtime
                        .apply_relay_repair(&account.label, proposal.clone())
                        .await?,
                )
            } else {
                None
            };
            return relay_repair_output(&account, proposal, outcome);
        }
        RelaysCommand::Add { url, relay_type } => (url, relay_type, true),
        RelaysCommand::Remove { url, relay_type } => (url, relay_type, false),
    };
    ensure_signing_ready(runtime, &account).await?;
    // A replaceable event replaces the entire list. Hold the account's edit
    // lock until publication and the local directory update both finish.
    let _edit = match edits {
        Some(edits) => Some(edits.lock(&account.account_id_hex).await),
        None => None,
    };
    update_relay_list(app, runtime, account, relay, relay_type, url, add).await
}

/// Upper bound for waiting on one bounded NIP-11 warming pass during
/// `wn relays health --check` so one-shot invocations persist fetched
/// capabilities before shutting down the worker without hanging indefinitely.
const ONE_SHOT_NIP11_WARM_TIMEOUT: Duration = Duration::from_secs(15);

async fn check_relay_health_one_shot(
    account_home: &AccountHome,
    app: &MarmotApp,
    runtime: &MarmotAppRuntime,
    account_flag: Option<String>,
) -> Result<CommandOutput, WnError> {
    let account = resolve_account(account_home, account_flag)?;
    ensure_signing_ready(runtime, &account).await?;
    runtime.reconcile_accounts().await?;
    match runtime.check_account_relays(&account.label).await {
        Ok(_) => {}
        // A fresh one-shot runtime's own worker may have just started its
        // initial inbox check; wait for that same check to settle instead of
        // failing against our own startup.
        Err(AppError::RelayCheckRunning) => {
            let _ = wait_for_one_shot_relay_check(runtime, &account.label).await?;
        }
        Err(err) => return Err(err.into()),
    }
    // Wait for one bounded NIP-11 warming pass (joining any in-flight worker
    // fetch via RelayCapsCache's single-flight lock) before reading the final
    // snapshot and tearing down the one-shot worker.
    if let Ok(result) = tokio::time::timeout(
        ONE_SHOT_NIP11_WARM_TIMEOUT,
        app.warm_account_relay_caps(&account.label),
    )
    .await
    {
        result?;
    }
    let health = runtime.account_relay_health(&account.label).await?;
    relay_health_output(&account, health)
}

async fn wait_for_one_shot_relay_check(
    runtime: &MarmotAppRuntime,
    account_label: &str,
) -> Result<AccountRelayHealth, WnError> {
    const MAX_ATTEMPTS: usize = 600;
    const POLL_DELAY: Duration = Duration::from_millis(50);

    for attempt in 0..MAX_ATTEMPTS {
        let health = runtime.account_relay_health(account_label).await?;
        if !health.rows.iter().any(|row| row.checking) {
            return Ok(health);
        }
        if attempt + 1 < MAX_ATTEMPTS {
            tokio::time::sleep(POLL_DELAY).await;
        }
    }
    Err(WnError::App(AppError::RelayCheckRunning))
}

async fn update_relay_list(
    app: &MarmotApp,
    runtime: &MarmotAppRuntime,
    account: marmot_account::AccountSummary,
    relay: Option<String>,
    relay_type: String,
    url: String,
    add: bool,
) -> Result<CommandOutput, WnError> {
    let relay_type = normalize_relay_type(&relay_type)?;
    let url = validate_relay_url(&url)?;
    let explicit_bootstrap = relay.map(validate_relay_url).transpose()?;
    let cached_status = app.account_relay_list_status(&account.label)?;
    let source_relays = if let Some(relay) = explicit_bootstrap {
        vec![TransportEndpoint(relay)]
    } else if !cached_status.bootstrap_relays.is_empty() {
        relay_endpoints(cached_status.bootstrap_relays)?
    } else {
        relay_endpoints(relays_for_type(&cached_status, None)?)?
    };
    let Some(bootstrap) = source_relays.first().cloned() else {
        return Err(replaceable_list_inconclusive(
            &format!("relays:{relay_type}"),
            &account.account_id_hex,
            &source_relays,
        ));
    };
    let status = app
        .directory()
        .fetch_current_account_relay_list_status_for_account_id(
            &account.account_id_hex,
            source_relays.clone(),
            Some(&relay_type),
        )
        .await?
        .ok_or_else(|| {
            replaceable_list_inconclusive(
                &format!("relays:{relay_type}"),
                &account.account_id_hex,
                &source_relays,
            )
        })?;
    // A live list is still required. If its relay is behind, edit the newer
    // cached version rather than undoing a publication we already confirmed.
    let (observed, cached) = if relay_type == "nip65" {
        (status.nip65, cached_status.nip65)
    } else {
        (status.inbox, cached_status.inbox)
    };
    let current = if cached.created_at > observed.created_at {
        cached
    } else {
        observed
    };
    let bootstrap_relays = vec![bootstrap];
    let status = if relay_type == "nip65" {
        let (mut read_relays, mut write_relays) = nip65_relay_roles(current);
        update_relay_values(&mut read_relays, &url, add);
        update_relay_values(&mut write_relays, &url, add);
        runtime
            .publish_account_nip65_relay_set(
                &account.label,
                relay_endpoints(read_relays)?,
                relay_endpoints(write_relays)?,
                bootstrap_relays,
            )
            .await?
    } else {
        let mut relays = current.relays;
        update_relay_values(&mut relays, &url, add);
        runtime
            .publish_account_relay_list_kind(
                &account.label,
                &relay_type,
                relay_endpoints(relays)?,
                bootstrap_relays,
            )
            .await?
    };
    let relays = relays_for_type(&status, Some(&relay_type))?;
    Ok(CommandOutput {
        plain: relay_list_plain(&relays),
        json: json!({
            "account_id": account.account_id_hex,
            "npub": npub_for_account_id(&account.account_id_hex)?,
            "relay_type": relay_type,
            "relays": relays,
            "relay_lists": relay_lists_json(status),
        }),
    })
}

fn nip65_relay_roles(state: AccountRelayListState) -> (Vec<String>, Vec<String>) {
    if state.read_relays.is_empty() && state.write_relays.is_empty() {
        return (state.relays.clone(), state.relays);
    }
    (state.read_relays, state.write_relays)
}

fn update_relay_values(relays: &mut Vec<String>, url: &str, add: bool) {
    if add {
        if !relays.iter().any(|relay| relay == url) {
            relays.push(url.to_owned());
        }
    } else {
        relays.retain(|relay| relay != url);
    }
    relays.sort();
    relays.dedup();
}

fn relay_list_plain(relays: &[String]) -> String {
    if relays.is_empty() {
        return "no relays".to_owned();
    }
    relays
        .iter()
        .map(|relay| terminal_safe_text(relay))
        .collect::<Vec<_>>()
        .join("\n")
}

fn relays_for_type(
    status: &AccountRelayListStatus,
    relay_type: Option<&str>,
) -> Result<Vec<String>, WnError> {
    match relay_type.map(normalize_relay_type).transpose()?.as_deref() {
        Some("nip65") => Ok(status.nip65.relays.clone()),
        Some("inbox") => Ok(status.inbox.relays.clone()),
        None => {
            let mut relays = status.default_relays.clone();
            relays.extend(status.inbox.relays.clone());
            relays.sort();
            relays.dedup();
            Ok(relays)
        }
        Some(_) => unreachable!("normalize_relay_type constrains values"),
    }
}

fn normalize_relay_type(value: &str) -> Result<String, WnError> {
    match value {
        "nip65" => Ok("nip65".to_owned()),
        "inbox" => Ok("inbox".to_owned()),
        _ => Err(WnError::InvalidRelayType(value.to_owned())),
    }
}

fn relay_health_output(
    account: &marmot_account::AccountSummary,
    health: AccountRelayHealth,
) -> Result<CommandOutput, WnError> {
    let plain = relay_health_plain(&health);
    let json = relay_health_json(account, &health)?;
    Ok(CommandOutput { plain, json })
}

fn relay_health_json(
    account: &marmot_account::AccountSummary,
    health: &AccountRelayHealth,
) -> Result<Value, WnError> {
    Ok(json!({
        "account_id": account.account_id_hex,
        "npub": npub_for_account_id(&account.account_id_hex)?,
        "inbox_list": relay_list_presence_str(health.inbox_list),
        "falls_back_to_defaults": health.falls_back_to_defaults,
        "highest_severity": health.highest_severity.map(relay_warning_severity_str),
        "active_highest_severity": health.active_highest_severity.map(relay_warning_severity_str),
        "rows": health.rows.iter().map(relay_health_row_json).collect::<Vec<_>>(),
        "warnings": health.warnings.iter().map(relay_health_warning_json).collect::<Vec<_>>(),
    }))
}

fn relay_health_row_json(row: &RelayHealthRow) -> Value {
    json!({
        "url": row.url,
        "roles": row.roles.iter().copied().map(relay_role_str).collect::<Vec<_>>(),
        "state": relay_health_state_str(row.state),
        "fault": row.fault.map(relay_health_fault_str),
        "liveness": relay_liveness_str(row.liveness),
        "checked_at_unix": row.checked_at_unix,
        "checking": row.checking,
        "last_healthy_unix": row.last_healthy_unix,
        "unhealthy_since_unix": row.unhealthy_since_unix,
        "consecutive_failures": row.consecutive_failures,
        "capabilities": relay_capabilities_json(&row.capabilities),
    })
}

fn relay_capabilities_json(capabilities: &RelayCapabilitiesSummary) -> Value {
    json!({
        "nip11_status": relay_nip11_status_str(capabilities.nip11_status),
        "effective_max_event_bytes": capabilities.effective_max_event_bytes,
        "max_content_length": capabilities.max_content_length,
        "min_pow_difficulty": capabilities.min_pow_difficulty,
        "auth_required": capabilities.auth_required,
        "payment_required": capabilities.payment_required,
        "restricted_writes": capabilities.restricted_writes,
        "supports_negentropy": capabilities.supports_negentropy,
        "name": capabilities.name,
        "software": capabilities.software,
        "version": capabilities.version,
    })
}

fn relay_health_warning_json(warning: &AccountRelayWarning) -> Value {
    json!({
        "kind": relay_warning_kind_str(warning.kind),
        "severity": relay_warning_severity_str(warning.severity),
        "relays": warning.relays,
        "actions": warning
            .actions
            .iter()
            .copied()
            .map(relay_repair_action_str)
            .collect::<Vec<_>>(),
        "observed_value": warning.observed_value,
        "recommended_value": warning.recommended_value,
        "dismissed": warning.dismissed,
        "affected_relays_fingerprint": warning.affected_relays_fingerprint,
        "dismissed_until_unix": warning.dismissed_until_unix,
    })
}

fn relay_health_plain(health: &AccountRelayHealth) -> String {
    let mut lines = vec![format!(
        "relay health: inbox_list={} severity={} falls_back_to_defaults={}",
        relay_list_presence_str(health.inbox_list),
        health
            .active_highest_severity
            .map_or("none", relay_warning_severity_str),
        health.falls_back_to_defaults,
    )];
    if health.rows.is_empty() {
        lines.push("relays: none".to_owned());
    } else {
        lines.push("relays:".to_owned());
        for row in &health.rows {
            lines.push(relay_health_row_plain(row));
        }
    }
    if health.warnings.is_empty() {
        lines.push("warnings: none".to_owned());
    } else {
        lines.push("warnings:".to_owned());
        for warning in &health.warnings {
            lines.push(relay_health_warning_plain(warning));
        }
    }
    lines.join("\n")
}

fn relay_health_row_plain(row: &RelayHealthRow) -> String {
    let roles = row
        .roles
        .iter()
        .copied()
        .map(relay_role_str)
        .collect::<Vec<_>>()
        .join(", ");
    let mut details = Vec::new();
    if let Some(fault) = row.fault {
        details.push(format!("fault={}", relay_health_fault_str(fault)));
    }
    details.push(format!("liveness={}", relay_liveness_str(row.liveness)));
    if let Some(checked_at_unix) = row.checked_at_unix {
        details.push(format!("checked_at={checked_at_unix}"));
    }
    if row.checking {
        details.push("checking".to_owned());
    }
    append_capability_pills(&row.capabilities, &mut details);
    format!(
        "  {} [{}] {} ({})",
        terminal_safe_text(&row.url),
        roles,
        relay_health_state_plain(row.state),
        details.join(", "),
    )
}

fn format_bytes_pill(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    if bytes >= MIB && bytes.is_multiple_of(MIB) {
        format!("{}MiB", bytes / MIB)
    } else if bytes >= KIB && bytes.is_multiple_of(KIB) {
        format!("{}KiB", bytes / KIB)
    } else {
        format!("{bytes}B")
    }
}

fn append_capability_pills(caps: &RelayCapabilitiesSummary, details: &mut Vec<String>) {
    if caps.nip11_status != RelayNip11Status::Unknown {
        details.push(format!(
            "nip11={}",
            relay_nip11_status_str(caps.nip11_status)
        ));
    }
    if let Some(limit) = caps.effective_max_event_bytes {
        details.push(format!("max_event={}", format_bytes_pill(limit)));
    }
    if let Some(pow) = caps.min_pow_difficulty {
        details.push(format!("pow={pow}"));
    }
    let mut restrictions = Vec::new();
    if caps.auth_required {
        restrictions.push("auth");
    }
    if caps.payment_required {
        restrictions.push("payment");
    }
    if caps.restricted_writes {
        restrictions.push("writes");
    }
    if !restrictions.is_empty() {
        details.push(format!("restricts={}", restrictions.join("+")));
    }
    if caps.supports_negentropy {
        details.push("negentropy".to_owned());
    }
    if let Some(name) = caps.name.as_deref() {
        details.push(format!("name={}", terminal_safe_text(name)));
    }
    match (caps.software.as_deref(), caps.version.as_deref()) {
        (Some(software), Some(version)) => details.push(format!(
            "software={}/{}",
            terminal_safe_text(software),
            terminal_safe_text(version),
        )),
        (Some(software), None) => {
            details.push(format!("software={}", terminal_safe_text(software)))
        }
        (None, Some(version)) => details.push(format!("version={}", terminal_safe_text(version))),
        (None, None) => {}
    }
}

fn relay_health_warning_plain(warning: &AccountRelayWarning) -> String {
    let mut parts = vec![format!(
        "  [{}] {}",
        relay_warning_severity_str(warning.severity),
        relay_warning_kind_str(warning.kind),
    )];
    if !warning.relays.is_empty() {
        let relays = warning
            .relays
            .iter()
            .map(|relay| terminal_safe_text(relay))
            .collect::<Vec<_>>()
            .join(", ");
        parts.push(format!("relays={relays}"));
    }
    match warning.kind {
        RelayWarningKind::RelayEventLimitTooSmall => {
            if let (Some(observed), Some(recommended)) =
                (warning.observed_value, warning.recommended_value)
            {
                parts.push(format!(
                    "limit={}/recommended={}",
                    format_bytes_pill(observed),
                    format_bytes_pill(recommended),
                ));
            }
        }
        RelayWarningKind::RelayRequiresHighPow => {
            if let (Some(observed), Some(recommended)) =
                (warning.observed_value, warning.recommended_value)
            {
                parts.push(format!("pow={observed}/max={recommended}"));
            }
        }
        _ => {}
    }
    if !warning.actions.is_empty() {
        let actions = warning
            .actions
            .iter()
            .copied()
            .map(relay_repair_action_str)
            .collect::<Vec<_>>()
            .join(", ");
        parts.push(format!("actions={actions}"));
    }
    if warning.dismissed {
        match warning.dismissed_until_unix {
            Some(until) => parts.push(format!("(dismissed until {until})")),
            None => parts.push("(dismissed)".to_owned()),
        }
    }
    parts.join(" ")
}

fn relay_list_presence_str(presence: RelayListPresence) -> &'static str {
    match presence {
        RelayListPresence::Unknown => "unknown",
        RelayListPresence::Published => "published",
    }
}

fn relay_role_str(role: RelayRole) -> &'static str {
    match role {
        RelayRole::Inbox => "inbox",
        RelayRole::Write => "write",
        RelayRole::Read => "read",
    }
}

fn relay_health_state_str(state: RelayHealthState) -> &'static str {
    match state {
        RelayHealthState::Unchecked => "unchecked",
        RelayHealthState::Healthy => "healthy",
        RelayHealthState::Suspected => "suspected",
        RelayHealthState::Failing => "failing",
        RelayHealthState::NotAllowed => "not_allowed",
    }
}

fn relay_health_state_plain(state: RelayHealthState) -> &'static str {
    match state {
        RelayHealthState::Unchecked => "unchecked",
        RelayHealthState::Healthy => "healthy",
        RelayHealthState::Suspected => "could not verify",
        RelayHealthState::Failing => "failing",
        RelayHealthState::NotAllowed => "not allowed",
    }
}

fn relay_health_fault_str(fault: RelayHealthFault) -> &'static str {
    match fault {
        RelayHealthFault::Retired => "retired",
        RelayHealthFault::Invalid => "invalid",
        RelayHealthFault::Unsafe => "unsafe",
        RelayHealthFault::AuthenticationRequired => "authentication_required",
        RelayHealthFault::PaymentRequired => "payment_required",
        RelayHealthFault::Restricted => "restricted",
        RelayHealthFault::Unreachable => "unreachable",
        RelayHealthFault::TimedOut => "timed_out",
        RelayHealthFault::Unexplained => "unexplained",
    }
}

fn relay_liveness_str(liveness: RelayLivenessStatus) -> &'static str {
    match liveness {
        RelayLivenessStatus::Unknown => "unknown",
        RelayLivenessStatus::Connecting => "connecting",
        RelayLivenessStatus::Connected => "connected",
        RelayLivenessStatus::Offline => "offline",
    }
}

fn relay_nip11_status_str(status: RelayNip11Status) -> &'static str {
    match status {
        RelayNip11Status::Unknown => "unknown",
        RelayNip11Status::Available => "available",
        RelayNip11Status::Unavailable => "unavailable",
        RelayNip11Status::Malformed => "malformed",
    }
}

fn relay_warning_kind_str(kind: RelayWarningKind) -> &'static str {
    match kind {
        RelayWarningKind::InboxListEmpty => "inbox_list_empty",
        RelayWarningKind::NoAllowedInboxRelay => "no_allowed_inbox_relay",
        RelayWarningKind::InboxRelaysNotAllowed => "inbox_relays_not_allowed",
        RelayWarningKind::SingleInboxRelay => "single_inbox_relay",
        RelayWarningKind::InboxRelayFailing => "inbox_relay_failing",
        RelayWarningKind::TooManyInboxRelays => "too_many_inbox_relays",
        RelayWarningKind::TooManyRelays => "too_many_relays",
        RelayWarningKind::InboxRelayUnreachable => "inbox_relay_unreachable",
        RelayWarningKind::AllInboxRelaysUnreachable => "all_inbox_relays_unreachable",
        RelayWarningKind::Nip65RelayUnreachable => "nip65_relay_unreachable",
        RelayWarningKind::Nip65RelaysNotAllowed => "nip65_relays_not_allowed",
        RelayWarningKind::RelayEventLimitTooSmall => "relay_event_limit_too_small",
        RelayWarningKind::InboxRelayRestrictsSenders => "inbox_relay_restricts_senders",
        RelayWarningKind::RelayRequiresHighPow => "relay_requires_high_pow",
    }
}

fn relay_warning_severity_str(severity: RelayWarningSeverity) -> &'static str {
    match severity {
        RelayWarningSeverity::Notice => "notice",
        RelayWarningSeverity::Warning => "warning",
        RelayWarningSeverity::Critical => "critical",
    }
}

fn relay_repair_action_str(action: RelayRepairAction) -> &'static str {
    match action {
        RelayRepairAction::AddInboxRelay => "add_inbox_relay",
        RelayRepairAction::RemoveInboxRelay => "remove_inbox_relay",
        RelayRepairAction::RemoveNip65Relay => "remove_nip65_relay",
        RelayRepairAction::TrimInboxRelays => "trim_inbox_relays",
        RelayRepairAction::TrimRelays => "trim_relays",
    }
}

fn relay_repair_scope_from_arg(scope: RelayRepairScopeArg) -> RelayRepairScope {
    match scope {
        RelayRepairScopeArg::All => RelayRepairScope::All,
        RelayRepairScopeArg::Inbox => RelayRepairScope::InboxOnly,
        RelayRepairScopeArg::Nip65 => RelayRepairScope::Nip65Only,
    }
}

fn relay_repair_scope_str(scope: RelayRepairScope) -> &'static str {
    match scope {
        RelayRepairScope::All => "all",
        RelayRepairScope::InboxOnly => "inbox_only",
        RelayRepairScope::Nip65Only => "nip65_only",
    }
}

fn relay_repair_mode_str(mode: RelayRepairMode) -> &'static str {
    match mode {
        RelayRepairMode::Applicable => "applicable",
        RelayRepairMode::NoChanges => "no_changes",
        RelayRepairMode::ManualReview => "manual_review",
    }
}

fn relay_repair_disposition_str(disposition: RelayRepairTagDisposition) -> &'static str {
    match disposition {
        RelayRepairTagDisposition::Retained => "retained",
        RelayRepairTagDisposition::Added => "added",
        RelayRepairTagDisposition::Removed => "removed",
    }
}

fn relay_repair_reason_str(reason: RelayRepairReason) -> &'static str {
    match reason {
        RelayRepairReason::Retired => "retired",
        RelayRepairReason::Invalid => "invalid",
        RelayRepairReason::Unsafe => "unsafe",
        RelayRepairReason::Failing => "failing",
        RelayRepairReason::PersistentlyUnreachable => "persistently_unreachable",
        RelayRepairReason::EventLimitTooSmall => "event_limit_too_small",
        RelayRepairReason::RestrictsSenders => "restricts_senders",
        RelayRepairReason::RequiresHighPow => "requires_high_pow",
        RelayRepairReason::ExcessCount => "excess_count",
        RelayRepairReason::RestoresMinimumRedundancy => "restores_minimum_redundancy",
    }
}

fn relay_repair_output(
    account: &marmot_account::AccountSummary,
    proposal: RelayRepairProposal,
    outcome: Option<RelayRepairApplyOutcome>,
) -> Result<CommandOutput, WnError> {
    let plain = relay_repair_plain(&proposal, outcome.as_ref());
    let json = relay_repair_json(account, &proposal, outcome.as_ref())?;
    Ok(CommandOutput { plain, json })
}

fn relay_repair_json(
    account: &marmot_account::AccountSummary,
    proposal: &RelayRepairProposal,
    outcome: Option<&RelayRepairApplyOutcome>,
) -> Result<Value, WnError> {
    let outcome_json = match outcome {
        Some(outcome) => Some(json!({
            "inbox_published": outcome.inbox_published,
            "nip65_published": outcome.nip65_published,
            "inbox_event_id": outcome.inbox_event_id,
            "nip65_event_id": outcome.nip65_event_id,
            "inbox_error": outcome.inbox_error,
            "nip65_error": outcome.nip65_error,
            "health": relay_health_json(account, &outcome.health)?,
        })),
        None => None,
    };
    Ok(json!({
        "account_id": account.account_id_hex,
        "npub": npub_for_account_id(&account.account_id_hex)?,
        "applied": outcome.is_some(),
        "proposal": relay_repair_proposal_json(proposal),
        "outcome": outcome_json,
    }))
}

fn relay_repair_proposal_json(proposal: &RelayRepairProposal) -> Value {
    json!({
        "proposal_id": proposal.proposal_id,
        "scope": relay_repair_scope_str(proposal.scope),
        "mode": relay_repair_mode_str(proposal.mode),
        "base_inbox_event_id": proposal.base_inbox_event_id,
        "base_nip65_event_id": proposal.base_nip65_event_id,
        "base_inbox_created_at": proposal.base_inbox_created_at,
        "base_nip65_created_at": proposal.base_nip65_created_at,
        "inbox_changes": proposal
            .inbox_changes
            .iter()
            .map(relay_repair_tag_change_json)
            .collect::<Vec<_>>(),
        "nip65_changes": proposal
            .nip65_changes
            .iter()
            .map(relay_repair_tag_change_json)
            .collect::<Vec<_>>(),
        "adding": proposal
            .adding
            .iter()
            .map(relay_repair_entry_json)
            .collect::<Vec<_>>(),
        "removing": proposal
            .removing
            .iter()
            .map(relay_repair_entry_json)
            .collect::<Vec<_>>(),
        "retaining": proposal
            .retaining
            .iter()
            .map(relay_repair_entry_json)
            .collect::<Vec<_>>(),
    })
}

fn relay_repair_tag_change_json(change: &RelayRepairTagChange) -> Value {
    json!({
        "disposition": relay_repair_disposition_str(change.disposition),
        "raw_fields": change.raw_fields,
        "url": change.url,
        "roles": change
            .roles
            .iter()
            .copied()
            .map(relay_role_str)
            .collect::<Vec<_>>(),
        "reason": change.reason.map(relay_repair_reason_str),
    })
}

fn relay_repair_entry_json(entry: &RelayRepairEntry) -> Value {
    json!({
        "url": entry.url,
        "roles": entry
            .roles
            .iter()
            .copied()
            .map(relay_role_str)
            .collect::<Vec<_>>(),
        "reason": entry.reason.map(relay_repair_reason_str),
    })
}

fn relay_repair_plain(
    proposal: &RelayRepairProposal,
    outcome: Option<&RelayRepairApplyOutcome>,
) -> String {
    let status_note = match (proposal.mode, outcome.is_some()) {
        (RelayRepairMode::Applicable, true) => "applied",
        (RelayRepairMode::Applicable, false) => {
            "preview; pass --apply --proposal-id <id> to sign and publish"
        }
        (RelayRepairMode::NoChanges, _) => "no changes needed",
        (RelayRepairMode::ManualReview, _) => "manual review required; not applied",
    };
    let mut lines = vec![format!(
        "relay repair: scope={} mode={} proposal_id={} ({status_note})",
        relay_repair_scope_str(proposal.scope),
        relay_repair_mode_str(proposal.mode),
        terminal_safe_text(&proposal.proposal_id),
    )];
    if !proposal.adding.is_empty() {
        lines.push("adding:".to_owned());
        for entry in &proposal.adding {
            lines.push(relay_repair_entry_plain('+', entry));
        }
    }
    if !proposal.removing.is_empty() {
        lines.push("removing:".to_owned());
        for entry in &proposal.removing {
            lines.push(relay_repair_entry_plain('-', entry));
        }
    }
    if !proposal.retaining.is_empty() {
        lines.push("retaining:".to_owned());
        for entry in &proposal.retaining {
            lines.push(relay_repair_entry_plain('=', entry));
        }
    }
    if !proposal.inbox_changes.is_empty() {
        lines.push("inbox changes (kind 10050):".to_owned());
        for change in &proposal.inbox_changes {
            lines.push(relay_repair_tag_change_plain(change));
        }
    }
    if !proposal.nip65_changes.is_empty() {
        lines.push("nip65 changes (kind 10002):".to_owned());
        for change in &proposal.nip65_changes {
            lines.push(relay_repair_tag_change_plain(change));
        }
    }
    if let Some(outcome) = outcome {
        let mut publish_parts = Vec::new();
        publish_parts.push(format!("inbox_published={}", outcome.inbox_published));
        publish_parts.push(format!("nip65_published={}", outcome.nip65_published));
        if let Some(err) = outcome.inbox_error.as_deref() {
            publish_parts.push(format!("inbox_error={}", terminal_safe_text(err)));
        }
        if let Some(err) = outcome.nip65_error.as_deref() {
            publish_parts.push(format!("nip65_error={}", terminal_safe_text(err)));
        }
        lines.push(format!("publish: {}", publish_parts.join(" ")));
        lines.push(relay_health_plain(&outcome.health));
    }
    lines.join("\n")
}

fn relay_repair_entry_plain(symbol: char, entry: &RelayRepairEntry) -> String {
    let roles = entry
        .roles
        .iter()
        .copied()
        .map(relay_role_str)
        .collect::<Vec<_>>()
        .join(", ");
    match entry.reason {
        Some(reason) => format!(
            "  {symbol} {} [{roles}] ({})",
            terminal_safe_text(&entry.url),
            relay_repair_reason_str(reason),
        ),
        None => format!("  {symbol} {} [{roles}]", terminal_safe_text(&entry.url)),
    }
}

fn relay_repair_tag_change_plain(change: &RelayRepairTagChange) -> String {
    let symbol = match change.disposition {
        RelayRepairTagDisposition::Retained => '=',
        RelayRepairTagDisposition::Added => '+',
        RelayRepairTagDisposition::Removed => '-',
    };
    let rendered_tag = change
        .raw_fields
        .iter()
        .map(|part| format!("{:?}", terminal_safe_text(part)))
        .collect::<Vec<_>>()
        .join(", ");
    match change.reason {
        Some(reason) => format!(
            "  {symbol} [{rendered_tag}] ({})",
            relay_repair_reason_str(reason)
        ),
        None => format!("  {symbol} [{rendered_tag}]"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nip65_update_preserves_unmodified_directional_relays() {
        let state = AccountRelayListState {
            relays: vec!["wss://both.example".into(), "wss://write.example".into()],
            read_relays: vec!["wss://both.example".into(), "wss://read.example".into()],
            write_relays: vec!["wss://both.example".into(), "wss://write.example".into()],
            ..AccountRelayListState::empty_for_kind(10_002)
        };

        let (mut read_relays, mut write_relays) = nip65_relay_roles(state);
        update_relay_values(&mut read_relays, "wss://new.example", true);
        update_relay_values(&mut write_relays, "wss://new.example", true);

        assert_eq!(
            read_relays,
            vec![
                "wss://both.example",
                "wss://new.example",
                "wss://read.example",
            ]
        );
        assert_eq!(
            write_relays,
            vec![
                "wss://both.example",
                "wss://new.example",
                "wss://write.example",
            ]
        );
    }

    #[test]
    fn relay_list_plain_sanitizes_endpoints_and_keeps_row_separators() {
        assert_eq!(relay_list_plain(&[]), "no relays");
        assert_eq!(
            relay_list_plain(&[
                "wss://relay.example\u{1b}]8;;https://evil.example\u{7}".to_owned(),
                "wss://other.example".to_owned()
            ]),
            "wss://relay.example]8;;https://evil.example\nwss://other.example"
        );
    }

    #[test]
    fn relay_health_output_renders_all_fields_json_and_sanitizes_human_text() {
        let keys = nostr::prelude::Keys::generate();
        let account = marmot_account::AccountSummary {
            label: "alice".to_owned(),
            account_id_hex: keys.public_key().to_hex(),
            local_signing: true,
            external_signing: false,
            signed_out: false,
            unlinked: false,
        };
        let hostile_url = "wss://retired.example\u{1b}]8;;https://evil.example\u{7}".to_owned();
        let hostile_name = "Relay\u{1b}[31mName\u{7}".to_owned();
        let hostile_software = "strfry\u{1b}]8;;https://evil.example\u{7}".to_owned();
        let health = AccountRelayHealth {
            inbox_list: RelayListPresence::Published,
            falls_back_to_defaults: false,
            highest_severity: Some(RelayWarningSeverity::Warning),
            active_highest_severity: Some(RelayWarningSeverity::Warning),
            rows: vec![
                RelayHealthRow {
                    url: "wss://a.example".to_owned(),
                    roles: vec![RelayRole::Inbox, RelayRole::Write, RelayRole::Read],
                    state: RelayHealthState::Healthy,
                    fault: None,
                    liveness: RelayLivenessStatus::Connected,
                    checked_at_unix: Some(1_700_000_000),
                    checking: false,
                    last_healthy_unix: Some(1_700_000_000),
                    unhealthy_since_unix: None,
                    consecutive_failures: 0,
                    capabilities: RelayCapabilitiesSummary {
                        nip11_status: RelayNip11Status::Available,
                        effective_max_event_bytes: Some(65_536),
                        max_content_length: Some(65_536),
                        min_pow_difficulty: Some(24),
                        auth_required: true,
                        payment_required: false,
                        restricted_writes: true,
                        supports_negentropy: true,
                        name: Some(hostile_name.clone()),
                        software: Some(hostile_software.clone()),
                        version: Some("1.0".to_owned()),
                    },
                },
                RelayHealthRow {
                    url: "wss://b.example".to_owned(),
                    roles: vec![RelayRole::Inbox],
                    state: RelayHealthState::Suspected,
                    fault: Some(RelayHealthFault::Unreachable),
                    liveness: RelayLivenessStatus::Offline,
                    checked_at_unix: Some(1_700_000_005),
                    checking: true,
                    last_healthy_unix: None,
                    unhealthy_since_unix: Some(1_700_000_005),
                    consecutive_failures: 1,
                    capabilities: RelayCapabilitiesSummary::default(),
                },
                RelayHealthRow {
                    url: "wss://c.example".to_owned(),
                    roles: vec![RelayRole::Inbox],
                    state: RelayHealthState::Failing,
                    fault: Some(RelayHealthFault::AuthenticationRequired),
                    liveness: RelayLivenessStatus::Connecting,
                    checked_at_unix: Some(1_700_000_010),
                    checking: false,
                    last_healthy_unix: None,
                    unhealthy_since_unix: Some(1_700_000_010),
                    consecutive_failures: 1,
                    capabilities: RelayCapabilitiesSummary::default(),
                },
                RelayHealthRow {
                    url: hostile_url.clone(),
                    roles: vec![RelayRole::Inbox],
                    state: RelayHealthState::NotAllowed,
                    fault: Some(RelayHealthFault::Retired),
                    liveness: RelayLivenessStatus::Unknown,
                    checked_at_unix: None,
                    checking: false,
                    last_healthy_unix: None,
                    unhealthy_since_unix: None,
                    consecutive_failures: 0,
                    capabilities: RelayCapabilitiesSummary::default(),
                },
            ],
            warnings: vec![
                AccountRelayWarning {
                    kind: RelayWarningKind::InboxRelaysNotAllowed,
                    severity: RelayWarningSeverity::Warning,
                    relays: vec![hostile_url.clone()],
                    actions: vec![RelayRepairAction::RemoveInboxRelay],
                    observed_value: None,
                    recommended_value: None,
                    dismissed: true,
                    affected_relays_fingerprint: "fp-not-allowed".into(),
                    dismissed_until_unix: Some(1_701_209_600),
                },
                AccountRelayWarning {
                    kind: RelayWarningKind::InboxRelayFailing,
                    severity: RelayWarningSeverity::Warning,
                    relays: vec!["wss://c.example".to_owned()],
                    actions: vec![RelayRepairAction::RemoveInboxRelay],
                    observed_value: None,
                    recommended_value: None,
                    dismissed: true,
                    affected_relays_fingerprint: "fp-failing".into(),
                    dismissed_until_unix: Some(1_701_209_700),
                },
                AccountRelayWarning {
                    kind: RelayWarningKind::InboxRelayRestrictsSenders,
                    severity: RelayWarningSeverity::Warning,
                    relays: vec!["wss://a.example".to_owned()],
                    actions: vec![RelayRepairAction::RemoveInboxRelay],
                    observed_value: None,
                    recommended_value: None,
                    dismissed: false,
                    affected_relays_fingerprint: "fp-restricts".into(),
                    dismissed_until_unix: None,
                },
                AccountRelayWarning {
                    kind: RelayWarningKind::RelayEventLimitTooSmall,
                    severity: RelayWarningSeverity::Warning,
                    relays: vec!["wss://a.example".to_owned()],
                    actions: vec![
                        RelayRepairAction::RemoveInboxRelay,
                        RelayRepairAction::RemoveNip65Relay,
                    ],
                    observed_value: Some(65_536),
                    recommended_value: Some(131_072),
                    dismissed: false,
                    affected_relays_fingerprint: "fp-small".into(),
                    dismissed_until_unix: None,
                },
                AccountRelayWarning {
                    kind: RelayWarningKind::RelayRequiresHighPow,
                    severity: RelayWarningSeverity::Warning,
                    relays: vec!["wss://a.example".to_owned()],
                    actions: vec![
                        RelayRepairAction::RemoveInboxRelay,
                        RelayRepairAction::RemoveNip65Relay,
                    ],
                    observed_value: Some(24),
                    recommended_value: Some(22),
                    dismissed: false,
                    affected_relays_fingerprint: "fp-pow".into(),
                    dismissed_until_unix: None,
                },
                AccountRelayWarning {
                    kind: RelayWarningKind::SingleInboxRelay,
                    severity: RelayWarningSeverity::Notice,
                    relays: vec!["wss://a.example".to_owned()],
                    actions: vec![RelayRepairAction::AddInboxRelay],
                    observed_value: Some(1),
                    recommended_value: Some(2),
                    dismissed: false,
                    affected_relays_fingerprint: "fp-single".into(),
                    dismissed_until_unix: None,
                },
            ],
        };

        let output = relay_health_output(&account, health).expect("relay health output");
        assert_eq!(output.json["account_id"], account.account_id_hex);
        assert_eq!(output.json["inbox_list"], "published");
        assert_eq!(output.json["falls_back_to_defaults"], false);
        assert_eq!(output.json["highest_severity"], "warning");
        assert_eq!(output.json["active_highest_severity"], "warning");
        let unknown_caps = json!({
            "nip11_status": "unknown",
            "effective_max_event_bytes": null,
            "max_content_length": null,
            "min_pow_difficulty": null,
            "auth_required": false,
            "payment_required": false,
            "restricted_writes": false,
            "supports_negentropy": false,
            "name": null,
            "software": null,
            "version": null,
        });
        assert_eq!(
            output.json["rows"],
            json!([
                {
                    "url": "wss://a.example",
                    "roles": ["inbox", "write", "read"],
                    "state": "healthy",
                    "fault": null,
                    "liveness": "connected",
                    "checked_at_unix": 1_700_000_000_u64,
                    "checking": false,
                    "last_healthy_unix": 1_700_000_000_u64,
                    "unhealthy_since_unix": null,
                    "consecutive_failures": 0_u32,
                    "capabilities": {
                        "nip11_status": "available",
                        "effective_max_event_bytes": 65_536_u64,
                        "max_content_length": 65_536_u64,
                        "min_pow_difficulty": 24_u8,
                        "auth_required": true,
                        "payment_required": false,
                        "restricted_writes": true,
                        "supports_negentropy": true,
                        "name": hostile_name,
                        "software": hostile_software,
                        "version": "1.0",
                    },
                },
                {
                    "url": "wss://b.example",
                    "roles": ["inbox"],
                    "state": "suspected",
                    "fault": "unreachable",
                    "liveness": "offline",
                    "checked_at_unix": 1_700_000_005_u64,
                    "checking": true,
                    "last_healthy_unix": null,
                    "unhealthy_since_unix": 1_700_000_005_u64,
                    "consecutive_failures": 1_u32,
                    "capabilities": unknown_caps,
                },
                {
                    "url": "wss://c.example",
                    "roles": ["inbox"],
                    "state": "failing",
                    "fault": "authentication_required",
                    "liveness": "connecting",
                    "checked_at_unix": 1_700_000_010_u64,
                    "checking": false,
                    "last_healthy_unix": null,
                    "unhealthy_since_unix": 1_700_000_010_u64,
                    "consecutive_failures": 1_u32,
                    "capabilities": unknown_caps,
                },
                {
                    "url": hostile_url,
                    "roles": ["inbox"],
                    "state": "not_allowed",
                    "fault": "retired",
                    "liveness": "unknown",
                    "checked_at_unix": null,
                    "checking": false,
                    "last_healthy_unix": null,
                    "unhealthy_since_unix": null,
                    "consecutive_failures": 0_u32,
                    "capabilities": unknown_caps,
                },
            ])
        );
        assert_eq!(
            output.json["warnings"],
            json!([
                {
                    "kind": "inbox_relays_not_allowed",
                    "severity": "warning",
                    "relays": [hostile_url],
                    "actions": ["remove_inbox_relay"],
                    "observed_value": null,
                    "recommended_value": null,
                    "dismissed": true,
                    "affected_relays_fingerprint": "fp-not-allowed",
                    "dismissed_until_unix": 1_701_209_600_u64,
                },
                {
                    "kind": "inbox_relay_failing",
                    "severity": "warning",
                    "relays": ["wss://c.example"],
                    "actions": ["remove_inbox_relay"],
                    "observed_value": null,
                    "recommended_value": null,
                    "dismissed": true,
                    "affected_relays_fingerprint": "fp-failing",
                    "dismissed_until_unix": 1_701_209_700_u64,
                },
                {
                    "kind": "inbox_relay_restricts_senders",
                    "severity": "warning",
                    "relays": ["wss://a.example"],
                    "actions": ["remove_inbox_relay"],
                    "observed_value": null,
                    "recommended_value": null,
                    "dismissed": false,
                    "affected_relays_fingerprint": "fp-restricts",
                    "dismissed_until_unix": null,
                },
                {
                    "kind": "relay_event_limit_too_small",
                    "severity": "warning",
                    "relays": ["wss://a.example"],
                    "actions": ["remove_inbox_relay", "remove_nip65_relay"],
                    "observed_value": 65_536_u64,
                    "recommended_value": 131_072_u64,
                    "dismissed": false,
                    "affected_relays_fingerprint": "fp-small",
                    "dismissed_until_unix": null,
                },
                {
                    "kind": "relay_requires_high_pow",
                    "severity": "warning",
                    "relays": ["wss://a.example"],
                    "actions": ["remove_inbox_relay", "remove_nip65_relay"],
                    "observed_value": 24_u64,
                    "recommended_value": 22_u64,
                    "dismissed": false,
                    "affected_relays_fingerprint": "fp-pow",
                    "dismissed_until_unix": null,
                },
                {
                    "kind": "single_inbox_relay",
                    "severity": "notice",
                    "relays": ["wss://a.example"],
                    "actions": ["add_inbox_relay"],
                    "observed_value": 1_u64,
                    "recommended_value": 2_u64,
                    "dismissed": false,
                    "affected_relays_fingerprint": "fp-single",
                    "dismissed_until_unix": null,
                },
            ])
        );

        assert!(!output.plain.contains('\u{1b}'), "{}", output.plain);
        assert!(!output.plain.contains('\u{7}'), "{}", output.plain);
        assert_eq!(
            output.plain,
            [
                "relay health: inbox_list=published severity=warning falls_back_to_defaults=false",
                "relays:",
                "  wss://a.example [inbox, write, read] healthy (liveness=connected, checked_at=1700000000, nip11=available, max_event=64KiB, pow=24, restricts=auth+writes, negentropy, name=Relay[31mName, software=strfry]8;;https://evil.example/1.0)",
                "  wss://b.example [inbox] could not verify (fault=unreachable, liveness=offline, checked_at=1700000005, checking)",
                "  wss://c.example [inbox] failing (fault=authentication_required, liveness=connecting, checked_at=1700000010)",
                "  wss://retired.example]8;;https://evil.example [inbox] not allowed (fault=retired, liveness=unknown)",
                "warnings:",
                "  [warning] inbox_relays_not_allowed relays=wss://retired.example]8;;https://evil.example actions=remove_inbox_relay (dismissed until 1701209600)",
                "  [warning] inbox_relay_failing relays=wss://c.example actions=remove_inbox_relay (dismissed until 1701209700)",
                "  [warning] inbox_relay_restricts_senders relays=wss://a.example actions=remove_inbox_relay",
                "  [warning] relay_event_limit_too_small relays=wss://a.example limit=64KiB/recommended=128KiB actions=remove_inbox_relay, remove_nip65_relay",
                "  [warning] relay_requires_high_pow relays=wss://a.example pow=24/max=22 actions=remove_inbox_relay, remove_nip65_relay",
                "  [notice] single_inbox_relay relays=wss://a.example actions=add_inbox_relay",
            ]
            .join("\n")
        );
    }

    #[test]
    fn relay_health_plain_renders_empty_rows_and_warnings() {
        let empty = AccountRelayHealth {
            inbox_list: RelayListPresence::Unknown,
            falls_back_to_defaults: true,
            highest_severity: None,
            active_highest_severity: None,
            rows: Vec::new(),
            warnings: Vec::new(),
        };
        assert_eq!(
            relay_health_plain(&empty),
            [
                "relay health: inbox_list=unknown severity=none falls_back_to_defaults=true",
                "relays: none",
                "warnings: none",
            ]
            .join("\n")
        );

        let empty_inbox_warning = AccountRelayHealth {
            inbox_list: RelayListPresence::Published,
            falls_back_to_defaults: true,
            highest_severity: Some(RelayWarningSeverity::Critical),
            active_highest_severity: Some(RelayWarningSeverity::Critical),
            rows: Vec::new(),
            warnings: vec![AccountRelayWarning {
                kind: RelayWarningKind::InboxListEmpty,
                severity: RelayWarningSeverity::Critical,
                relays: Vec::new(),
                actions: vec![RelayRepairAction::AddInboxRelay],
                observed_value: None,
                recommended_value: None,
                dismissed: false,
                affected_relays_fingerprint: "fp-empty".into(),
                dismissed_until_unix: None,
            }],
        };
        assert_eq!(
            relay_health_plain(&empty_inbox_warning),
            [
                "relay health: inbox_list=published severity=critical falls_back_to_defaults=true",
                "relays: none",
                "warnings:",
                "  [critical] inbox_list_empty actions=add_inbox_relay",
            ]
            .join("\n")
        );
    }

    #[test]
    fn relay_and_relays_health_cli_args_parse() {
        use clap::Parser;

        for (argv, expected_check, expected_json) in [
            (vec!["wn", "relays", "health"], false, false),
            (vec!["wn", "relay", "health"], false, false),
            (
                vec!["wn", "relay", "health", "--check", "--json"],
                true,
                true,
            ),
            (
                vec!["wn", "--json", "relays", "health", "--check"],
                true,
                true,
            ),
        ] {
            let cli = crate::Cli::try_parse_from(&argv).expect("relay health args should parse");
            assert_eq!(cli.json, expected_json, "{argv:?}");
            assert!(
                matches!(
                    cli.command,
                    crate::Command::Relays {
                        command: RelaysCommand::Health { check }
                    } if check == expected_check
                ),
                "{argv:?} -> {:?}",
                cli.command
            );
        }
    }

    #[test]
    fn relay_and_relays_repair_cli_args_parse() {
        use clap::Parser;

        for (argv, expected_scope, expected_apply, expected_proposal_id, expected_json) in [
            (
                vec!["wn", "relays", "repair"],
                RelayRepairScopeArg::All,
                false,
                None,
                false,
            ),
            (
                vec!["wn", "relay", "repair", "--scope", "inbox"],
                RelayRepairScopeArg::Inbox,
                false,
                None,
                false,
            ),
            (
                vec![
                    "wn",
                    "--json",
                    "relays",
                    "repair",
                    "--scope",
                    "nip65",
                    "--apply",
                    "--proposal-id",
                    "abc123",
                ],
                RelayRepairScopeArg::Nip65,
                true,
                Some("abc123"),
                true,
            ),
        ] {
            let cli = crate::Cli::try_parse_from(&argv).expect("relay repair args should parse");
            assert_eq!(cli.json, expected_json, "{argv:?}");
            assert!(
                matches!(
                    cli.command,
                    crate::Command::Relays {
                        command: RelaysCommand::Repair {
                            scope,
                            apply,
                            ref proposal_id,
                        }
                    } if scope == expected_scope
                        && apply == expected_apply
                        && proposal_id.as_deref() == expected_proposal_id
                ),
                "{argv:?} -> {:?}",
                cli.command
            );
        }
        // `--apply` without `--proposal-id` must be rejected by clap so callers
        // cannot sign unreviewed edits.
        assert!(crate::Cli::try_parse_from(["wn", "relays", "repair", "--apply"]).is_err());
    }

    #[test]
    fn relay_repair_output_renders_json_and_sanitizes_hostile_text() {
        let keys = nostr::prelude::Keys::generate();
        let account = marmot_account::AccountSummary {
            label: "alice".to_owned(),
            account_id_hex: keys.public_key().to_hex(),
            local_signing: true,
            external_signing: false,
            signed_out: false,
            unlinked: false,
        };
        let hostile_url = "wss://evil.example\u{1b}]8;;https://bad.example\u{7}".to_owned();
        let proposal = RelayRepairProposal {
            proposal_id: "prop-123".into(),
            scope: RelayRepairScope::All,
            mode: RelayRepairMode::Applicable,
            base_inbox_event_id: Some("ev-in".into()),
            base_nip65_event_id: None,
            base_inbox_created_at: Some(1_000),
            base_nip65_created_at: None,
            inbox_changes: vec![
                RelayRepairTagChange {
                    disposition: RelayRepairTagDisposition::Removed,
                    raw_fields: vec!["relay".into(), hostile_url.clone()],
                    url: Some(hostile_url.clone()),
                    roles: vec![RelayRole::Inbox],
                    reason: Some(RelayRepairReason::Retired),
                },
                RelayRepairTagChange {
                    disposition: RelayRepairTagDisposition::Added,
                    raw_fields: vec!["relay".into(), "wss://good.example".into()],
                    url: Some("wss://good.example".into()),
                    roles: vec![RelayRole::Inbox],
                    reason: Some(RelayRepairReason::RestoresMinimumRedundancy),
                },
            ],
            nip65_changes: Vec::new(),
            adding: vec![RelayRepairEntry {
                url: "wss://good.example".into(),
                roles: vec![RelayRole::Inbox],
                reason: Some(RelayRepairReason::RestoresMinimumRedundancy),
            }],
            removing: vec![RelayRepairEntry {
                url: hostile_url.clone(),
                roles: vec![RelayRole::Inbox],
                reason: Some(RelayRepairReason::Retired),
            }],
            retaining: Vec::new(),
        };

        let output = relay_repair_output(&account, proposal, None).expect("repair output");
        assert!(!output.plain.contains('\u{1b}'));
        assert!(!output.plain.contains('\u{7}'));
        assert!(output.plain.contains("proposal_id=prop-123"));
        assert!(
            output
                .plain
                .contains("mode=applicable proposal_id=prop-123 (preview; pass --apply")
        );
        assert!(output.plain.contains("+ wss://good.example [inbox]"));
        assert_eq!(output.json["applied"], false);
        assert!(
            output
                .plain
                .contains("- wss://evil.example]8;;https://bad.example [inbox] (retired)")
        );
        assert!(
            output
                .plain
                .contains(r#"- ["relay", "wss://evil.example]8;;https://bad.example"] (retired)"#)
        );
        assert_eq!(output.json["outcome"], Value::Null);
        assert_eq!(output.json["proposal"]["removing"][0]["url"], hostile_url);
        assert_eq!(
            output.json["proposal"]["inbox_changes"][0]["raw_fields"][1],
            hostile_url
        );
        assert_eq!(output.json["proposal"]["proposal_id"], "prop-123");
        assert_eq!(output.json["proposal"]["scope"], "all");
        assert_eq!(output.json["proposal"]["mode"], "applicable");
        assert_eq!(output.json["proposal"]["removing"][0]["reason"], "retired");
    }

    #[tokio::test]
    async fn one_shot_relay_health_check_waits_for_slow_nip11_warm_before_shutdown() {
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::{TcpListener, TcpStream};
        use tokio::sync::Notify;

        let upstream = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
        let upstream_url = url::Url::parse(&upstream.url().await.to_string()).unwrap();
        let upstream_addr = format!(
            "{}:{}",
            upstream_url.host_str().unwrap(),
            upstream_url.port_or_known_default().unwrap()
        );
        let requested = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_url = format!("ws://{}", listener.local_addr().unwrap());
        let server = tokio::spawn({
            let requested = requested.clone();
            let release = release.clone();
            async move {
                let mut connections = tokio::task::JoinSet::new();
                while let Ok((mut stream, _)) = listener.accept().await {
                    let upstream_addr = upstream_addr.clone();
                    let requested = requested.clone();
                    let release = release.clone();
                    connections.spawn(async move {
                        let mut buf = Vec::with_capacity(512);
                        let mut chunk = [0u8; 512];
                        while buf.len() < 8192 {
                            let Ok(n) = stream.read(&mut chunk).await else {
                                return;
                            };
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        let head = String::from_utf8_lossy(&buf).to_ascii_lowercase();
                        if head.contains("upgrade: websocket") {
                            let Ok(mut backend) = TcpStream::connect(&upstream_addr).await else {
                                return;
                            };
                            if backend.write_all(&buf).await.is_err() {
                                return;
                            }
                            let _ = tokio::io::copy_bidirectional(&mut stream, &mut backend).await;
                        } else {
                            requested.notify_one();
                            release.notified().await;
                            let body = serde_json::json!({
                                "name": "Delayed NIP-11 Relay",
                                "limitation": { "max_message_length": 65_546 }
                            })
                            .to_string();
                            let reply = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/nostr+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = stream.write_all(reply.as_bytes()).await;
                        }
                    });
                }
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let account_home = AccountHome::open(dir.path());
        let account = account_home.create_account("alice").unwrap();
        let app = MarmotApp::with_relay_and_config(
            dir.path(),
            relay_url.clone(),
            marmot_app::MarmotAppConfig::default().with_allow_loopback_relay_endpoints(true),
        );
        let mut lists = marmot_app::AccountRelayListStatus::empty();
        lists.inbox.created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        lists.inbox.relays = vec![relay_url.clone()];
        lists.refresh();
        app.directory()
            .remember_directory_relay_lists(&account.account_id_hex, &lists)
            .unwrap();

        let observer = app.runtime();
        let check = relays_command(
            &account_home,
            &app,
            RelaysCommand::Health { check: true },
            Some(account.account_id_hex.clone()),
            None,
        );
        tokio::pin!(check);
        let pending = async {
            requested.notified().await;
            loop {
                let health = observer.account_relay_health(&account.label).await.unwrap();
                if health
                    .rows
                    .iter()
                    .any(|row| row.state == RelayHealthState::Healthy)
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        };
        tokio::select! {
            _ = &mut check => panic!("command returned before NIP-11 release"),
            ready = tokio::time::timeout(Duration::from_secs(5), pending) => ready.expect("reachability settled with NIP-11 still pending"),
        }
        tokio::time::pause();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut check)
                .await
                .is_err(),
            "command skipped the pending NIP-11 response"
        );
        tokio::time::resume();
        release.notify_one();
        let output = check.await.expect("one-shot relay health check succeeds");
        observer.shutdown().await;

        let row = &output.json["rows"][0];
        assert_eq!(row["state"], "healthy");
        assert_eq!(row["capabilities"]["nip11_status"], "available");
        assert_eq!(row["capabilities"]["name"], "Delayed NIP-11 Relay");
        assert_eq!(row["capabilities"]["effective_max_event_bytes"], 65_536);
        assert!(
            output.json["warnings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|w| w["kind"] == "relay_event_limit_too_small")
        );

        server.abort();
        upstream.shutdown();
    }
}
