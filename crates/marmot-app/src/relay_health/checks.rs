//! Relay health's bounded reachability and inbox probes:
//! - Allowed inbox relays get one bounded read of this account's gift wraps
//!   (kind 1059 addressed to it), answered with the signer the account worker
//!   holds, on the relay plane's isolated inspection client.
//! - Allowed NIP-65-only relays (write or read, not in the inbox list) get one
//!   bounded unauthenticated read of the account's kind 10002 list (`limit 1`,
//!   `signer: None`) on the same isolated inspection client, so dead NIP-65
//!   relays do not remain `Unchecked` forever and external signers are never
//!   prompted for NIP-65 reachability probes.
//!
//! Every probe uses its own short-lived connection, never a pooled one, so it
//! cannot disturb the account's live subscriptions or their authentication,
//! and it counts toward no relay liveness, publish accounting or telemetry.
//! No event payload is kept.
//!
//! A run that reaches no relay establishes nothing: with every relay
//! unreachable or timed out, this device may simply be offline. A relay's
//! silence counts only beside a relay of the same run that answered.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use cgka_traits::{MemberId, TransportEndpoint};

use transport_nostr::{
    DirectoryInspectionError, MarmotRelayPlane, RelayLivenessStatus, canonical_relay,
};
use transport_nostr_peeler::MarmotNostrSigner;

use super::{RelayHealthFault, RelayHealthState};

/// The longest one relay's probe takes before it is reported `TimedOut`.
const RELAY_CHECK_WAIT: Duration = Duration::from_secs(15);
// A relay inspection must end on its own terms (EOSE, CLOSED, its timeout)
// before this per-relay budget cuts it off as `TimedOut`.
const _: () = assert!(
    RELAY_CHECK_WAIT.as_millis() > transport_nostr::DIRECTORY_INSPECTION_WAIT.as_millis(),
    "RELAY_CHECK_WAIT must outlast one relay inspection"
);

/// The most inbox relays (and separately the most NIP-65-only relays) one run dials.
pub(crate) const MAX_CHECKED_RELAYS: usize = 16;

/// The most deployment default relays probed for online corroboration when zero
/// account relays answer during a check run.
pub(crate) const MAX_CORROBORATION_RELAYS: usize = 4;

/// How a check run was initiated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CheckMode {
    /// Automatic check on worker startup / late-arriving inbox list (local key only).
    Startup,
    /// Explicit host-requested check (`check_account_relays`).
    Manual,
    /// Bounded periodic check on a running worker (full check for local keys,
    /// unauthenticated reachability-only probes for external signers).
    Periodic,
}

/// Which kind of probe ran against a relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ProbeKind {
    /// Authenticated kind-1059 inbox check.
    Inbox,
    /// Lightweight unauthenticated kind-10002 NIP-65 reachability probe.
    Nip65,
}

impl ProbeKind {
    pub(crate) const fn as_storage_str(self) -> &'static str {
        match self {
            Self::Inbox => "inbox",
            Self::Nip65 => "nip65",
        }
    }

    pub(crate) fn from_storage_str(raw: &str) -> Option<Self> {
        match raw {
            "inbox" => Some(Self::Inbox),
            "nip65" => Some(Self::Nip65),
            _ => None,
        }
    }
}

/// The bounded set of relays a check run dials.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CheckTargets {
    pub(crate) inbox: BTreeSet<String>,
    pub(crate) nip65_only: BTreeSet<String>,
}

impl CheckTargets {
    pub(crate) fn is_empty(&self) -> bool {
        self.inbox.is_empty() && self.nip65_only.is_empty()
    }

    pub(crate) fn has_inbox(&self) -> bool {
        !self.inbox.is_empty()
    }

    pub(crate) fn all_relays(&self) -> BTreeSet<String> {
        self.inbox
            .iter()
            .chain(self.nip65_only.iter())
            .cloned()
            .collect()
    }
}

/// What one check run established about one relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CheckRecord {
    pub(crate) state: RelayHealthState,
    pub(crate) fault: Option<RelayHealthFault>,
    /// When the run asked, in Unix seconds.
    pub(crate) checked_at_unix: u64,
}

/// What one check run found for one relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProbeOutcome {
    /// The probe established a concrete state and optional fault.
    Established(CheckRecord),
    /// The relay answered on the wire (for example `rate-limited:`, or an
    /// unauthenticated periodic reachability probe of an external-signer inbox
    /// relay) without establishing a fault or confirming clean inbox serving.
    /// Interrupts any prior unreachability streak without marking the relay
    /// `Healthy`.
    AnsweredInconclusive { checked_at_unix: u64 },
    /// No evidence about the relay (for example an offline device where no
    /// relay answered, or local queue backpressure). Leaves prior state intact.
    NoEvidence,
}

/// Persisted + live merged observation for one relay, carrying reachability
/// hysteresis timestamps and failure streaks across restarts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RelayObservation {
    pub(crate) state: RelayHealthState,
    pub(crate) fault: Option<RelayHealthFault>,
    pub(crate) checked_at_unix: u64,
    pub(crate) last_healthy_unix: Option<u64>,
    pub(crate) first_unhealthy_unix: Option<u64>,
    pub(crate) consecutive_failures: u32,
}

impl RelayObservation {
    /// Apply one probe's outcome to any prior observation for the same relay.
    /// Returns `None` when the outcome leaves the prior observation unchanged.
    pub(crate) fn apply(previous: Option<&Self>, outcome: ProbeOutcome) -> Option<Self> {
        match outcome {
            ProbeOutcome::Established(record) => Some(Self::merge(previous, record)),
            ProbeOutcome::AnsweredInconclusive { checked_at_unix } => {
                // An inconclusive answer (rate-limited reply or unauthenticated
                // reachability-only inbox probe) proves the relay is reachable:
                // clear any prior unreachability suspicion and streak back to
                // `Unchecked` (preserving `last_healthy_unix`) without falsely
                // claiming the relay is `Healthy`.
                let prev = previous?;
                if is_unreachable_fault(prev.fault) {
                    Some(Self {
                        state: RelayHealthState::Unchecked,
                        fault: None,
                        checked_at_unix,
                        last_healthy_unix: prev.last_healthy_unix,
                        first_unhealthy_unix: None,
                        consecutive_failures: 0,
                    })
                } else {
                    None
                }
            }
            ProbeOutcome::NoEvidence => None,
        }
    }

    /// Merge a newly established check result onto any prior observation for
    /// the same relay.
    ///
    /// - A clean `Healthy` answer updates `last_healthy_unix` and resets
    ///   `first_unhealthy_unix` and `consecutive_failures`.
    /// - An `Unreachable`/`TimedOut` result (already gated by the offline-device
    ///   rule in [`established_probes`]) starts or continues an unreachability
    ///   streak without conflating it with prior non-unreachable faults.
    /// - Other non-healthy results (`Failing` or non-unreachable `Suspected`)
    ///   preserve `last_healthy_unix` and track their own streak separately from
    ///   unreachability so a single timeout after a reachable refusal never
    ///   triggers persistent unreachability warnings.
    pub(crate) fn merge(previous: Option<&Self>, established: CheckRecord) -> Self {
        if established.state == RelayHealthState::Healthy {
            return Self {
                state: RelayHealthState::Healthy,
                fault: None,
                checked_at_unix: established.checked_at_unix,
                last_healthy_unix: Some(established.checked_at_unix),
                first_unhealthy_unix: None,
                consecutive_failures: 0,
            };
        }
        let is_unreachable = is_unreachable_fault(established.fault);
        let continues_streak = previous.is_some_and(|prev| {
            prev.first_unhealthy_unix
                .is_some_and(|since| since <= established.checked_at_unix)
                && is_unreachable_fault(prev.fault) == is_unreachable
        });
        let (first_unhealthy_unix, consecutive_failures) = if continues_streak {
            let prev = previous.expect("checked above");
            (
                prev.first_unhealthy_unix,
                prev.consecutive_failures.saturating_add(1),
            )
        } else {
            (Some(established.checked_at_unix), 1)
        };
        Self {
            state: established.state,
            fault: established.fault,
            checked_at_unix: established.checked_at_unix,
            last_healthy_unix: previous.and_then(|prev| prev.last_healthy_unix),
            first_unhealthy_unix,
            consecutive_failures,
        }
    }
}

fn is_unreachable_fault(fault: Option<RelayHealthFault>) -> bool {
    matches!(
        fault,
        Some(RelayHealthFault::Unreachable | RelayHealthFault::TimedOut)
    )
}

/// An account's established observations (keyed by canonical relay URL and
/// probe kind) and the relays a check is running for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CheckSnapshot {
    pub(crate) results: BTreeMap<(String, ProbeKind), RelayObservation>,
    pub(crate) checking: BTreeSet<String>,
}

/// Each `(relay_url, probe_kind)` of one run, with its probe outcome.
pub(crate) type RunOutcome = BTreeMap<(String, ProbeKind), ProbeOutcome>;

/// What a run needs to dial.
pub(crate) struct RunInputs {
    pub(crate) plane: MarmotRelayPlane,
    pub(crate) account_id: MemberId,
    pub(crate) account_id_hex: String,
    /// The signer the account worker holds.
    pub(crate) signer: Arc<dyn MarmotNostrSigner>,
    /// It is the account's own key, which always answers a NIP-42
    /// challenge at once; a remote or host signer may not, so a refusal
    /// under it proves nothing.
    pub(crate) local_key: bool,
    /// When `true` (periodic checks on external-signer accounts), inbox relays
    /// are probed with an unauthenticated reachability-only query (`signer: None`)
    /// so NIP-46/Amber signers are never prompted in the background.
    pub(crate) reachability_only_inbox: bool,
    /// Policy-allowed deployment default relays (deduplicated against the
    /// account's own target relays, bounded by [`MAX_CORROBORATION_RELAYS`])
    /// used only for online corroboration when zero account relays answer.
    /// Reference-only relays never appear in `rows` or warnings.
    pub(crate) corroboration_relays: Vec<String>,
}

/// Run the check of `targets`: every relay at once, each within
/// [`RELAY_CHECK_WAIT`]. Every probe is a future of this one, never a task
/// of its own, so dropping this future (the worker cancelling its check)
/// drops every probe and stops its relay connection with it.
pub(crate) async fn run(targets: &CheckTargets, inputs: &RunInputs) -> RunOutcome {
    let inbox_probes = targets.inbox.iter().map(|relay| async move {
        let result = if inputs.reachability_only_inbox {
            let probe = inputs.plane.inspect_relay_reachability(
                TransportEndpoint(relay.clone()),
                inputs.account_id_hex.clone(),
            );
            let raw = tokio::time::timeout(RELAY_CHECK_WAIT, probe)
                .await
                .unwrap_or(Err(DirectoryInspectionError::TimedOut));
            normalize_reachability_probe_result(raw)
        } else {
            let probe = inputs.plane.inspect_inbox(
                TransportEndpoint(relay.clone()),
                inputs.account_id_hex.clone(),
                inputs.signer.clone(),
            );
            tokio::time::timeout(RELAY_CHECK_WAIT, probe)
                .await
                .unwrap_or(Err(DirectoryInspectionError::TimedOut))
        };
        (relay.clone(), (ProbeKind::Inbox, result))
    });
    let nip65_probes = targets.nip65_only.iter().map(|relay| async move {
        let probe = inputs.plane.inspect_relay_reachability(
            TransportEndpoint(relay.clone()),
            inputs.account_id_hex.clone(),
        );
        let raw = tokio::time::timeout(RELAY_CHECK_WAIT, probe)
            .await
            .unwrap_or(Err(DirectoryInspectionError::TimedOut));
        let result = normalize_reachability_probe_result(raw);
        (relay.clone(), (ProbeKind::Nip65, result))
    });
    let (inbox_results, nip65_results) = futures::future::join(
        futures::future::join_all(inbox_probes),
        futures::future::join_all(nip65_probes),
    )
    .await;
    let results: BTreeMap<String, (ProbeKind, Result<(), DirectoryInspectionError>)> =
        inbox_results.into_iter().chain(nip65_results).collect();

    // Independent online corroboration (account-relay-health.md §1): when zero
    // account relays answered, check an independent reference — first any
    // non-target relay currently `Connected` in live liveness, then a bounded
    // unauthenticated probe of policy-allowed deployment default relays.
    let mut corroborated = any_answered(&results);
    if !corroborated {
        let target_urls = targets.all_relays();
        if let Some(client) = inputs
            .plane
            .account_history_relay_client(&inputs.account_id)
            .await
        {
            corroborated = client.relay_liveness().await.into_iter().any(|row| {
                row.status == RelayLivenessStatus::Connected
                    && !target_urls.contains(&canonical_relay(&row.url))
            });
        }
    }
    if !corroborated && !inputs.corroboration_relays.is_empty() {
        let corrob_probes = inputs.corroboration_relays.iter().map(|relay| async move {
            let probe = inputs.plane.inspect_relay_reachability(
                TransportEndpoint(relay.clone()),
                inputs.account_id_hex.clone(),
            );
            let raw = tokio::time::timeout(RELAY_CHECK_WAIT, probe)
                .await
                .unwrap_or(Err(DirectoryInspectionError::TimedOut));
            normalize_reachability_probe_result(raw)
        });
        let corrob_results = futures::future::join_all(corrob_probes).await;
        corroborated = corrob_results.iter().any(result_answered);
    }

    established_probes_with_options(
        results,
        inputs.local_key,
        inputs.reachability_only_inbox,
        corroborated,
        crate::unix_now_seconds(),
    )
}

fn result_answered(result: &Result<(), DirectoryInspectionError>) -> bool {
    use DirectoryInspectionError::*;
    match result {
        Err(Unreachable | TimedOut | InvalidRequest | LocalBusy) => false,
        Err(Partial { records, cause }) if records.is_empty() => {
            !matches!(**cause, Unreachable | TimedOut | InvalidRequest | LocalBusy)
        }
        _ => true,
    }
}

fn any_answered(
    results: &BTreeMap<String, (ProbeKind, Result<(), DirectoryInspectionError>)>,
) -> bool {
    results.values().any(|(_, result)| result_answered(result))
}

fn normalize_reachability_probe_result(
    raw: Result<(), DirectoryInspectionError>,
) -> Result<(), DirectoryInspectionError> {
    match raw {
        // Clean EOSE, or EOSE with a NIP-67 "more" hint (`Incomplete`).
        Ok(()) | Err(DirectoryInspectionError::Incomplete) => Ok(()),
        // Verified records followed by `Incomplete` (EOSE + "more") is also a
        // clean completion; any other terminal cause (rate limit, refusal,
        // timeout, disconnect) stays wrapped in `Partial` so `established_probes`
        // counts the verified records as proof the relay answered while still
        // preserving the terminal failure instead of marking the relay Healthy.
        Err(DirectoryInspectionError::Partial { records, cause }) => match *cause {
            DirectoryInspectionError::Incomplete => Ok(()),
            other => Err(DirectoryInspectionError::Partial {
                records,
                cause: Box::new(other),
            }),
        },
        Err(other) => Err(other),
    }
}

/// What a run's inbox-only `results` establish about each relay.
#[cfg(test)]
pub(crate) fn established(
    results: BTreeMap<String, Result<(), DirectoryInspectionError>>,
    local_key: bool,
    checked_at_unix: u64,
) -> RunOutcome {
    established_probes(
        results
            .into_iter()
            .map(|(relay, result)| (relay, (ProbeKind::Inbox, result)))
            .collect(),
        local_key,
        checked_at_unix,
    )
}

/// What a run's mixed inbox + NIP-65 `results` establish about each relay.
#[cfg(test)]
pub(crate) fn established_probes(
    results: BTreeMap<String, (ProbeKind, Result<(), DirectoryInspectionError>)>,
    local_key: bool,
    checked_at_unix: u64,
) -> RunOutcome {
    established_probes_with_options(results, local_key, false, false, checked_at_unix)
}

/// What a run's mixed inbox + NIP-65 `results` establish about each relay,
/// optionally with external-signer reachability-only inbox probes and/or
/// independent online corroboration.
pub(crate) fn established_probes_with_options(
    results: BTreeMap<String, (ProbeKind, Result<(), DirectoryInspectionError>)>,
    local_key: bool,
    reachability_only_inbox: bool,
    independently_corroborated: bool,
    checked_at_unix: u64,
) -> RunOutcome {
    use DirectoryInspectionError::*;
    use RelayHealthState::{Failing, Healthy, Suspected};
    // The offline rule: a relay that did not connect or answer in time says
    // something about itself only beside one that answered in the same run
    // (or an independent corroborated online reference).
    let answered = independently_corroborated || any_answered(&results);
    results
        .into_iter()
        .map(|(relay, (probe_kind, result))| {
            // Only an authenticated inbox probe under the account's own key
            // always answers a NIP-42 challenge; under a remote/host signer or
            // an unauthenticated probe, a refusal never proves `Failing`.
            let refused = if local_key && probe_kind == ProbeKind::Inbox && !reachability_only_inbox
            {
                Failing
            } else {
                Suspected
            };
            // Unwrap a `Partial` terminal cause after the `answered` check for
            // unauthenticated directory probes, while recording whether the
            // relay already returned verified records on the wire so a slow
            // EOSE or post-record disconnect never increments an unreachability
            // streak against a relay that demonstrably answered.
            let unauthenticated_directory_probe =
                probe_kind == ProbeKind::Nip65 || reachability_only_inbox;
            let (had_verified_records, terminal) = match result {
                Err(Partial { records, cause }) if unauthenticated_directory_probe => {
                    (!records.is_empty(), Err(*cause))
                }
                other => (false, other),
            };
            let outcome = if reachability_only_inbox && probe_kind == ProbeKind::Inbox {
                // External-signer periodic reachability probe of an inbox relay:
                // verified records or any wire answer prove reachability
                // (`AnsweredInconclusive`, clearing any prior unreachability
                // streak without claiming `Healthy` or `Failing`).
                if had_verified_records {
                    ProbeOutcome::AnsweredInconclusive { checked_at_unix }
                } else {
                    match terminal {
                        Err(Unreachable) => {
                            if answered {
                                ProbeOutcome::Established(CheckRecord {
                                    state: Suspected,
                                    fault: Some(RelayHealthFault::Unreachable),
                                    checked_at_unix,
                                })
                            } else {
                                ProbeOutcome::NoEvidence
                            }
                        }
                        Err(TimedOut) => {
                            if answered {
                                ProbeOutcome::Established(CheckRecord {
                                    state: Suspected,
                                    fault: Some(RelayHealthFault::TimedOut),
                                    checked_at_unix,
                                })
                            } else {
                                ProbeOutcome::NoEvidence
                            }
                        }
                        Err(InvalidRequest | LocalBusy | Partial { .. }) => {
                            ProbeOutcome::NoEvidence
                        }
                        Ok(())
                        | Err(
                            AuthenticationRequired
                            | AuthenticationRejected
                            | AuthenticationUnconfirmed
                            | AuthenticationTimedOut
                            | AuthenticationSignerFailed
                            | PaymentRequired
                            | Restricted
                            | Unexplained
                            | RateLimited
                            | AuthenticationRateLimited
                            | Incomplete,
                        ) => ProbeOutcome::AnsweredInconclusive { checked_at_unix },
                    }
                }
            } else {
                match terminal {
                    Ok(()) => ProbeOutcome::Established(CheckRecord {
                        state: Healthy,
                        fault: None,
                        checked_at_unix,
                    }),
                    Err(AuthenticationRequired | AuthenticationRejected) => {
                        ProbeOutcome::Established(CheckRecord {
                            state: refused,
                            fault: Some(RelayHealthFault::AuthenticationRequired),
                            checked_at_unix,
                        })
                    }
                    // The relay's reply to the AUTH went unread (a refusal cannot
                    // be told from a rate limit), or the signer did not produce a
                    // usable signature: never `Failing`.
                    Err(
                        AuthenticationUnconfirmed
                        | AuthenticationTimedOut
                        | AuthenticationSignerFailed,
                    ) => ProbeOutcome::Established(CheckRecord {
                        state: Suspected,
                        fault: Some(RelayHealthFault::AuthenticationRequired),
                        checked_at_unix,
                    }),
                    Err(PaymentRequired) => ProbeOutcome::Established(CheckRecord {
                        state: refused,
                        fault: Some(RelayHealthFault::PaymentRequired),
                        checked_at_unix,
                    }),
                    Err(Restricted) => ProbeOutcome::Established(CheckRecord {
                        state: refused,
                        fault: Some(RelayHealthFault::Restricted),
                        checked_at_unix,
                    }),
                    Err(Unexplained) => ProbeOutcome::Established(CheckRecord {
                        state: Suspected,
                        fault: Some(RelayHealthFault::Unexplained),
                        checked_at_unix,
                    }),
                    // Verified records followed by a timeout/disconnect prove the
                    // relay answered on the wire: interrupt any prior outage
                    // streak without claiming `Healthy`.
                    Err(Unreachable | TimedOut) if had_verified_records => {
                        ProbeOutcome::AnsweredInconclusive { checked_at_unix }
                    }
                    Err(Unreachable) => {
                        if answered {
                            ProbeOutcome::Established(CheckRecord {
                                state: Suspected,
                                fault: Some(RelayHealthFault::Unreachable),
                                checked_at_unix,
                            })
                        } else {
                            ProbeOutcome::NoEvidence
                        }
                    }
                    Err(TimedOut) => {
                        if answered {
                            ProbeOutcome::Established(CheckRecord {
                                state: Suspected,
                                fault: Some(RelayHealthFault::TimedOut),
                                checked_at_unix,
                            })
                        } else {
                            ProbeOutcome::NoEvidence
                        }
                    }
                    // A rate limit proves the relay answered (interrupting any
                    // unreachability streak) without establishing a fault.
                    Err(RateLimited | AuthenticationRateLimited) => {
                        ProbeOutcome::AnsweredInconclusive { checked_at_unix }
                    }
                    // A request this device could not send, or an answer the probe
                    // never gives, says nothing of the relay.
                    Err(InvalidRequest | Incomplete | LocalBusy | Partial { .. }) => {
                        ProbeOutcome::NoEvidence
                    }
                }
            };
            ((relay, probe_kind), outcome)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_nip65_record() -> transport_nostr::DirectoryRelayEventRecord {
        transport_nostr::DirectoryRelayEventRecord {
            endpoints: vec![TransportEndpoint("wss://a.example".to_owned())],
            event: transport_nostr_peeler::NostrTransportEvent {
                id: "11".repeat(32),
                pubkey: "22".repeat(32),
                created_at: 1_700_000_000,
                kind: 10002,
                tags: Vec::new(),
                content: String::new(),
                sig: Some("33".repeat(64)),
            },
        }
    }

    #[test]
    fn nip65_partial_responses_preserve_terminal_cause_and_never_promote_failures_to_healthy() {
        let record = sample_nip65_record();
        let url = "wss://a.example".to_owned();
        let key = (url.clone(), ProbeKind::Nip65);
        let t = 1_700_000_100;

        // Verified records + EOSE `Incomplete` hint -> clean `Healthy` completion.
        let partial_incomplete =
            normalize_reachability_probe_result(Err(DirectoryInspectionError::Partial {
                records: vec![record.clone()],
                cause: Box::new(DirectoryInspectionError::Incomplete),
            }));
        assert_eq!(partial_incomplete, Ok(()));
        let outcomes = established_probes(
            BTreeMap::from([(url.clone(), (ProbeKind::Nip65, partial_incomplete))]),
            true,
            t,
        );
        assert_eq!(
            outcomes[&key],
            ProbeOutcome::Established(CheckRecord {
                state: RelayHealthState::Healthy,
                fault: None,
                checked_at_unix: t,
            })
        );

        // Verified records + `RateLimited` / `AuthenticationRateLimited` -> `RateLimited`,
        // never `Healthy`.
        for cause in [
            DirectoryInspectionError::RateLimited,
            DirectoryInspectionError::AuthenticationRateLimited,
        ] {
            let normalized =
                normalize_reachability_probe_result(Err(DirectoryInspectionError::Partial {
                    records: vec![record.clone()],
                    cause: Box::new(cause),
                }));
            let outcomes = established_probes(
                BTreeMap::from([(url.clone(), (ProbeKind::Nip65, normalized))]),
                true,
                t,
            );
            assert_eq!(
                outcomes[&key],
                ProbeOutcome::AnsweredInconclusive { checked_at_unix: t }
            );
        }

        // Verified records + explicit refusal (`PaymentRequired`, `Restricted`,
        // `Unexplained`) -> preserves the refusal fault as `Suspected`, never `Healthy`.
        for (cause, expected_fault) in [
            (
                DirectoryInspectionError::PaymentRequired,
                RelayHealthFault::PaymentRequired,
            ),
            (
                DirectoryInspectionError::Restricted,
                RelayHealthFault::Restricted,
            ),
            (
                DirectoryInspectionError::Unexplained,
                RelayHealthFault::Unexplained,
            ),
        ] {
            let normalized =
                normalize_reachability_probe_result(Err(DirectoryInspectionError::Partial {
                    records: vec![record.clone()],
                    cause: Box::new(cause),
                }));
            let outcomes = established_probes(
                BTreeMap::from([(url.clone(), (ProbeKind::Nip65, normalized))]),
                true,
                t,
            );
            assert_eq!(
                outcomes[&key],
                ProbeOutcome::Established(CheckRecord {
                    state: RelayHealthState::Suspected,
                    fault: Some(expected_fault),
                    checked_at_unix: t,
                })
            );
            let obs = RelayObservation::apply(None, outcomes[&key]).unwrap();
            assert_eq!(obs.last_healthy_unix, None);
        }

        // Verified records + `TimedOut` or `Unreachable`: the verified records
        // prove the relay answered on the wire, so it yields
        // `AnsweredInconclusive` (never falsely promoting to `Healthy` AND
        // never incrementing an unreachability outage streak).
        for cause in [
            DirectoryInspectionError::TimedOut,
            DirectoryInspectionError::Unreachable,
        ] {
            let partial =
                normalize_reachability_probe_result(Err(DirectoryInspectionError::Partial {
                    records: vec![record.clone()],
                    cause: Box::new(cause),
                }));
            let outcomes = established_probes(
                BTreeMap::from([(url.clone(), (ProbeKind::Nip65, partial))]),
                true,
                t,
            );
            assert_eq!(
                outcomes[&key],
                ProbeOutcome::AnsweredInconclusive { checked_at_unix: t }
            );
            assert_eq!(RelayObservation::apply(None, outcomes[&key]), None);
        }

        // Contrast: bare `TimedOut` alone with no records still obeys the offline rule.
        let bare_timeout = established_probes(
            BTreeMap::from([(
                url,
                (ProbeKind::Nip65, Err(DirectoryInspectionError::TimedOut)),
            )]),
            true,
            t,
        );
        assert_eq!(bare_timeout[&key], ProbeOutcome::NoEvidence);
    }

    #[test]
    fn reachability_only_inbox_and_independent_corroboration_classify_accurately() {
        let a = "wss://a.example".to_owned();
        let a_key = (a.clone(), ProbeKind::Inbox);
        let t = 1_700_000_200;
        let record = sample_nip65_record();

        // Reachability-only inbox probe (external-signer periodic check): any wire answer,
        // including `Partial` with verified records ending in `TimedOut` or `Unreachable`,
        // is `AnsweredInconclusive` — never promotes to `Healthy` or `Failing`, and never
        // increments an unreachability streak against a relay that answered.
        for reply in [
            Ok(()),
            Err(DirectoryInspectionError::AuthenticationRequired),
            Err(DirectoryInspectionError::PaymentRequired),
            Err(DirectoryInspectionError::Restricted),
            Err(DirectoryInspectionError::RateLimited),
            Err(DirectoryInspectionError::Unexplained),
            normalize_reachability_probe_result(Err(DirectoryInspectionError::Partial {
                records: vec![record.clone()],
                cause: Box::new(DirectoryInspectionError::TimedOut),
            })),
            normalize_reachability_probe_result(Err(DirectoryInspectionError::Partial {
                records: vec![record.clone()],
                cause: Box::new(DirectoryInspectionError::Unreachable),
            })),
        ] {
            let outcomes = established_probes_with_options(
                BTreeMap::from([(a.clone(), (ProbeKind::Inbox, reply))]),
                false,
                true,
                false,
                t,
            );
            assert_eq!(
                outcomes[&a_key],
                ProbeOutcome::AnsweredInconclusive { checked_at_unix: t }
            );
            assert_eq!(RelayObservation::apply(None, outcomes[&a_key]), None);
        }

        // Sole unreachable inbox relay stays `NoEvidence` without corroboration,
        // and records `Suspected(Unreachable)` when independently corroborated.
        let uncorroborated = established_probes_with_options(
            BTreeMap::from([(
                a.clone(),
                (ProbeKind::Inbox, Err(DirectoryInspectionError::Unreachable)),
            )]),
            false,
            true,
            false,
            t,
        );
        assert_eq!(uncorroborated[&a_key], ProbeOutcome::NoEvidence);

        let corroborated = established_probes_with_options(
            BTreeMap::from([(
                a.clone(),
                (ProbeKind::Inbox, Err(DirectoryInspectionError::Unreachable)),
            )]),
            false,
            true,
            true,
            t,
        );
        let obs = RelayObservation::apply(None, corroborated[&a_key]).unwrap();
        assert_eq!(obs.state, RelayHealthState::Suspected);
        assert_eq!(obs.fault, Some(RelayHealthFault::Unreachable));
        assert_eq!(obs.consecutive_failures, 1);

        // When the same relay later answers a reachability-only probe (including
        // a partial response ending in timeout or disconnect), its unreachability
        // suspicion and streak clear back to `Unchecked` without claiming `Healthy`.
        for recovery_reply in [
            Err(DirectoryInspectionError::AuthenticationRequired),
            normalize_reachability_probe_result(Err(DirectoryInspectionError::Partial {
                records: vec![record.clone()],
                cause: Box::new(DirectoryInspectionError::TimedOut),
            })),
            normalize_reachability_probe_result(Err(DirectoryInspectionError::Partial {
                records: vec![record],
                cause: Box::new(DirectoryInspectionError::Unreachable),
            })),
        ] {
            let recovered = established_probes_with_options(
                BTreeMap::from([(a.clone(), (ProbeKind::Inbox, recovery_reply))]),
                false,
                true,
                false,
                t + 60,
            );
            let cleared = RelayObservation::apply(Some(&obs), recovered[&a_key]).unwrap();
            assert_eq!(cleared.state, RelayHealthState::Unchecked);
            assert_eq!(cleared.fault, None);
            assert_eq!(cleared.first_unhealthy_unix, None);
            assert_eq!(cleared.consecutive_failures, 0);
            assert_eq!(cleared.last_healthy_unix, None);
        }
    }
}
