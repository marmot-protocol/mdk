//! Lossless, consent-gated relay repair proposals over exact signed tags.
//!
//! Tag parsing, canonical endpoint matching, and lossless diff construction
//! live in `crate::relay_repair`; this module applies onboarding's policy
//! rules (retaining unsafe/invalid entries per mdk#3727, `removal_only`
//! advice on passed steps, copying kind-10050 `r` tags when no `relay` tag
//! exists yet, and checkpoint persistence).
use super::*;
use crate::relay_repair::{
    LosslessTagDiff, ParsedRelayTag, RelayCapability, RelayListKind, RelayTagChange,
    RelayTagDisposition, RelayTagRole, TagDiffBuilder, canonical_relay_key, parse_relay_tag,
    parse_relay_tags,
};

fn list_kind(step: OnboardingStep) -> RelayListKind {
    if step == OnboardingStep::Relays {
        RelayListKind::Nip65
    } else {
        RelayListKind::Inbox
    }
}

fn onboarding_role(role: RelayTagRole) -> OnboardingRelayTagRole {
    match role {
        RelayTagRole::Other => OnboardingRelayTagRole::Other,
        RelayTagRole::Unmarked => OnboardingRelayTagRole::Unmarked,
        RelayTagRole::Read => OnboardingRelayTagRole::Read,
        RelayTagRole::Write => OnboardingRelayTagRole::Write,
        RelayTagRole::Inbox => OnboardingRelayTagRole::Inbox,
    }
}

fn shared_role(role: OnboardingRelayTagRole) -> RelayTagRole {
    match role {
        OnboardingRelayTagRole::Other => RelayTagRole::Other,
        OnboardingRelayTagRole::Unmarked => RelayTagRole::Unmarked,
        OnboardingRelayTagRole::Read => RelayTagRole::Read,
        OnboardingRelayTagRole::Write => RelayTagRole::Write,
        OnboardingRelayTagRole::Inbox => RelayTagRole::Inbox,
    }
}

fn onboarding_capability(capability: RelayCapability) -> OnboardingRelayCapability {
    match capability {
        RelayCapability::None => OnboardingRelayCapability::None,
        RelayCapability::Read => OnboardingRelayCapability::Read,
        RelayCapability::Write => OnboardingRelayCapability::Write,
        RelayCapability::ReadAndWrite => OnboardingRelayCapability::ReadAndWrite,
        RelayCapability::Inbox => OnboardingRelayCapability::Inbox,
    }
}

fn onboarding_disposition(disposition: RelayTagDisposition) -> OnboardingRelayTagDisposition {
    match disposition {
        RelayTagDisposition::Retained => OnboardingRelayTagDisposition::Retained,
        RelayTagDisposition::Removed => OnboardingRelayTagDisposition::Removed,
        RelayTagDisposition::Added => OnboardingRelayTagDisposition::Added,
    }
}

fn onboarding_tag(tag: ParsedRelayTag) -> OnboardingRelayTag {
    OnboardingRelayTag {
        fields: tag.fields,
        endpoint: tag.endpoint,
        role: onboarding_role(tag.role),
    }
}

fn onboarding_change(
    change: RelayTagChange<OnboardingRelayRemovalReason>,
) -> OnboardingRelayTagChange {
    OnboardingRelayTagChange {
        disposition: onboarding_disposition(change.disposition),
        before_index: change.before_index.map(|value| value as u64),
        after_index: change.after_index.map(|value| value as u64),
        fields: change.tag.fields,
        endpoint: change.tag.endpoint,
        role: onboarding_role(change.tag.role),
        restores: onboarding_capability(change.restores),
        removal_reason: change
            .removal_reason
            .unwrap_or(OnboardingRelayRemovalReason::None),
    }
}

fn repair_from_diff(
    event: Option<&NostrTransportEvent>,
    mode: OnboardingRelayRepairMode,
    diff: LosslessTagDiff<OnboardingRelayRemovalReason>,
) -> OnboardingRelayRepair {
    let content = event.map(|value| value.content.clone()).unwrap_or_default();
    OnboardingRelayRepair {
        mode,
        original_event_id: event.map(|value| value.id.clone()),
        original_content: content.clone(),
        proposed_content: content,
        before_tags: diff.before_tags.into_iter().map(onboarding_tag).collect(),
        after_tags: diff.after_tags.into_iter().map(onboarding_tag).collect(),
        changes: diff.changes.into_iter().map(onboarding_change).collect(),
    }
}

pub(super) fn relay_tag(step: OnboardingStep, fields: Vec<String>) -> OnboardingRelayTag {
    onboarding_tag(parse_relay_tag(list_kind(step), fields))
}

pub(super) fn tag_change(
    tag: &OnboardingRelayTag,
    disposition: OnboardingRelayTagDisposition,
    before_index: Option<usize>,
    after_index: Option<usize>,
    restores: OnboardingRelayCapability,
) -> OnboardingRelayTagChange {
    OnboardingRelayTagChange {
        disposition,
        before_index: before_index.map(|value| value as u64),
        after_index: after_index.map(|value| value as u64),
        fields: tag.fields.clone(),
        endpoint: tag.endpoint.clone(),
        role: tag.role,
        restores,
        removal_reason: OnboardingRelayRemovalReason::None,
    }
}

/// The declared routes a step's last check showed cannot serve their role,
/// by normalized endpoint. Only a deliberate policy answer counts: the relay
/// refused the declared-route check with `auth-required` or
/// `payment-required` while the client held the account's local key. A
/// timeout, an unreachable relay or another refusal can be an outage that
/// passes, so it never nominates a route for removal (mdk#3449).
pub(super) fn unusable_routes(
    findings: &[OnboardingFinding],
) -> BTreeMap<String, OnboardingRelayRemovalReason> {
    findings
        .iter()
        .filter(|finding| {
            finding.context == OnboardingFindingContext::DeclaredRoute && finding.local_key_held
        })
        .filter_map(|finding| {
            let reason = match finding.issue {
                OnboardingIssue::AuthenticationRequired => {
                    OnboardingRelayRemovalReason::AuthenticationRequired
                }
                OnboardingIssue::PaymentRequired => OnboardingRelayRemovalReason::PaymentRequired,
                _ => return None,
            };
            Some((relay_key(finding.endpoint.as_deref()?), reason))
        })
        .collect()
}

pub(super) fn manual_review(
    event: Option<&NostrTransportEvent>,
    before_tags: Vec<OnboardingRelayTag>,
) -> OnboardingRelayRepair {
    let parsed = before_tags
        .into_iter()
        .map(|tag| ParsedRelayTag {
            fields: tag.fields,
            endpoint: tag.endpoint,
            role: shared_role(tag.role),
        })
        .collect();
    repair_from_diff(
        event,
        OnboardingRelayRepairMode::ManualReview,
        LosslessTagDiff::retain_all(parsed),
    )
}

impl AccountSetup<'_> {
    /// `unusable` names declared routes to remove besides retired ones (see
    /// [`unusable_routes`]). With `removal_only`, the preview never adds a
    /// route: an unusable entry that is the list's last policy-allowed route
    /// for one of its roles stays, so a cleanup never empties a role.
    pub(super) fn minimal_relay_repair(
        &self,
        step: OnboardingStep,
        event: Option<&NostrTransportEvent>,
        defaults: &[String],
        unusable: &BTreeMap<String, OnboardingRelayRemovalReason>,
        removal_only: bool,
    ) -> (OnboardingRelayRepair, Vec<String>, Vec<String>) {
        let kind = list_kind(step);
        let before = event
            .map(|value| parse_relay_tags(kind, &value.tags))
            .unwrap_or_default();
        if event.is_some_and(|value| {
            value.kind != step.kind()
                || !validate_onboarding_record(value).is_empty()
                || value.created_at > unix_now_seconds() + FUTURE_CLOCK_SKEW
        }) {
            return (
                repair_from_diff(
                    event,
                    OnboardingRelayRepairMode::ManualReview,
                    LosslessTagDiff::retain_all(before),
                ),
                Vec::new(),
                Vec::new(),
            );
        }

        // Canonicalize unusable keys so persisted checkpoints written with
        // trailing-slash URL keys still match `canonical_relay_key`.
        let canonical_unusable: BTreeMap<String, OnboardingRelayRemovalReason> = unusable
            .iter()
            .map(|(endpoint, &reason)| (canonical_relay_key(endpoint), reason))
            .collect();

        let classifications = self.app().inner.relay_plane.classify_relay_endpoints(
            before
                .iter()
                .filter_map(|tag| tag.endpoint.clone())
                .collect(),
        );
        let policies: HashMap<String, RelayEndpointPolicy> = classifications
            .into_iter()
            .map(|classified| (classified.endpoint, classified.policy))
            .collect();
        let unusable_reason = |endpoint: &str| {
            (policies.get(endpoint) == Some(&RelayEndpointPolicy::Allowed))
                .then(|| {
                    canonical_unusable
                        .get(&canonical_relay_key(endpoint))
                        .copied()
                })
                .flatten()
        };

        // A removal-only preview keeps, in tag order, the first unusable
        // endpoint (with all its tags) that declares a role no allowed entry
        // left in the list declares, and removes the rest.
        let mut kept = HashSet::new();
        if removal_only {
            let mut covered = (false, false, false);
            let mut unusable_roles: HashMap<String, (bool, bool, bool)> = HashMap::new();
            for tag in before.iter().filter(|tag| tag.role != RelayTagRole::Other) {
                let Some(endpoint) = tag.endpoint.as_deref() else {
                    continue;
                };
                let (read, write, inbox) = tag.role.declared_roles();
                if unusable_reason(endpoint).is_some() {
                    let roles = unusable_roles
                        .entry(canonical_relay_key(endpoint))
                        .or_default();
                    *roles = (roles.0 || read, roles.1 || write, roles.2 || inbox);
                } else if policies.get(endpoint) == Some(&RelayEndpointPolicy::Allowed) {
                    covered = (covered.0 || read, covered.1 || write, covered.2 || inbox);
                }
            }
            for tag in before.iter().filter(|tag| tag.role != RelayTagRole::Other) {
                let Some(endpoint) = tag.endpoint.as_deref() else {
                    continue;
                };
                let key = canonical_relay_key(endpoint);
                let Some(&(read, write, inbox)) = unusable_roles.get(&key) else {
                    continue;
                };
                if (read && !covered.0) || (write && !covered.1) || (inbox && !covered.2) {
                    covered = (covered.0 || read, covered.1 || write, covered.2 || inbox);
                    kept.insert(key);
                }
            }
        }

        // Collect foreign `r` tags before moving `before` into the diff builder
        // (used below if an inbox event has no allowed `relay` tag yet).
        let r_urls: Vec<String> = if step == OnboardingStep::InboxRelays {
            before
                .iter()
                .filter(|tag| tag.fields.first().is_some_and(|name| name == "r"))
                .filter_map(|tag| tag.fields.get(1).cloned())
                .filter(|url| !url.trim().is_empty())
                .collect()
        } else {
            Vec::new()
        };

        let mut safe_endpoints = HashMap::new();
        let mut has_read = false;
        let mut has_write = false;
        let mut has_inbox = false;

        let mut builder =
            TagDiffBuilder::<OnboardingRelayRemovalReason>::with_removals(kind, before, |tag| {
                let endpoint = tag.endpoint.as_deref()?;
                let key = canonical_relay_key(endpoint);
                if let Some(reason) = unusable_reason(endpoint)
                    && !kept.contains(&key)
                {
                    return Some(reason);
                }
                match policies.get(endpoint) {
                    Some(RelayEndpointPolicy::Retired) => {
                        Some(OnboardingRelayRemovalReason::Retired)
                    }
                    // A route the direct dialer cannot use (unsafe, invalid,
                    // or unknown-marker) stays verbatim so lossless repair
                    // never forces a destructive reset (mdk#3727).
                    Some(RelayEndpointPolicy::Unsafe)
                    | Some(RelayEndpointPolicy::Invalid)
                    | None => None,
                    Some(RelayEndpointPolicy::Allowed) => {
                        safe_endpoints
                            .entry(key)
                            .or_insert_with(|| endpoint.to_owned());
                        let (read, write, inbox) = tag.role.declared_roles();
                        has_read |= read;
                        has_write |= write;
                        has_inbox |= inbox;
                        None
                    }
                }
            });

        let manual = |builder: TagDiffBuilder<OnboardingRelayRemovalReason>| {
            (
                repair_from_diff(
                    event,
                    OnboardingRelayRepairMode::ManualReview,
                    builder.into_retain_all(),
                ),
                Vec::new(),
                Vec::new(),
            )
        };
        if step == OnboardingStep::InboxRelays && safe_endpoints.len() > MAX_RELAYS {
            return manual(builder);
        }

        // Some clients write NIP-65 `r` tags into kind-10050 inbox lists.
        // When no allowed `relay` tag exists yet, copy the allowed `r`-tag URLs
        // into `relay` tags (still bounded by MAX_RELAYS for inbox activation).
        if step == OnboardingStep::InboxRelays && !has_inbox && !r_urls.is_empty() {
            let mut seen = HashSet::new();
            let mut copied = Vec::new();
            for classified in self
                .app()
                .inner
                .relay_plane
                .classify_relay_endpoints(r_urls)
            {
                if is_onion_relay(&classified.endpoint)
                    || classified.policy != RelayEndpointPolicy::Allowed
                {
                    continue;
                }
                let endpoint = classified.endpoint.trim().to_owned();
                let key = canonical_relay_key(&endpoint);
                if !canonical_unusable.contains_key(&key) && seen.insert(key) {
                    copied.push(endpoint);
                }
            }
            if copied.len() > MAX_RELAYS {
                return manual(builder);
            }
            for endpoint in copied {
                builder.push_added_tag(
                    kind.make_tag(endpoint, RelayCapability::Inbox),
                    RelayCapability::Inbox,
                );
                has_inbox = true;
            }
        }

        let missing_read = step == OnboardingStep::Relays && !has_read;
        let missing_write = step == OnboardingStep::Relays && !has_write;
        let missing_inbox = step == OnboardingStep::InboxRelays && !has_inbox;
        if missing_read || missing_write || missing_inbox {
            let allowed_defaults = self
                .app()
                .inner
                .relay_plane
                .classify_relay_endpoints(defaults.to_vec())
                .into_iter()
                .filter(|classified| classified.policy == RelayEndpointPolicy::Allowed)
                .map(|classified| classified.endpoint.trim().to_owned())
                // Never put back a route this preview treats as unusable.
                .filter(|endpoint| !canonical_unusable.contains_key(&canonical_relay_key(endpoint)))
                .collect::<Vec<_>>();
            let can_add_new = step == OnboardingStep::Relays || safe_endpoints.len() < MAX_RELAYS;
            let candidate = allowed_defaults
                .iter()
                .find_map(|endpoint| safe_endpoints.get(&canonical_relay_key(endpoint)))
                .or_else(|| can_add_new.then(|| allowed_defaults.first()).flatten());
            let Some(endpoint) = candidate else {
                return manual(builder);
            };
            let restores = if missing_inbox {
                RelayCapability::Inbox
            } else if missing_read && missing_write {
                RelayCapability::ReadAndWrite
            } else if missing_read {
                RelayCapability::Read
            } else {
                RelayCapability::Write
            };
            builder.push_added_tag(kind.make_tag(endpoint.clone(), restores), restores);
        }

        let diff = builder.finish();
        if diff.removed_count == 0 && diff.added_count == 0 {
            return (
                repair_from_diff(
                    event,
                    OnboardingRelayRepairMode::ManualReview,
                    LosslessTagDiff::retain_all(diff.before_tags),
                ),
                Vec::new(),
                Vec::new(),
            );
        }

        let (read_relays, write_relays) = diff.extract_read_write_relays(|endpoint| {
            policies.get(endpoint) == Some(&RelayEndpointPolicy::Invalid)
        });
        let mode = match (diff.removed_count > 0, diff.added_count > 0) {
            (true, true) => OnboardingRelayRepairMode::RemovalAndAdditive,
            (true, false) => OnboardingRelayRepairMode::RemovalOnly,
            (false, true) => OnboardingRelayRepairMode::Additive,
            (false, false) => unreachable!(),
        };
        (
            repair_from_diff(event, mode, diff),
            read_relays,
            write_relays,
        )
    }

    /// The preview `propose_onboarding_relay_repair` would show for `step`,
    /// and the unusable routes it was built from, or `Err` when the step
    /// accepts none. Local work only: no fetch, signature or publication.
    pub(super) fn relay_repair_preview(
        &self,
        c: &OnboardingCheckpoint,
        step: OnboardingStep,
    ) -> Result<RelayRepairPreview, AppError> {
        let state = &c.snapshot.steps[step.index()];
        let unusable = unusable_routes(&state.findings);
        // A step that passed offers only advice: removal of retired or
        // unusable declarations, never an added route.
        let passed = state.status == OnboardingStatus::Passed
            && (!unusable.is_empty()
                || state
                    .findings
                    .iter()
                    .any(|finding| finding.issue == OnboardingIssue::RetiredRelay));
        if !step.relay()
            || c.approved
            || c.auto_inbox.is_some()
            || c.snapshot
                .proposal
                .as_ref()
                .is_some_and(|proposal| proposal.step != step)
            || (!c.relay_step_editable(step) && !passed)
        {
            return Err(onboarding_error());
        }
        let (mut repair, mut read_relays, mut write_relays) = self.minimal_relay_repair(
            step,
            c.records[step.index()].as_ref(),
            c.options.defaults_for(step),
            &unusable,
            passed,
        );
        if passed && repair.mode != OnboardingRelayRepairMode::RemovalOnly {
            return Err(onboarding_error());
        }
        // Removing a retired or unusable declaration cannot make a timed-out
        // usable route complete inspection. Do not present that removal as an
        // approvable fix.
        if repair.mode == OnboardingRelayRepairMode::RemovalOnly
            && state
                .findings
                .iter()
                .any(|finding| finding.issue == OnboardingIssue::NoUsableRoute)
        {
            repair = manual_review(c.records[step.index()].as_ref(), repair.before_tags);
            read_relays.clear();
            write_relays.clear();
        }
        Ok(RelayRepairPreview {
            repair,
            read_relays,
            write_relays,
            unusable,
        })
    }

    /// Whether `step` should offer `RemoveUnusableRelays`: its preview is
    /// approvable and removes at least one declared entry.
    pub(super) fn relay_cleanup_available(
        &self,
        c: &OnboardingCheckpoint,
        step: OnboardingStep,
    ) -> bool {
        step.relay()
            && c.auto_inbox.is_none()
            && c.snapshot.proposal.is_none()
            && !c.snapshot.cancellation_pending
            && self.relay_repair_preview(c, step).is_ok_and(|preview| {
                preview.repair.mode != OnboardingRelayRepairMode::ManualReview
                    && preview
                        .repair
                        .changes
                        .iter()
                        .any(|change| change.disposition == OnboardingRelayTagDisposition::Removed)
            })
    }

    /// Prepare an exact, minimal relay repair without signing or publishing.
    /// When no lossless candidate exists, return a typed manual-review preview
    /// with no approval action; callers may open a prefilled manual editor.
    pub async fn propose_onboarding_relay_repair(
        &self,
        account_ref: &str,
        step: OnboardingStep,
    ) -> Result<OnboardingSnapshot, AppError> {
        let (account_id, attempt) = self.records().peek_onboarding_attempt(account_ref)?;
        let transaction = self.app().onboarding_transaction(&account_id);
        let _transaction = transaction.lock().await;
        let mut c = self
            .records()
            .onboarding_checkpoint(account_ref)?
            .ok_or_else(onboarding_error)?;
        self.require_captured_attempt(&c, attempt)?;
        let RelayRepairPreview {
            repair,
            read_relays,
            write_relays,
            unusable,
        } = self.relay_repair_preview(&c, step)?;
        let manual = repair.mode == OnboardingRelayRepairMode::ManualReview;
        let inconclusive = check_inconclusive(&c.snapshot.steps[step.index()].findings)
            || (step == OnboardingStep::Relays && self.nip65_exceeds_dial_cap(&c));
        // A typed preview replaces any earlier append-only editor proposal.
        c.append_relays = false;
        c.manual_relay_edit = false;
        c.snapshot.proposal = Some(OnboardingRepairProposal {
            step,
            revision: c
                .snapshot
                .revision
                .checked_add(1)
                .ok_or_else(onboarding_error)?,
            previous_event_id: repair.original_event_id.clone(),
            read_relays,
            write_relays,
            profile: None,
            follows: None,
            relay_repair: Some(repair),
            inconclusive,
            unusable_routes: if manual { BTreeMap::new() } else { unusable },
        });
        c.snapshot.steps[step.index()].actions = if manual {
            vec![OnboardingAction::EditRelays, OnboardingAction::CancelRepair]
        } else {
            vec![
                OnboardingAction::ApproveRepair,
                OnboardingAction::CancelRepair,
            ]
        };
        self.save_onboarding(&mut c)?;
        Ok(c.snapshot)
    }
}

pub(super) struct RelayRepairPreview {
    pub(super) repair: OnboardingRelayRepair,
    pub(super) read_relays: Vec<String>,
    pub(super) write_relays: Vec<String>,
    pub(super) unusable: BTreeMap<String, OnboardingRelayRemovalReason>,
}
