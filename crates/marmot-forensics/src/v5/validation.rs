use super::*;

fn require(ok: bool, rule: &'static str) -> Result<(), ContractError> {
    if ok {
        Ok(())
    } else {
        Err(ContractError::rule(rule))
    }
}
fn ordered_unique<T: Ord>(values: &[T]) -> bool {
    values.windows(2).all(|w| w[0] < w[1])
}

pub(super) fn validate(record: &RecordFields) -> Result<(), ContractError> {
    require(record.seq.get() > 0, "sequence must be positive")?;
    let has_group = record.group_ref.is_some();
    match &record.event {
        Event::Operational(e) => {
            validate_operational(&e.kind)?;
            require(
                has_group
                    || !matches!(
                        e.kind,
                        crate::audit::AuditEventKind::PendingCommitChanged { .. }
                            | crate::audit::AuditEventKind::SiblingRecoveryChanged { .. }
                    ),
                "a group-scoped operational row names its group",
            )?;
        }
        Event::AppUpdateOutcome(e) => {
            require(
                e.failure_stage.is_some() == e.failure_reason.is_some(),
                "app update failure stage and reason must be paired",
            )?;
            require(
                e.transaction != AppUpdateTransaction::Committed
                    || (e.compute != AppUpdateCompute::Failed && e.failure_stage.is_none()),
                "committed app update cannot carry a failure",
            )?;
        }
        Event::RuntimePublicationOutcome(e) => {
            require(!has_group, "runtime publication must be account-scoped")?;
            require(
                e.accepted_by_broadcast
                    .get()
                    .checked_add(e.no_subscribers.get())
                    == Some(e.attempted.get()),
                "broadcast attempt counts must partition actual sends",
            )?;
        }
        Event::RecordingSessionStarted(e) => {
            require(!has_group, "recording lifecycle must be account-scoped")?;
            require(
                e.limitations
                    == [
                        RecordingLimitation::BestEffortLocalWrites,
                        RecordingLimitation::NoCompletenessGuarantee,
                    ],
                "recording mode requires explicit known limitations",
            )?;
        }
        Event::RecordingSessionStopped(_) => {
            require(!has_group, "recording lifecycle must be account-scoped")?;
        }
        Event::RecordingCaptureLoss(e) => {
            require(!has_group, "recording lifecycle must be account-scoped")?;
            require(
                e.serialization_failed_attempts.get() > 0
                    || e.write_failed_attempts.get() > 0
                    || e.flush_failed_attempts.get() > 0,
                "capture loss requires an observed failed attempt",
            )?;
        }
        Event::WelcomePrepared(e) => {
            require(
                match e.mode {
                    Mode::Founding => matches!(e.basis, Basis::Founding { .. }),
                    Mode::Invite => !matches!(e.basis, Basis::Founding { .. }),
                },
                "preparation mode/basis mismatch",
            )?;
            match e.construction {
                Construction::Failed => {
                    require(
                        e.outer_event_ref.is_none() && e.retention == Retention::NotAttempted,
                        "failed construction cannot retain an artifact",
                    )?;
                    let valid_reason = match e.failure_stage {
                        Some(PreparationStage::Selection) => {
                            matches!(
                                e.reason,
                                Some(
                                    PreparationReason::NoUsableKeyPackage
                                        | PreparationReason::InternalFailed
                                        | PreparationReason::Unclassified
                                )
                            ) && e.key_package_event_ref.is_none()
                        }
                        Some(PreparationStage::Validation) => matches!(
                            e.reason,
                            Some(
                                PreparationReason::KeyPackageInvalid
                                    | PreparationReason::InternalFailed
                                    | PreparationReason::Unclassified
                            )
                        ),
                        Some(PreparationStage::Construction) => matches!(
                            e.reason,
                            Some(
                                PreparationReason::ConstructionFailed
                                    | PreparationReason::StorageFailed
                                    | PreparationReason::InternalFailed
                                    | PreparationReason::Unclassified
                            )
                        ),
                        _ => false,
                    };
                    require(valid_reason, "invalid preparation failure classification")?;
                }
                Construction::Constructed => {
                    require(
                        has_group
                            && e.outer_event_ref.is_some()
                            && e.key_package_event_ref.is_some(),
                        "constructed Nostr Welcome requires group and artifact links",
                    )?;
                    require(
                        e.mode != Mode::Invite || matches!(e.basis, Basis::Commit { .. }),
                        "constructed invite requires actual commit basis",
                    )?;
                    match e.retention {
                        Retention::Committed | Retention::NotAttempted => require(
                            e.failure_stage.is_none() && e.reason.is_none(),
                            "successful preparation cannot carry failure",
                        )?,
                        Retention::Failed | Retention::Unknown => require(
                            e.failure_stage == Some(PreparationStage::Retention)
                                && matches!(
                                    e.reason,
                                    Some(
                                        PreparationReason::RetentionFailed
                                            | PreparationReason::StorageFailed
                                            | PreparationReason::InternalFailed
                                            | PreparationReason::Unclassified
                                    )
                                ),
                            "invalid retention failure classification",
                        )?,
                    }
                }
            }
        }
        Event::WelcomePublishStarted(e) => {
            require(
                e.required_acks > 0,
                "required acknowledgments must be positive",
            )?;
            require(
                e.targets.len() <= MAX_ENDPOINTS && ordered_unique(&e.targets),
                "targets must be bounded, sorted and unique",
            )?;
            require(
                e.target_count.is_none_or(|n| n as usize >= e.targets.len()),
                "target count smaller than captured list",
            )?;
            require(
                !e.targets_complete || e.target_count == Some(e.targets.len() as u32),
                "complete target list needs exact total",
            )?;
            // A zero-target result belongs in not_started; omitted targets must be explicit.
            require(
                e.target_count != Some(0),
                "started publication needs a target",
            )?;
        }
        Event::WelcomePublishFinished(e) => {
            require(
                e.required_acks > 0,
                "required acknowledgments must be positive",
            )?;
            require(
                e.results.len() <= MAX_ENDPOINTS
                    && e.results
                        .windows(2)
                        .all(|w| w[0].endpoint_ref < w[1].endpoint_ref),
                "results must be bounded, sorted and endpoint-unique",
            )?;
            for result in &e.results {
                require(
                    match result.status {
                        EndpointStatus::Acknowledged => {
                            result.failure_kind.is_none()
                                && matches!(
                                    result.rejection_category,
                                    None | Some(RejectionCategory::Duplicate)
                                )
                        }
                        EndpointStatus::Failed => match result.failure_kind {
                            Some(EndpointFailureKind::NotExposed) => {
                                result.rejection_category.is_none()
                            }
                            Some(EndpointFailureKind::PossiblyExposed) => matches!(
                                result.rejection_category,
                                None | Some(RejectionCategory::Error)
                            ),
                            Some(EndpointFailureKind::RetryableUnavailable) => matches!(
                                result.rejection_category,
                                None | Some(
                                    RejectionCategory::RateLimited
                                        | RejectionCategory::AuthRequired
                                )
                            ),
                            Some(EndpointFailureKind::TerminalRejected) => matches!(
                                result.rejection_category,
                                Some(
                                    RejectionCategory::Pow
                                        | RejectionCategory::Blocked
                                        | RejectionCategory::Invalid
                                        | RejectionCategory::Unsupported
                                        | RejectionCategory::Restricted
                                )
                            ),
                            None => false,
                        },
                    },
                    "invalid endpoint result",
                )?;
            }
            let captured_acks = e
                .results
                .iter()
                .filter(|r| r.status == EndpointStatus::Acknowledged)
                .count() as u32;
            require(
                e.accepted_this_attempt_count
                    .is_none_or(|n| n >= captured_acks)
                    && (!e.results_complete
                        || e.accepted_this_attempt_count == Some(captured_acks)),
                "current acknowledgment count inconsistent with results",
            )?;
            require(
                e.accepted_total_count.is_none_or(|total| {
                    e.accepted_this_attempt_count
                        .is_none_or(|current| total >= current)
                }),
                "cumulative acknowledgments smaller than current attempt",
            )?;
            require(
                match e.policy {
                    Policy::Met => e.accepted_total_count.is_some_and(|n| n >= e.required_acks),
                    Policy::Unmet => e.accepted_total_count.is_some_and(|n| n < e.required_acks),
                    Policy::Unknown => true,
                },
                "policy contradicts acknowledgment counts",
            )?;
            require(
                e.results_complete || e.policy != Policy::Unmet,
                "incomplete endpoint results cannot establish unmet policy",
            )?;
            require(
                e.retained_state != RetainedState::Completed || e.policy == Policy::Met,
                "completed obligation requires met policy",
            )?;
        }
        Event::WelcomePublishNotStarted(_) => {}
        Event::WelcomeWithdrawn(e) => {
            require(has_group, "a withdrawn Welcome names its group")?;
            require(
                e.oversized_size_class.is_some()
                    == matches!(
                        e.reason,
                        WithdrawalReason::WelcomeTooLarge | WithdrawalReason::CommitTooLarge
                    ),
                "an oversized size class goes with a too-large reason only",
            )?;
        }
        Event::WelcomeEventSize(_) => {
            require(has_group, "a Welcome's size row names its group")?;
        }
        Event::WelcomeObserved(e) => {
            require(
                e.acquisition != Acquisition::LocalReplay
                    || (e.endpoint_ref.is_none() && e.fetch_id.is_none()),
                "local replay is not fresh network acquisition",
            )?;
        }
        Event::WelcomeUnwrapped(e) => {
            require(
                match e.result {
                    UnwrapResult::Validated => e.rumor_event_ref.is_some() && e.reason.is_none(),
                    UnwrapResult::Rejected => {
                        e.rumor_event_ref.is_none()
                            && e.key_package_event_ref.is_none()
                            && matches!(
                                e.reason,
                                Some(
                                    UnwrapReason::WrongRecipient
                                        | UnwrapReason::InvalidSignature
                                        | UnwrapReason::InvalidEncoding
                                )
                            )
                    }
                    UnwrapResult::Failed => {
                        e.rumor_event_ref.is_none()
                            && e.key_package_event_ref.is_none()
                            && matches!(
                                e.reason,
                                Some(
                                    UnwrapReason::UnwrapFailed
                                        | UnwrapReason::InternalFailed
                                        | UnwrapReason::Unclassified
                                )
                            )
                    }
                },
                "unwrap result contradicts validated provenance",
            )?;
        }
        Event::WelcomeJoinFinished(e) => {
            if e.result == JoinResult::Joined {
                require(
                    has_group
                        && e.epoch.is_some()
                        && e.engine_commit == EngineCommit::Committed
                        && e.reason.is_none(),
                    "joined requires committed scoped state",
                )?;
            } else {
                require(
                    e.engine_commit != EngineCommit::Committed,
                    "non-join cannot claim join commit",
                )?;
                let classified = match e.result {
                    JoinResult::Duplicate => {
                        e.reason == Some(JoinReason::Duplicate)
                            && e.engine_commit == EngineCommit::NotAttempted
                    }
                    JoinResult::Deferred => {
                        e.reason == Some(JoinReason::RejoinConfirmationRequired)
                    }
                    JoinResult::Rejected => matches!(
                        e.reason,
                        Some(
                            JoinReason::WrongRecipient
                                | JoinReason::InvalidSignature
                                | JoinReason::InvalidEncoding
                                | JoinReason::UnsupportedFeature
                                | JoinReason::AuthorizationFailed
                                | JoinReason::MissingKeyPackage
                                | JoinReason::Unclassified
                        )
                    ),
                    JoinResult::Failed => matches!(
                        e.reason,
                        Some(
                            JoinReason::StorageFailed
                                | JoinReason::InternalFailed
                                | JoinReason::Unclassified
                        )
                    ),
                    JoinResult::Joined => unreachable!(),
                };
                require(classified, "invalid join reason")?;
            }
        }
        Event::AppGroupUpdateFinished(e) => {
            require(has_group, "app update requires group")?;
            if e.checkpoint == Checkpoint::Committed {
                require(
                    e.compute != Compute::Failed && e.reason.is_none(),
                    "app commit contradicts computation failure",
                )?;
                require(
                    e.cause != UpdateCause::InviteConfirmation
                        || e.invite_state == InviteState::Accepted,
                    "confirmation commit requires accepted app state",
                )?;
            } else {
                require(
                    e.invite_state == InviteState::Unknown,
                    "uncommitted app update cannot assert invite state",
                )?;
                require(
                    (e.compute != Compute::Failed
                        && e.checkpoint != Checkpoint::FailedBeforeCommit)
                        || e.reason.is_some(),
                    "app failure requires classified reason",
                )?;
            }
        }
        Event::GroupBaseline(e) => {
            require(has_group, "baseline requires group")?;
            require(
                e.members.len() <= MAX_MEMBERS
                    && e.members
                        .windows(2)
                        .all(|w| w[0].member_ref < w[1].member_ref),
                "members must be bounded, sorted and unique",
            )?;
            require(
                e.member_count.is_none_or(|n| n as usize >= e.members.len()),
                "member count smaller than captured list",
            )?;
            require(
                !e.members_complete || e.member_count == Some(e.members.len() as u32),
                "complete membership requires exact count",
            )?;
            require(
                e.limitations.len() <= 5
                    && e.limitations
                        .iter()
                        .enumerate()
                        .all(|(i, v)| !e.limitations[..i].contains(v)),
                "duplicate baseline limitation",
            )?;
            require(
                e.members.iter().all(|m| m.admin.is_some())
                    || e.limitations.contains(&Limitation::AdminPolicyUnavailable),
                "unknown admin flags need explicit limitation",
            )?;
            require(
                e.epoch.is_some() || e.limitations.contains(&Limitation::StateUnavailable),
                "unknown epoch needs explicit limitation",
            )?;
            require(
                !(e.limitations.contains(&Limitation::MemberLimit)
                    || e.limitations.contains(&Limitation::ByteLimit))
                    || !e.members_complete,
                "truncated baseline cannot claim complete membership",
            )?;
            match e.capture {
                Capture::Complete => require(
                    e.epoch.is_some()
                        && e.members_complete
                        && e.member_count.is_some_and(|n| n > 0)
                        && e.limitations.is_empty()
                        && e.members.iter().all(|m| m.admin.is_some()),
                    "invalid complete baseline",
                )?,
                Capture::Partial => require(
                    !e.limitations.is_empty(),
                    "partial baseline needs limitation",
                )?,
                Capture::Failed => require(
                    e.members.is_empty()
                        && e.epoch.is_none()
                        && e.member_count.is_none()
                        && !e.members_complete
                        && e.limitations.contains(&Limitation::StateUnavailable)
                        && matches!(e.basis, Basis::Unavailable { .. }),
                    "failed baseline cannot invent state",
                )?,
            }
            require(
                e.reason != BaselineReason::Joined || e.cause_outer_event_ref.is_some(),
                "join baseline requires Welcome cause",
            )?;
        }
        Event::GroupBaselineInventory(e) => {
            require(!has_group, "baseline inventory is account-scoped")?;
            require(
                matches!(
                    e.reason,
                    BaselineReason::Opened | BaselineReason::AuditEnabled
                ),
                "baseline inventory reason must be opened or audit enabled",
            )?;
            match (
                e.eligible_group_count,
                e.selected_group_count,
                e.omitted_by_limit_count,
                e.failed_read_count,
            ) {
                (Some(eligible), Some(selected), Some(omitted), Some(failed)) => {
                    require(
                        selected == eligible.min(64)
                            && selected.checked_add(omitted) == Some(eligible)
                            && failed <= selected,
                        "invalid baseline inventory counts",
                    )?;
                }
                (None, None, None, None) => {}
                _ => return Err(ContractError::rule("partial baseline inventory counts")),
            }
        }
        Event::GroupAddedLeaves(e) => {
            require(has_group, "added leaves require group")?;
            require(
                e.members.len() <= MAX_MEMBERS
                    && e.members
                        .windows(2)
                        .all(|w| w[0].member_ref < w[1].member_ref),
                "members must be bounded, sorted and unique",
            )?;
            require(
                e.members_complete || e.members.len() == MAX_MEMBERS,
                "incomplete added leaves must stop at the member limit",
            )?;
        }
    }
    Ok(())
}

/// Cross-field rules for the v5-only recovery kinds that JSON Schema cannot
/// express: bounded reference lists agree with their exact counts and
/// truncation flags, and partitioned counters add up.
fn validate_operational(kind: &crate::audit::AuditEventKind) -> Result<(), ContractError> {
    use crate::audit::{
        AuditEventKind, RECOVERY_AUDIT_MAX_ENDPOINTS, RECOVERY_AUDIT_MAX_OBLIGATIONS,
        RecoveryGoalBound, RecoveryPassOutcome,
    };
    let listed = |len: usize, count: u64, truncated: bool, max: usize| {
        let len = len as u64;
        len <= max as u64 && len <= count && truncated == (len < count)
    };
    match kind {
        AuditEventKind::RecoveryNeedChanged {
            cause,
            charged,
            bound,
            floor_secs,
            ..
        } => {
            require(
                *cause != crate::audit::RecoveryObligationCause::SubscriptionReplay
                    || charged.is_none(),
                "native replay admission cannot charge notification or delivery loss",
            )?;
            require(
                *cause != crate::audit::RecoveryObligationCause::UnprovenHistory
                    || (charged.is_none() && bound.is_none()),
                "an unproven-history notice charges no loss and bounds no goal",
            )?;
            require(
                floor_secs.is_some() == (*bound == Some(RecoveryGoalBound::Floor)),
                "recovery goal floor must accompany a floor bound",
            )
        }
        AuditEventKind::RecoveryAttemptStarted {
            causes,
            obligation_count,
            obligation_ids,
            obligations_truncated,
            endpoint_count,
            relay_urls,
            endpoints_truncated,
            window_since_secs,
            window_until_secs,
            ..
        } => {
            require(
                ordered_unique(causes),
                "recovery causes must be sorted and unique",
            )?;
            require(
                listed(
                    obligation_ids.len(),
                    *obligation_count,
                    *obligations_truncated,
                    RECOVERY_AUDIT_MAX_OBLIGATIONS,
                ),
                "recovery obligation list must match its count and truncation",
            )?;
            require(
                listed(
                    relay_urls.len(),
                    *endpoint_count,
                    *endpoints_truncated,
                    RECOVERY_AUDIT_MAX_ENDPOINTS,
                ),
                "recovery endpoint list must match its count and truncation",
            )?;
            require(
                match (window_since_secs, window_until_secs) {
                    (Some(since), Some(until)) => since <= until,
                    _ => true,
                },
                "recovery window must not be inverted",
            )
        }
        AuditEventKind::RecoveryAttemptFinished {
            outcome,
            error_kind,
            routes_compared,
            routes_certified,
            routes_uncertified,
            relays_failed,
            relays_incomplete,
            relay_outcomes,
            ..
        } => {
            require(
                routes_certified.checked_add(*routes_uncertified) == Some(*routes_compared),
                "certified and uncertified routes must partition compared routes",
            )?;
            require(
                error_kind.is_some() == (*outcome == RecoveryPassOutcome::Failed),
                "only a failed recovery pass carries an error kind",
            )?;
            require(
                relays_incomplete <= relays_failed,
                "incomplete relays are a subset of failed relays",
            )?;
            require(
                u64::try_from(relay_outcomes.len()).is_ok_and(|listed| {
                    listed <= (*relays_failed).min(RECOVERY_AUDIT_MAX_ENDPOINTS as u64)
                }),
                "recovery relay outcomes cannot outnumber failed relays or the bound",
            )?;
            require(
                relay_outcomes
                    .iter()
                    .map(|relay| relay.relay_url.as_str())
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
                    == relay_outcomes.len(),
                "recovery relay outcomes must name each relay once",
            )?;
            require(
                relay_outcomes.iter().all(|relay| {
                    relay.routes > 0
                        && relay.refusal_category.is_some()
                            == (relay.failure == crate::audit::RecoveryRelayFailure::NegErr)
                }),
                "a recovery relay outcome failed a route and carries a category only for NEG-ERR",
            )
        }
        AuditEventKind::RecoveryObligationReassessed {
            cause,
            verdict,
            progress,
            scopes_total,
            scopes_certified,
            ..
        } => {
            if *cause == crate::audit::RecoveryObligationCause::SubscriptionReplay {
                require(
                    *scopes_certified == 0
                        && *verdict != crate::audit::RecoveryObligationVerdict::ClosedBelowWindow
                        && *progress != Some(crate::audit::RecoveryScopeProgress::WindowCertified),
                    "native replay admission cannot certify history or a retained window",
                )?;
            }
            require(
                scopes_certified <= scopes_total,
                "certified scopes cannot exceed the obligation's scopes",
            )
        }
        AuditEventKind::SubscriptionEoseRepaired {
            awaiting_relays,
            complete_relays,
            reissued_relays,
            reissued_earlier_relays,
            failed_relays,
            follow_up_scheduled,
            trigger,
            lags,
            ..
        } => {
            require(
                (*trigger == crate::audit::EoseRepairTrigger::FollowUp) == (*lags == 0),
                "a follow-up pass folds in no lag, and a lag pass folds in at least one",
            )?;
            require(
                [
                    complete_relays,
                    reissued_relays,
                    reissued_earlier_relays,
                    failed_relays,
                ]
                .into_iter()
                .try_fold(0_u64, |sum, count| sum.checked_add(*count))
                .is_some_and(|sum| sum <= *awaiting_relays),
                "repaired relay outcomes cannot exceed the relays awaiting EOSE",
            )?;
            require(
                !*follow_up_scheduled || *failed_relays > 0,
                "a follow-up repair needs a failed relay",
            )
        }

        AuditEventKind::SubscriptionRefused { refusals, dropped } => {
            let limit = crate::audit::SUBSCRIPTION_REFUSAL_AUDIT_MAX_ENTRIES;
            require(
                !refusals.is_empty() && refusals.len() <= limit,
                "a refusal row lists between one and the bounded number of refusals",
            )?;
            require(
                refusals.iter().all(|refusal| refusal.count > 0),
                "every listed refusal happened at least once",
            )?;
            require(
                *dropped == 0 || refusals.len() == limit,
                "refusals are shed only once the bound is full",
            )
        }
        AuditEventKind::RecoveryRunnerPaused { pauses, .. } => {
            require(*pauses > 0, "a pause row counts its own pause")
        }
        AuditEventKind::RecoveryRunnerFetched {
            route_kind,
            best_effort,
            fetch,
            purpose,
            probe,
            ranges,
            owed_secs,
            owed_since_secs,
            owed_until_secs,
            ..
        } => {
            use crate::audit::{RecoveryRunnerFetch, RecoveryRunnerPurpose, RecoveryRunnerRoute};
            require(
                *ranges > 0 && owed_since_secs <= owed_until_secs,
                "a runner fetch plans at least one range in an ordered window",
            )?;
            require(
                *owed_secs > 0 && *owed_secs - 1 <= owed_until_secs - owed_since_secs,
                "a runner fetch owes at least a second and no more than its window",
            )?;
            require(
                !(*probe && *best_effort),
                "a best-effort relay keeps no retry state to probe",
            )?;
            require(
                *purpose != RecoveryRunnerPurpose::Recheck
                    || (*fetch == RecoveryRunnerFetch::Compare && !*best_effort),
                "a re-check compares on a required relay",
            )?;
            require(
                *route_kind != RecoveryRunnerRoute::Inbox || *fetch == RecoveryRunnerFetch::Compare,
                "the inbox is only ever compared",
            )
        }
        AuditEventKind::RecoveryRunnerRaced { raced, .. } => {
            require(*raced > 0, "a raced row counts at least one race")
        }
        AuditEventKind::RecoveryRunnerHeld {
            relay_url,
            held_frames,
            cooldown_until_secs,
            ..
        } => {
            require(*held_frames > 0, "a hold is of at least one frame")?;
            require(
                relay_url.is_some() || cooldown_until_secs.is_none(),
                "an ended hold waits on no cooldown",
            )
        }
        AuditEventKind::RecoveryRunnerChanged {
            change,
            route_kind,
            obligation_id,
            relay_url,
            break_reason,
            park_revision,
            units,
            remainder_since_secs,
            remainder_until_secs,
        } => {
            use crate::audit::RecoveryRunnerChange as C;
            let route = route_kind.is_some() && obligation_id.is_some();
            let unrouted = route_kind.is_none() && obligation_id.is_none();
            let parked = matches!(change, C::Broken | C::ProbeFailed);
            let remainder = matches!(change, C::RemainderParked | C::RemainderWidened);
            let counted = matches!(
                change,
                C::CapsRearmed | C::RepairRearmed | C::RetiredGone | C::Reopened
            );
            require(
                match change {
                    C::Broken | C::ProbeFailed | C::Rearmed => route && relay_url.is_some(),
                    C::CapsRearmed => unrouted && relay_url.is_some(),
                    C::RepairRearmed | C::Reopened => unrouted && relay_url.is_none(),
                    C::RetiredGone
                    | C::Suspended
                    | C::Resumed
                    | C::RemainderParked
                    | C::RemainderWidened => route && relay_url.is_none(),
                },
                "a runner change names exactly the route and relay its change is about",
            )?;
            require(
                break_reason.is_some() == parked,
                "only a broken or re-parked unit carries a break reason",
            )?;
            require(
                park_revision.is_some() == (parked || remainder),
                "only a park carries its revision",
            )?;
            require(
                units.is_some() == counted && units.is_none_or(|units| units > 0),
                "only an aggregate change counts its units, at least one",
            )?;
            require(
                match (remainder_since_secs, remainder_until_secs) {
                    (Some(since), Some(until)) => remainder && since <= until,
                    (None, None) => !remainder,
                    _ => false,
                },
                "only a remainder change carries its ordered range",
            )
        }
        AuditEventKind::AttachmentUploadOutcome {
            endpoint_url,
            stage,
            outcome,
            failure_category,
            http_status_class,
            ..
        } => {
            use crate::audit::{AttachmentUploadStage, AttachmentUploadStatus, HttpStatusClass};
            require(
                failure_category.is_some() == (*outcome == AttachmentUploadStatus::Failed),
                "a failed upload names its failure category; a succeeded upload carries none",
            )?;
            require(
                http_status_class.is_none()
                    || matches!(
                        stage,
                        AttachmentUploadStage::Http | AttachmentUploadStage::Verify
                    ),
                "an upload HTTP status class applies only to http or verify stages",
            )?;
            require(
                *outcome != AttachmentUploadStatus::Succeeded
                    || (matches!(
                        stage,
                        AttachmentUploadStage::Http | AttachmentUploadStage::Verify
                    ) && http_status_class.is_none_or(|c| c == HttpStatusClass::Status2xx)),
                "a succeeded upload must settle at http or verify with a 2xx status if present",
            )?;
            require(
                *stage != AttachmentUploadStage::Encrypt || endpoint_url.is_none(),
                "an encrypt-stage upload outcome carries no endpoint",
            )
        }
        AuditEventKind::AttachmentDownloadOutcome {
            outcome,
            failure_category,
            http_status_class,
            ..
        } => {
            use crate::audit::{AttachmentDownloadStatus, HttpStatusClass};
            require(
                failure_category.is_some() == (*outcome != AttachmentDownloadStatus::Completed),
                "a completed download carries no failure category; failures and blocks name theirs",
            )?;
            require(
                *outcome != AttachmentDownloadStatus::Completed
                    || http_status_class.is_none_or(|c| c == HttpStatusClass::Status2xx),
                "a completed download cannot carry a non-2xx HTTP status class",
            )
        }
        _ => Ok(()),
    }
}
