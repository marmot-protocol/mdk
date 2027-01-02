//! Durable persistence, dedup classification, and stored-message state
//! transitions for the ingest/send paths of [`Engine`].

use super::content_dedup_id;
use crate::engine::Engine;
use cgka_traits::engine::GroupEvent;
use cgka_traits::error::EngineError;
use cgka_traits::ingest::{InboundResourceLimit, IngestOutcome, InputRejectionCategory};
use cgka_traits::message::{
    DeferredMessageMetadata, DeferredPeelLifecycle, MessageRecord, MessageState,
    OwnApplicationConvergenceStamp, StoredMessagePayload, UnsealedWelcomeOrigin,
};
use cgka_traits::ratchet_tree_reference::{OutboundRatchetTreeBlobState, PendingRatchetTreeRef};
use cgka_traits::storage::{LeaveRequest, StorageError, StorageProvider};
use cgka_traits::transport::{Timestamp, TransportEnvelope, TransportMessage};
use cgka_traits::types::{EpochId, GroupId, MessageId};
use sha2::{Digest, Sha256};

/// The local id of the Welcome staged for `key_package_ref` by `origin` (its
/// Commit's transport id, or a create's group id), which keys its unsealed row
/// until binding replaces it with the sealed transport id. Never a transport id.
pub(crate) fn welcome_local_id(origin: &[u8], key_package_ref: &[u8]) -> MessageId {
    let mut hasher = Sha256::new();
    hasher.update(b"mdk/unsealed-welcome/v1");
    hasher.update((origin.len() as u32).to_be_bytes());
    hasher.update(origin);
    hasher.update(key_package_ref);
    MessageId::new(hasher.finalize().to_vec())
}

fn fresh_deferred_peel_lifecycle(
    now: crate::convergence_clock::ConvergenceTime,
    convergence_clock_instance_id: u64,
    deferred_peel_residence_ms: u64,
) -> DeferredPeelLifecycle {
    DeferredPeelLifecycle {
        first_observed_wall_ms: now.wall_ms,
        wall_high_water_ms: now.wall_ms,
        clock_instance_id: convergence_clock_instance_id,
        residence_deadline_monotonic_ms: now
            .monotonic_ms
            .saturating_add(deferred_peel_residence_ms),
        residence_deadline_wall_ms: now.wall_ms.saturating_add(deferred_peel_residence_ms),
        distinct_context_attempts: 0,
        last_context_fingerprint: None,
        live_context_attempts: 0,
        last_live_context_fingerprint: None,
    }
}

/// Durable deferred-row cleanup for local termination and disband:
/// flip every `PeelDeferred` row of a terminal group to `Failed` and hand back
/// what was retired, for the caller's in-memory reconciliation. Takes `&S` so
/// it runs inside the caller's storage transaction.
///
/// Terminal groups cannot enter the convergence sweep, so their deferred rows
/// must release account capacity here. Failed rows remain failed if a removed
/// copy is later restored, matching discarded outbound intents.
///
/// All rows flip or none do, and that is a contract on the caller: run this
/// inside the disband settlement or local termination transaction. Without one,
/// each write autocommits, so a mid-loop failure would leave earlier rows
/// durably `Failed` while the error skips the in-memory release: those rows
/// would keep their capacity slot with no transition audit, and a retry
/// enumerates only `PeelDeferred` rows so it would never revisit them. Inside
/// a transaction a failed retire instead leaves every row `PeelDeferred` for
/// the next pass, and nothing is ever charged without its audit row.
///
/// Enumerates metadata, never payloads: this runs inside the disband write
/// transaction, where loading up to `MAX_PEEL_DEFERRED_BYTES_PER_GROUP` of
/// ciphertext nobody reads would be copied and held across the commit.
#[must_use = "every returned row still owes its in-memory capacity slot; pass \
              them to Engine::release_retired_deferred_peel_rows once the \
              durable flip is committed, or the group's deferred-peel budget \
              stays charged for the rest of this engine incarnation"]
pub(crate) fn fail_deferred_peel_rows_in_terminal_group<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
) -> Result<Vec<DeferredMessageMetadata>, EngineError> {
    let retired = storage.list_deferred_message_metadata(group_id)?;
    for row in &retired {
        storage.update_message_state(&row.id, MessageState::Failed)?;
    }
    Ok(retired)
}

/// Promote or retire the non-deliverable Welcome artifacts produced beside one
/// staged invite commit, sibling Welcomes among them.
///
/// Normal publish resolution supplies the exact origin commit id, so another
/// staged or stale Welcome at the same group epoch cannot be promoted with the
/// current commit. Raw Welcome rows at this exact epoch came from a legacy
/// binary and cannot be coupled to the surviving commit; retire them rather
/// than risk delivering an orphan. Cold compatibility rollback may pass `None`
/// to retire every still-staged artifact at that source epoch.
pub(crate) fn transition_staged_invite_welcomes<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    source_epoch: EpochId,
    origin_commit_id: Option<&MessageId>,
    state: MessageState,
    now: Timestamp,
    retention_secs: u64,
) -> Result<(), EngineError> {
    debug_assert!(matches!(state, MessageState::Sent | MessageState::Failed));
    for mut record in storage.list_messages(group_id, source_epoch)? {
        if record.epoch != source_epoch || record.state != MessageState::Sent {
            continue;
        }
        let payload = StoredMessagePayload::decode(&record.payload)
            .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
        // Cold rollback can also find a legacy founding Add that stopped
        // before its first fanout. Its unsealed rows were never published.
        if origin_commit_id.is_none()
            && state == MessageState::Failed
            && matches!(
                payload,
                StoredMessagePayload::UnsealedWelcome {
                    origin: UnsealedWelcomeOrigin::LegacyCreate,
                    ..
                }
            )
        {
            storage.delete_message(&record.id)?;
            continue;
        }
        // External-reference Welcomes stay unsealed until their Add Commit
        // confirms (so release-time `available_until` can be stamped cleanly),
        // promoting to `ConfirmedCommit` on confirm and `Failed` on rollback.
        // Inline `StagedCommit` Welcomes bind before Commit publish, so any
        // unsealed inline row left here was never sent.
        if let StoredMessagePayload::UnsealedWelcome {
            welcome,
            origin: UnsealedWelcomeOrigin::StagedCommit(cid),
            key_package_ref,
            deliver_until,
            key_package_event_id,
            expiry,
            ratchet_tree_pending,
        } = &payload
        {
            if ratchet_tree_pending.is_some()
                && state == MessageState::Sent
                && origin_commit_id.is_some_and(|expected| expected == cid)
            {
                record.payload = StoredMessagePayload::UnsealedWelcome {
                    welcome: welcome.clone(),
                    origin: UnsealedWelcomeOrigin::ConfirmedCommit(cid.clone()),
                    key_package_ref: key_package_ref.clone(),
                    deliver_until: *deliver_until,
                    key_package_event_id: key_package_event_id.clone(),
                    expiry: *expiry,
                    ratchet_tree_pending: *ratchet_tree_pending,
                }
                .encode()
                .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
                record.state = MessageState::Sent;
            } else {
                record.state = MessageState::Failed;
            }
            storage.put_message(&record)?;
            continue;
        }
        if let Some(message) = payload.as_raw_transport()
            && matches!(message.envelope, TransportEnvelope::Welcome { .. })
        {
            record.state = MessageState::Failed;
            storage.put_message(&record)?;
            continue;
        }
        if let StoredMessagePayload::StagedSiblingWelcome {
            welcome,
            origin_commit_id: staged_origin_commit_id,
            key_package_ref,
            deliver_until,
        } = &payload
        {
            record.state = if origin_commit_id
                .is_some_and(|expected| expected != staged_origin_commit_id)
            {
                MessageState::Failed
            } else {
                let final_welcome = if state == MessageState::Sent
                    && let Some(blob) = storage.find_outbound_ratchet_tree_blob_by_commit(
                        group_id,
                        staged_origin_commit_id,
                    )?
                    && !blob.locators.is_empty()
                    && blob.state != OutboundRatchetTreeBlobState::Condemned
                {
                    let until = now.0.saturating_add(retention_secs);
                    let mut sibling = crate::private_key_packages::SiblingWelcome::decode(welcome)?;
                    sibling.ratchet_tree = Some(
                        blob.to_reference(until)
                            .map_err(|error| EngineError::Backend(error.into()))?,
                    );
                    storage.release_ratchet_tree_blob(&blob.blob_sha256, now.0, until)?;
                    sibling.encode()?
                } else {
                    welcome.clone()
                };
                record.payload = StoredMessagePayload::outbound_sibling_welcome(
                    final_welcome,
                    key_package_ref.clone(),
                    *deliver_until,
                    None,
                    cgka_traits::message::SiblingWelcomeOrigin::ConfirmedCommit(
                        staged_origin_commit_id.clone(),
                    ),
                )
                .encode()
                .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
                state
            };
            storage.put_message(&record)?;
            continue;
        }
        if let StoredMessagePayload::StagedSiblingRecoveryWelcome {
            recovery_welcome,
            origin_commit_id: staged_origin_commit_id,
            key_package_ref,
            deliver_until,
        } = &payload
        {
            record.state = if origin_commit_id
                .is_some_and(|expected| expected != staged_origin_commit_id)
            {
                MessageState::Failed
            } else if state == MessageState::Sent {
                // `marmot#574`: if `grant.key_package`'s `Lifetime.not_after`
                // (`deliver_until`) passed before release, MUST NOT release
                // `recovery_welcome` and MUST condemn/delete any uploaded tree
                // blob under ordinary custody rules.
                if now >= *deliver_until {
                    crate::ratchet_tree_custody::condemn_blob_for_commit(
                        storage,
                        group_id,
                        staged_origin_commit_id,
                        "kp_expired_before_release",
                        true,
                        now.0,
                    )?;
                    record.state = MessageState::Failed;
                    storage.put_message(&record)?;
                    continue;
                }
                let blob_opt = storage
                    .find_outbound_ratchet_tree_blob_by_commit(group_id, staged_origin_commit_id)?;
                match blob_opt {
                    Some(blob)
                        if blob.locators.is_empty()
                            || blob.state == OutboundRatchetTreeBlobState::Condemned =>
                    {
                        // External-reference recovery Welcome has no usable
                        // tree locators: refuse to promote an unjoinable
                        // tree-less Welcome.
                        MessageState::Failed
                    }
                    Some(blob) => {
                        let until = now.0.saturating_add(retention_secs);
                        let Ok(recovery_json) = std::str::from_utf8(recovery_welcome) else {
                            record.state = MessageState::Failed;
                            storage.put_message(&record)?;
                            continue;
                        };
                        let Ok(mut decoded) =
                            crate::sibling_recovery::SiblingRecoveryMessage::decode(recovery_json)
                        else {
                            record.state = MessageState::Failed;
                            storage.put_message(&record)?;
                            continue;
                        };
                        let crate::sibling_recovery::SiblingRecoveryMessage::RecoveryWelcome(
                            ref mut rw,
                        ) = decoded
                        else {
                            record.state = MessageState::Failed;
                            storage.put_message(&record)?;
                            continue;
                        };
                        rw.ratchet_tree = Some(
                            blob.to_reference(until)
                                .map_err(|error| EngineError::Backend(error.into()))?,
                        );
                        storage.release_ratchet_tree_blob(&blob.blob_sha256, now.0, until)?;
                        record.payload = StoredMessagePayload::outbound_sibling_recovery_welcome(
                            decoded.encode()?.into_bytes(),
                            key_package_ref.clone(),
                            *deliver_until,
                            None,
                            cgka_traits::message::SiblingWelcomeOrigin::ConfirmedCommit(
                                staged_origin_commit_id.clone(),
                            ),
                        )
                        .encode()
                        .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
                        MessageState::Sent
                    }
                    None => {
                        record.payload = StoredMessagePayload::outbound_sibling_recovery_welcome(
                            recovery_welcome.clone(),
                            key_package_ref.clone(),
                            *deliver_until,
                            None,
                            cgka_traits::message::SiblingWelcomeOrigin::ConfirmedCommit(
                                staged_origin_commit_id.clone(),
                            ),
                        )
                        .encode()
                        .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
                        MessageState::Sent
                    }
                }
            } else {
                MessageState::Failed
            };
            storage.put_message(&record)?;
            continue;
        }
        let Some((message, staged_origin_commit_id)) = payload.as_staged_invite_welcome() else {
            continue;
        };
        if !matches!(message.envelope, TransportEnvelope::Welcome { .. }) {
            continue;
        }
        if origin_commit_id.is_some_and(|expected| expected != staged_origin_commit_id) {
            record.state = MessageState::Failed;
            storage.put_message(&record)?;
            continue;
        }
        record.payload = StoredMessagePayload::outbound_welcome(
            message.clone(),
            Some(staged_origin_commit_id.clone()),
            payload.welcome_key_package_ref().map(<[u8]>::to_vec),
            payload.welcome_deliver_until(),
        )
        .with_key_package_event_id(payload.welcome_key_package_event_id().cloned())
        .with_ratchet_tree_blob_sha256(
            storage
                .find_outbound_ratchet_tree_blob_by_commit(group_id, staged_origin_commit_id)?
                .map(|blob| blob.blob_sha256),
        )
        .with_rewrap_material(payload.welcome_rewrap_material().map(<[u8]>::to_vec))
        .encode()
        .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
        record.state = state;
        storage.put_message(&record)?;
    }
    if state == MessageState::Failed {
        match origin_commit_id {
            Some(commit_id) => {
                crate::ratchet_tree_custody::condemn_blob_for_commit(
                    storage,
                    group_id,
                    commit_id,
                    "staged_commit_abandoned",
                    true,
                    now.0,
                )?;
            }
            None => {
                crate::ratchet_tree_custody::condemn_unreleased_blobs_for_group(
                    storage,
                    group_id,
                    source_epoch,
                    "staged_commit_abandoned",
                    now.0,
                )?;
            }
        }
    }
    Ok(())
}

/// Return the effective deferred-peel lifecycle for the current clock domain.
///
/// This is the single source of truth for legacy-row initialization and
/// restart rebasing. Runtime maintenance persists the returned value when
/// `changed` is true; conformance diagnostics use the same normalized copy
/// without mutating storage.
pub(crate) fn normalized_deferred_peel_lifecycle(
    lifecycle: Option<&DeferredPeelLifecycle>,
    now: crate::convergence_clock::ConvergenceTime,
    convergence_clock_instance_id: u64,
    deferred_peel_residence_ms: u64,
) -> (DeferredPeelLifecycle, bool) {
    let Some(lifecycle) = lifecycle else {
        return (
            fresh_deferred_peel_lifecycle(
                now,
                convergence_clock_instance_id,
                deferred_peel_residence_ms,
            ),
            true,
        );
    };

    let mut normalized = lifecycle.clone();
    if normalized.clock_instance_id == convergence_clock_instance_id {
        return (normalized, false);
    }

    // Monotonic values do not survive restart. Preserve elapsed wall
    // residence through a high-water mark. If wall time moved backwards,
    // using the prior high water prevents premature expiry.
    let observed_wall = normalized.wall_high_water_ms.max(now.wall_ms);
    let remaining = normalized
        .residence_deadline_wall_ms
        .saturating_sub(observed_wall);
    normalized.clock_instance_id = convergence_clock_instance_id;
    normalized.residence_deadline_monotonic_ms = now.monotonic_ms.saturating_add(remaining);
    normalized.wall_high_water_ms = observed_wall;
    (normalized, true)
}

/// Whether a row in this state is still awaiting retry — the same
/// `Created | Retryable | PeelDeferred` set `replay_buffered_messages` and the
/// deferred-peel sweep admit at entry. `None` (a vanished row) is not.
pub(crate) fn row_state_is_awaiting_retry(state: Option<MessageState>) -> bool {
    matches!(
        state,
        Some(MessageState::Created | MessageState::Retryable | MessageState::PeelDeferred)
    )
}

/// The epoch a message row carries and the epoch the forensic trail reports for
/// writing it.
///
/// They differ only for a past-epoch commit on direct ingest: the row keeps the
/// epoch the commit forks from, while `MessageStateChanged.epoch` must keep
/// saying where this engine was — audit analysis folds that field into an
/// engine's current position and reads a drop as a rollback.
#[derive(Clone, Copy)]
pub(crate) struct RowEpochs {
    row: EpochId,
    reported: EpochId,
}

impl RowEpochs {
    /// The ordinary case: the engine was at the epoch the row records.
    pub(crate) fn at(epoch: EpochId) -> Self {
        Self {
            row: epoch,
            reported: epoch,
        }
    }

    /// The row records `row` while the engine was at `device`.
    pub(crate) fn row_at(row: EpochId, device: EpochId) -> Self {
        Self {
            row,
            reported: device,
        }
    }
}

impl<S: StorageProvider> Engine<S> {
    pub(crate) fn recorded_message_outcome(
        &self,
        id: &MessageId,
    ) -> Result<Option<IngestOutcome>, EngineError> {
        if self.storage.has_processed_transport_id(id)? {
            return Ok(Some(IngestOutcome::Ignored {
                category: InputRejectionCategory::Duplicate,
            }));
        }
        if self.storage.has_ingress_dedup_marker(id)? {
            return Ok(Some(IngestOutcome::Ignored {
                category: InputRejectionCategory::Duplicate,
            }));
        }
        let record = match self.storage.get_message(id) {
            Ok(record) => record,
            Err(StorageError::NotFound) => return Ok(None),
            Err(e) => return Err(EngineError::Storage(e)),
        };

        let outcome = match record.state {
            MessageState::Sent => IngestOutcome::Ignored {
                category: InputRejectionCategory::OwnEcho,
            },
            MessageState::Created | MessageState::Retryable
                if crate::openmls_projection::decode_openmls_wire_projection(&record.payload)
                    .is_some_and(|(_, projection)| {
                        projection.kind == crate::openmls_projection::OpenMlsContentKind::Proposal
                    }) =>
            {
                // Retained standalone proposals stay Created/Retryable until
                // convergence consumes or invalidates them, but byte-identical
                // transport repeats are still duplicates. Internal replay
                // bypasses this outer durable-dedup seam.
                IngestOutcome::Ignored {
                    category: InputRejectionCategory::Duplicate,
                }
            }
            MessageState::Created | MessageState::Retryable => IngestOutcome::Buffered {
                group_id: record.group_id,
                epoch: record.epoch,
            },
            MessageState::PeelDeferred => return Ok(None),
            MessageState::Processed
            | MessageState::Failed
            | MessageState::ConvergenceDeferred
            | MessageState::EpochInvalidated => IngestOutcome::Ignored {
                category: InputRejectionCategory::Duplicate,
            },
        };
        Ok(Some(outcome))
    }

    pub(crate) fn should_remember_ingested_message(
        &self,
        id: &MessageId,
    ) -> Result<bool, EngineError> {
        if self.deferred_reinit_welcome_ids.contains(id) {
            return Ok(false);
        }
        let record = match self.storage.get_message(id) {
            Ok(record) => record,
            Err(StorageError::NotFound) => return Ok(true),
            Err(e) => return Err(EngineError::Storage(e)),
        };

        Ok(!matches!(
            record.state,
            MessageState::Created | MessageState::Retryable | MessageState::PeelDeferred
        ))
    }

    /// Whether the raw transport row `id` is STILL awaiting retry as of its
    /// *current* stored state — the same `Created | Retryable | PeelDeferred`
    /// set the replay / deferred-peel loops admit at entry.
    ///
    /// Retirement paths re-read through this rather than trusting a row state
    /// snapshotted before re-ingest: `ingest_group_message` can commit a
    /// terminal state to this same row during the call (the post-peel terminal
    /// paths call `mark_raw_transport_message_failed_if_awaiting_retry`,
    /// `ingest.rs`), and that verdict is authoritative — overwriting it with
    /// `Processed` would relabel a row ingest already terminalized as a
    /// canonicalization input. A vanished row (`NotFound`) is not awaiting
    /// retry. Our own eviction is NOT such a path: the record gate and the
    /// realizing arm retain a refused message but never re-stamp a row that
    /// already exists, so a replayed row stays exactly as retained.
    pub(crate) fn raw_transport_row_awaiting_retry(
        &self,
        id: &MessageId,
    ) -> Result<bool, EngineError> {
        Ok(row_state_is_awaiting_retry(self.stored_message_state(id)?))
    }

    pub(super) fn persist_staged_invite_welcome(
        &self,
        welcome: super::send::WrappedWelcome,
        origin_commit_id: &MessageId,
        deliver_until: Timestamp,
        group_id: &GroupId,
        epoch: EpochId,
        ratchet_tree_pending: Option<PendingRatchetTreeRef>,
    ) -> Result<(), EngineError> {
        self.persist_unsealed_welcome(
            StoredMessagePayload::UnsealedWelcome {
                welcome: welcome.welcome,
                origin: UnsealedWelcomeOrigin::StagedCommit(origin_commit_id.clone()),
                key_package_ref: Some(welcome.key_package_ref),
                deliver_until: Some(deliver_until),
                key_package_event_id: welcome.key_package_event_id,
                expiry: None,
                ratchet_tree_pending,
            },
            group_id,
            epoch,
        )
    }

    /// Record an [`StoredMessagePayload::UnsealedWelcome`] under its local id,
    /// `Sent` until the session binds its sealed message.
    pub(crate) fn persist_unsealed_welcome(
        &self,
        payload: StoredMessagePayload,
        group_id: &GroupId,
        epoch: EpochId,
    ) -> Result<(), EngineError> {
        let StoredMessagePayload::UnsealedWelcome { welcome, .. } = &payload else {
            return Err(EngineError::Backend("not an unsealed Welcome".into()));
        };
        self.persist_stored_message_payload(
            welcome.local_id.clone(),
            group_id,
            RowEpochs::at(epoch),
            MessageState::Sent,
            payload,
            None,
        )
    }

    /// Record a sibling Welcome as staged delivery work of `origin_commit_id`
    /// (device-group.md, "Sending a sibling Welcome").
    pub(crate) fn record_staged_sibling_welcome(
        &self,
        welcome: crate::own_account_devices::BuiltSiblingWelcome,
        origin_commit_id: &MessageId,
        group_id: &GroupId,
        epoch: EpochId,
    ) -> Result<(), EngineError> {
        self.persist_stored_message_payload(
            welcome.id,
            group_id,
            RowEpochs::at(epoch),
            MessageState::Sent,
            StoredMessagePayload::staged_sibling_welcome(
                welcome.content,
                origin_commit_id.clone(),
                welcome.key_package_ref,
                welcome.deliver_until,
            ),
            None,
        )
    }

    /// Stage a Commit without Welcomes together with its projected group,
    /// before exposing its sent ids or returning a publication handle.
    pub(crate) fn record_sent_openmls_message_with_group(
        &mut self,
        msg: &TransportMessage,
        mls_bytes: &[u8],
        group: &cgka_traits::group::Group,
        epoch: EpochId,
    ) -> Result<(), EngineError> {
        let content_id = self.storage.with_transaction(|storage| {
            let content_id = self.persist_sent_openmls_message_with_application_stamp(
                msg, mls_bytes, &group.id, epoch, None,
            )?;
            storage.put_group_keeping_roster(group)?;
            Ok::<_, EngineError>(content_id)
        })?;
        self.sent_message_ids.insert(msg.id.clone());
        self.sent_message_ids.insert(content_id);
        Ok(())
    }

    /// Persist both sent records without advancing the hot cache, so a caller
    /// can include the pair in a larger atomic staging unit.
    pub(crate) fn persist_sent_openmls_message_with_application_stamp(
        &self,
        msg: &TransportMessage,
        mls_bytes: &[u8],
        group_id: &GroupId,
        epoch: EpochId,
        application_stamp: Option<OwnApplicationConvergenceStamp>,
    ) -> Result<MessageId, EngineError> {
        // Persist the content-derived id too, so our own commit /
        // app message echoed back inside a freshly re-wrapped transport envelope
        // (different transport id) is still classified `OwnEcho` by the
        // post-peel content check after the hot-process cache misses or the
        // engine restarts.
        let content_id = content_dedup_id(mls_bytes);
        let openmls_msg = TransportMessage {
            payload: mls_bytes.to_vec(),
            ..msg.clone()
        };
        self.storage.with_transaction(|_storage| {
            let payload = match application_stamp {
                Some(stamp) => StoredMessagePayload::signed_openmls_application_wire(
                    msg.clone(),
                    openmls_msg.clone(),
                    stamp,
                ),
                None => StoredMessagePayload::signed_openmls_wire(msg.clone(), openmls_msg.clone()),
            };
            self.persist_stored_message_payload(
                msg.id.clone(),
                group_id,
                RowEpochs::at(epoch),
                MessageState::Sent,
                payload,
                None,
            )?;
            self.persist_sent_openmls_content_marker(
                &openmls_msg,
                content_id.clone(),
                group_id,
                epoch,
            )
        })?;
        Ok(content_id)
    }

    pub(crate) fn record_sent_openmls_message_with_leave_request(
        &mut self,
        msg: &TransportMessage,
        mls_bytes: &[u8],
        group_id: &GroupId,
        epoch: EpochId,
        request: &LeaveRequest,
        replaced: &[MessageId],
    ) -> Result<(), EngineError> {
        let content_id = content_dedup_id(mls_bytes);
        let openmls_msg = TransportMessage {
            payload: mls_bytes.to_vec(),
            ..msg.clone()
        };
        let payload = StoredMessagePayload::signed_openmls_wire(msg.clone(), openmls_msg.clone())
            .encode()
            .map_err(|e| EngineError::Serialize(format!("{e:?}")))?;
        let record = MessageRecord {
            id: msg.id.clone(),
            group_id: group_id.clone(),
            epoch,
            state: MessageState::Sent,
            payload,
            deferred_peel: None,
        };
        let previous = match self.storage.get_message(&record.id) {
            Ok(record) => Some(record),
            Err(StorageError::NotFound) => None,
            Err(err) => return Err(EngineError::Storage(err)),
        };
        self.storage.with_transaction(|storage| {
            storage.put_message(&record)?;
            storage.put_leave_request(request)?;
            for id in replaced {
                storage.delete_queued_outbound_intent(id)?;
            }
            self.persist_sent_openmls_content_marker(
                &openmls_msg,
                content_id.clone(),
                group_id,
                epoch,
            )
        })?;

        // Do not seed any hot-process sent/leave state until all durable rows
        // commit together.
        self.sent_message_ids.insert(msg.id.clone());
        self.sent_message_ids.insert(content_id);
        self.leaving_groups.insert(request.group_id.clone());
        self.leave_requests
            .insert(request.group_id.clone(), request.clone());
        self.audit_group(
            group_id,
            crate::audit_helpers::message_state_transition_event(
                hex::encode(msg.id.as_slice()),
                previous.map(|record| record.state),
                MessageState::Sent,
                Some(epoch),
                "persist",
            ),
        );
        Ok(())
    }

    fn persist_sent_openmls_content_marker(
        &self,
        openmls_msg: &TransportMessage,
        content_id: MessageId,
        group_id: &GroupId,
        epoch: EpochId,
    ) -> Result<(), EngineError> {
        if content_id == openmls_msg.id {
            return Ok(());
        }
        // Marker-only row: storage classifies the content id as Sent/OwnEcho,
        // but canonicalization ignores RawTransport Sent rows so the same MLS
        // bytes do not enter the OpenMLS candidate graph twice.
        let marker = TransportMessage {
            id: content_id,
            ..openmls_msg.clone()
        };
        self.persist_transport_message(&marker, group_id, epoch, MessageState::Sent)
    }

    pub(crate) fn persist_transport_message(
        &self,
        msg: &TransportMessage,
        group_id: &GroupId,
        epoch: EpochId,
        state: MessageState,
    ) -> Result<(), EngineError> {
        self.persist_stored_message_payload(
            msg.id.clone(),
            group_id,
            RowEpochs::at(epoch),
            state,
            StoredMessagePayload::raw_transport(msg.clone()),
            None,
        )
    }

    /// Retain one raw transport message that the removed-copy gates refused, so
    /// the re-join's own replay can apply it.
    ///
    /// The bytes reached this device and nothing will send them again: no
    /// production path re-fetches an id ingest refused, so discarding them is
    /// silent, permanent loss of every commit published between a re-add
    /// Welcome's minting and its arrival. Retained `Retryable`, they are
    /// replayed by `replay_buffered_messages` at `do_join_welcome`.
    ///
    /// Write-once: an id that already has a row keeps it exactly as it is.
    /// Internal replay re-enters ingest below the durable dedup seam, so a row
    /// this already retained can reach the gates again, and re-stamping a
    /// `PeelDeferred` row `Retryable` would leak its deferred-peel cap slot.
    ///
    /// Room is made BEFORE the row is written, so the bound is hard by
    /// construction: when the ring is full and its oldest row cannot be
    /// released, the new message is not retained at all and its id stays out
    /// of the in-memory seen cache, exactly as the unknown-group arm does, so a
    /// redelivery reaches this gate again. Dropping the newest inverts
    /// newest-wins, but only while the receipt journal is failing, and a
    /// bounded ledger outranks that preference.
    ///
    /// Making room and inserting are ONE durable unit: two writes toward a
    /// single state change, so the release is compensated when the insert fails
    /// (multi-step-state-changes.md). Same-thread nesting reuses this
    /// transaction, so both the release's own and the insert's join it.
    pub(crate) fn retain_transport_message_refused_while_removed(
        &mut self,
        msg: &TransportMessage,
        group_id: &GroupId,
        epoch: EpochId,
    ) -> Result<(), EngineError> {
        match self.storage.get_message(&msg.id) {
            Ok(_) => return Ok(()),
            Err(StorageError::NotFound) => {}
            Err(e) => return Err(EngineError::Storage(e)),
        }
        // The closure cannot take `&mut self`, so it reports "no room" and the
        // seen-cache suppression is applied after it. A no-room return has
        // written nothing, so there is nothing for the rollback to undo.
        let retained = self.storage.with_transaction(|_| {
            if !self.make_room_in_the_removed_ring(group_id)? {
                return Ok::<bool, EngineError>(false);
            }
            self.persist_transport_message(msg, group_id, epoch, MessageState::Retryable)?;
            Ok(true)
        })?;
        if !retained {
            self.retryable_unpersisted_ingest_id = Some(msg.id.clone());
        }
        Ok(())
    }

    /// Make room for one more raw row in the removed copy's ring of
    /// [`MAX_RETAINED_ROWS_PER_REMOVED_GROUP`] by releasing its oldest raw row
    /// when the ring is full. Returns whether a row may now be written.
    ///
    /// Newest-wins: a commit published before the re-add Welcome was minted is
    /// below this copy's install epoch and terminalizes stale at the replay, so
    /// the rows worth keeping are the newest ones.
    ///
    /// Raw rows only, counted and evicted alike. A content-derived `Retryable`
    /// row (a retained proposal, say) is a convergence input authored by a seam
    /// that authenticated it, so it is not this ring's to evict — and counting
    /// rows the ring cannot evict would squeeze raw retention below the bound,
    /// or leave no candidate at all and let raw rows grow without limit,
    /// #1840's objection reintroduced.
    ///
    /// Released, never failed: `release_message_for_replay` drops the bytes
    /// WITHOUT a terminal deduplication verdict and journals a host receipt, so
    /// the host un-sees the id, whereas `Failed` would answer `Duplicate`
    /// forever. The journal is capacity-bounded, so a release can fail; that is
    /// reported as "no room" rather than propagated, because a refusal on a
    /// group this device left must not become a repeating hard ingest error.
    ///
    /// A released id is un-seen, so a redelivery of it would re-enter as the
    /// NEWEST row and displace a younger one. No host path can do that while
    /// the copy stays removed: #1768 prunes a terminal group's route, so
    /// neither the account-wide unfloored REQ nor NIP-77 reconciliation
    /// re-serves that group, and the SDK suppresses re-emission of an event it
    /// already delivered. After a re-join this gate no longer applies at all.
    ///
    /// O(bound): the streaming visit stops once the bound is reached, and the
    /// first raw row visited is the oldest (`MessageStorage` requires
    /// insertion-order visitation; see its trait doc). The visitor reads only
    /// the record it is handed, so it keeps the trait's no-reentrant-storage
    /// rule when this runs inside the caller's transaction. The per-row payload
    /// decode is free next to the column materialization the backend already
    /// pays to hand us the record. No deferred-peel accounting: `Retryable`
    /// rows hold no slot in that budget.
    fn make_room_in_the_removed_ring(&self, group_id: &GroupId) -> Result<bool, EngineError> {
        let mut raw_rows = 0usize;
        let mut oldest_raw: Option<MessageRecord> = None;
        self.storage.visit_messages_in_states(
            group_id,
            &[MessageState::Retryable],
            EpochId(0),
            &mut |record| {
                if StoredMessagePayload::decode(&record.payload)
                    .is_ok_and(|payload| payload.as_raw_transport().is_some())
                {
                    raw_rows += 1;
                    if oldest_raw.is_none() {
                        oldest_raw = Some(record);
                    }
                }
                raw_rows < super::MAX_RETAINED_ROWS_PER_REMOVED_GROUP
            },
        )?;
        let Some(record) =
            oldest_raw.filter(|_| raw_rows >= super::MAX_RETAINED_ROWS_PER_REMOVED_GROUP)
        else {
            return Ok(true);
        };
        // Privacy-safe: aggregate signal only, no ids (observability.md).
        if self.storage.release_message_for_replay(&record).is_err() {
            tracing::warn!(
                target: "cgka_engine::message_processor",
                method = "make_room_in_the_removed_ring",
                "could not release the oldest row a removed copy is holding; \
                 the refused message is not retained"
            );
            return Ok(false);
        }
        tracing::debug!(
            target: "cgka_engine::message_processor",
            method = "make_room_in_the_removed_ring",
            retained = super::MAX_RETAINED_ROWS_PER_REMOVED_GROUP,
            "released the oldest row a removed copy was holding for its re-join"
        );
        Ok(true)
    }

    pub(crate) fn persist_transport_message_for_existing_group(
        &self,
        msg: &TransportMessage,
        group_id: &GroupId,
        epoch: EpochId,
        state: MessageState,
    ) -> Result<(), EngineError> {
        if !self.should_persist_transport_message_for_existing_group(msg, group_id)? {
            return Ok(());
        }
        self.persist_transport_message(msg, group_id, epoch, state)
    }

    pub(crate) fn persist_encoded_transport_message_for_existing_group(
        &self,
        msg: &TransportMessage,
        group_id: &GroupId,
        epoch: EpochId,
        state: MessageState,
        encoded_payload: Vec<u8>,
    ) -> Result<(), EngineError> {
        if !self.should_persist_transport_message_for_existing_group(msg, group_id)? {
            return Ok(());
        }
        self.persist_encoded_stored_message_payload(
            msg.id.clone(),
            group_id,
            RowEpochs::at(epoch),
            state,
            encoded_payload,
            None,
        )
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "retention keeps input for a quarantined group too"
    )]
    fn should_persist_transport_message_for_existing_group(
        &self,
        msg: &TransportMessage,
        group_id: &GroupId,
    ) -> Result<bool, EngineError> {
        match self.storage.get_group(group_id) {
            Ok(_) => {
                // An own transport echo must not erase the lifecycle-aware
                // payload flavor of a retained or staged outbound Welcome. The
                // row is already durable when its id enters `sent_message_ids`.
                Ok(!self
                    .storage
                    .get_message(&msg.id)
                    .ok()
                    .and_then(|record| StoredMessagePayload::decode(&record.payload).ok())
                    .is_some_and(|payload| {
                        payload.as_outbound_welcome().is_some()
                            || payload.as_staged_invite_welcome().is_some()
                    }))
            }
            Err(StorageError::NotFound) => Ok(false),
            Err(e) => Err(EngineError::Storage(e)),
        }
    }

    #[cfg(test)]
    pub(crate) fn persist_openmls_wire_message(
        &self,
        msg: &TransportMessage,
        group_id: &GroupId,
        epoch: EpochId,
        state: MessageState,
    ) -> Result<(), EngineError> {
        self.persist_stored_message_payload(
            msg.id.clone(),
            group_id,
            RowEpochs::at(epoch),
            state,
            StoredMessagePayload::openmls_wire(msg.clone()),
            None,
        )
    }

    /// Persist canonical peeled content and the exact transport wrapper that
    /// admitted it in one storage transaction. Once this succeeds, replay of
    /// the wrapper never needs the historical peel context again.
    pub(crate) fn persist_openmls_wire_message_with_processed_transport_id(
        &self,
        msg: &TransportMessage,
        group_id: &GroupId,
        epoch: EpochId,
        state: MessageState,
        transport_id: &MessageId,
    ) -> Result<(), EngineError> {
        self.persist_openmls_wire_message_with_processed_transport_id_at(
            msg,
            group_id,
            RowEpochs::at(epoch),
            state,
            transport_id,
        )
    }

    /// [`Self::persist_openmls_wire_message_with_processed_transport_id`] with
    /// the row epoch and the forensic epoch given separately.
    ///
    /// Only past-epoch commits on direct ingest need them apart: the row must
    /// carry the epoch the commit forks from (see the commit-row rule in
    /// `AGENTS.md`), while the forensic trail must keep saying where this engine
    /// was when it handled the message — audit analysis folds
    /// `MessageStateChanged.epoch` into an engine's current position and reads a
    /// drop as a rollback.
    pub(crate) fn persist_openmls_wire_message_with_processed_transport_id_at(
        &self,
        msg: &TransportMessage,
        group_id: &GroupId,
        epochs: RowEpochs,
        state: MessageState,
        transport_id: &MessageId,
    ) -> Result<(), EngineError> {
        self.persist_stored_message_payload(
            msg.id.clone(),
            group_id,
            epochs,
            state,
            StoredMessagePayload::openmls_wire(msg.clone()),
            Some(transport_id),
        )
    }

    fn persist_stored_message_payload(
        &self,
        id: MessageId,
        group_id: &GroupId,
        epochs: RowEpochs,
        state: MessageState,
        payload: StoredMessagePayload,
        processed_transport_id: Option<&MessageId>,
    ) -> Result<(), EngineError> {
        let payload = payload
            .encode()
            .map_err(|e| EngineError::Serialize(format!("{e:?}")))?;
        self.persist_encoded_stored_message_payload(
            id,
            group_id,
            epochs,
            state,
            payload,
            processed_transport_id,
        )
    }

    fn persist_encoded_stored_message_payload(
        &self,
        id: MessageId,
        group_id: &GroupId,
        epochs: RowEpochs,
        state: MessageState,
        payload: Vec<u8>,
        processed_transport_id: Option<&MessageId>,
    ) -> Result<(), EngineError> {
        let previous = match self.storage.get_message(&id) {
            Ok(record) => Some(record),
            Err(StorageError::NotFound) => None,
            Err(err) => return Err(EngineError::Storage(err)),
        };
        // Preserve the original arrival epoch when a deferred-peel row still
        // cannot peel on a later sweep; restamping it to the new tip epoch
        // makes permanently unopenable old rows look like fresh stall evidence
        // on every epoch advance and reopen.
        let epoch = match previous.as_ref() {
            Some(record)
                if state == MessageState::PeelDeferred
                    && record.state == MessageState::PeelDeferred
                    && record.group_id == *group_id =>
            {
                record.epoch
            }
            _ => epochs.row,
        };
        let deferred_peel = if state == MessageState::PeelDeferred {
            previous
                .as_ref()
                .and_then(|record| record.deferred_peel.clone())
                .or_else(|| {
                    let now = self.convergence_now();
                    Some(fresh_deferred_peel_lifecycle(
                        now,
                        self.convergence_clock_instance_id,
                        self.deferred_peel_residence_ms,
                    ))
                })
        } else {
            None
        };
        // Short-circuit only when the stored record is fully identical,
        // including the encoded payload bytes. A same (group, epoch, state)
        // row persisted under a different payload variant (e.g. RawTransport
        // then OpenMlsWire) must be overwritten, not silently kept — a reader
        // on the other processing path would otherwise skip the record (#369).
        if previous.as_ref().is_some_and(|record| {
            record.group_id == *group_id
                && record.epoch == epoch
                && record.state == state
                && record.payload == payload
                && record.deferred_peel == deferred_peel
        }) {
            if let Some(transport_id) = processed_transport_id {
                self.storage
                    .put_processed_transport_id(group_id, transport_id)?;
            }
            return Ok(());
        }
        let record = MessageRecord {
            id,
            group_id: group_id.clone(),
            epoch,
            state,
            payload,
            deferred_peel,
        };
        if let Some(transport_id) = processed_transport_id {
            self.storage.with_transaction(|storage| {
                storage.put_message(&record)?;
                storage.put_processed_transport_id(group_id, transport_id)?;
                Ok::<(), EngineError>(())
            })?;
        } else {
            self.storage.put_message(&record)?;
        }
        // A rewrite that keeps the state (e.g. a same-state payload upgrade)
        // is no transition.
        let previous_state = previous.map(|record| record.state);
        if previous_state == Some(state) {
            return Ok(());
        }
        self.audit_group(
            group_id,
            crate::audit_helpers::message_state_transition_event(
                hex::encode(record.id.as_slice()),
                previous_state,
                state,
                Some(epochs.reported),
                "persist",
            ),
        );
        Ok(())
    }

    pub(crate) fn update_stored_message_state(
        &self,
        id: &MessageId,
        state: MessageState,
    ) -> Result<(), EngineError> {
        self.update_stored_message_state_inner(id, state, None)
    }

    /// [`Self::update_stored_message_state`] for a row whose epoch is the
    /// message's own rather than this engine's.
    ///
    /// Same split as [`Self::persist_openmls_wire_message_with_processed_transport_id_at`]:
    /// the row keeps the commit's source epoch, the forensic trail keeps
    /// reporting where this engine was when it handled the message.
    pub(crate) fn update_stored_message_state_reported_at(
        &self,
        id: &MessageId,
        state: MessageState,
        device_epoch: EpochId,
    ) -> Result<(), EngineError> {
        self.update_stored_message_state_inner(id, state, Some(device_epoch))
    }

    fn update_stored_message_state_inner(
        &self,
        id: &MessageId,
        state: MessageState,
        device_epoch: Option<EpochId>,
    ) -> Result<(), EngineError> {
        let previous = self.storage.get_message(id).ok();
        self.storage.update_message_state(id, state)?;
        let event = crate::audit_helpers::message_state_transition_event(
            hex::encode(id.as_slice()),
            previous.as_ref().map(|record| record.state),
            state,
            device_epoch.or_else(|| previous.as_ref().map(|record| record.epoch)),
            "state_update",
        );
        if let Some(record) = previous {
            self.audit_group(&record.group_id, event);
        } else {
            self.audit(event);
        }
        Ok(())
    }

    /// Normalize legacy/restarted lifecycle rows and persist at most one
    /// sweep-sized slice. Returns whether additional normalized rows remain
    /// to be persisted by a later scheduler tick.
    pub(super) fn collect_normalized_deferred_peel_lifecycles(
        &self,
        records: &mut [DeferredMessageMetadata],
        now: crate::convergence_clock::ConvergenceTime,
        limit: usize,
        to_persist: &mut Vec<(
            MessageId,
            EpochId,
            Option<cgka_traits::message::DeferredPeelLifecycle>,
            cgka_traits::message::DeferredPeelLifecycle,
        )>,
    ) -> bool {
        let mut normalization_pending = false;
        for record in records {
            let previous = record.deferred_peel.clone();
            let (lifecycle, changed) = normalized_deferred_peel_lifecycle(
                previous.as_ref(),
                now,
                self.convergence_clock_instance_id,
                self.deferred_peel_residence_ms,
            );
            record.deferred_peel = Some(lifecycle.clone());
            if changed {
                if to_persist.len() < limit {
                    to_persist.push((record.id.clone(), record.epoch, previous, lifecycle));
                } else {
                    normalization_pending = true;
                }
            }
        }
        normalization_pending
    }

    pub(super) fn persist_normalized_deferred_peel_lifecycles(
        &self,
        group_id: &GroupId,
        to_persist: &[(
            MessageId,
            EpochId,
            Option<cgka_traits::message::DeferredPeelLifecycle>,
            cgka_traits::message::DeferredPeelLifecycle,
        )],
    ) -> Result<bool, EngineError> {
        if to_persist.is_empty() {
            return Ok(true);
        }
        // Persist the whole normalization slice inside one transaction so
        // post-restart rebasing executes a single commit instead of up to
        // `limit` separate autocommit fsyncs on the foreground send path.
        // Each row uses optimistic CAS against `previous` and `epoch` so a
        // concurrent overwrite is never clobbered by stale normalized metadata
        // (mdk#5206).
        let mut all_updated = true;
        self.storage.with_transaction(|storage| {
            for (id, epoch, previous, lifecycle) in to_persist {
                let updated = storage.update_deferred_peel_lifecycle(
                    id,
                    group_id,
                    *epoch,
                    None,
                    previous.as_ref(),
                    lifecycle,
                )?;
                if !updated {
                    all_updated = false;
                }
            }
            Ok::<(), EngineError>(())
        })?;
        Ok(all_updated)
    }

    pub(super) fn release_deferred_peel_row(
        &mut self,
        record: &MessageRecord,
        resource: InboundResourceLimit,
        disposition: crate::message_disposition::MessageDisposition,
    ) -> Result<bool, EngineError> {
        // Traffic older than this copy's Welcome is recorded under
        // `PredatesLocalCopy` and does not emit `TransportObjectResourceRefused`,
        // because this copy's epochs begin at the commit that minted its Welcome.
        // Regardless of timestamp, a budget-expired deferred row is simply
        // deleted from `cgka_messages` (never marked `Failed` or added to
        // `cgka_processed_transport_ids`, so engine-level redelivery still
        // works). Unlike `release_message_for_replay`, this does not journal a
        // replay release, clear the app's `seen_events`, delete reconciliation
        // inventory, uncover coverage, or arm an epoch gap — keeping every
        // automatic recovery path from re-admitting rows that already exhausted
        // their full local retry or residence budget.
        let predates_this_copy = self.released_row_predates_local_copy(record);
        let released_as = if predates_this_copy {
            crate::message_disposition::MessageDisposition::PredatesLocalCopy
        } else {
            disposition
        };
        // Report the count the release was decided on, so the audit row reads
        // against the bound its reason names: only a retry-budget refusal
        // spends `live_context_attempts`; every other reason reports re-peels
        // performed.
        let retry_count = record.deferred_peel.as_ref().map_or(0, |lifecycle| {
            u64::from(
                if released_as == crate::message_disposition::MessageDisposition::RetryBudgetRefused
                {
                    lifecycle.live_context_attempts
                } else {
                    lifecycle.distinct_context_attempts
                },
            )
        });
        let residence_ms = record.deferred_peel.as_ref().map_or(0, |lifecycle| {
            lifecycle
                .wall_high_water_ms
                .max(self.convergence_now().wall_ms)
                .saturating_sub(lifecycle.first_observed_wall_ms)
        });
        if !self.storage.delete_deferred_peel_message_if_matches(
            &record.id,
            &record.group_id,
            record.epoch,
            record.payload.as_slice(),
            record.deferred_peel.as_ref(),
        )? {
            return Ok(false);
        }
        let release_reason = released_as.tag();
        tracing::info!(
            target: "cgka_engine::message_processor",
            method = "release_deferred_peel_row",
            retry_count,
            residence_ms,
            release_reason,
            "deferred transport row released on budget expiry"
        );
        self.audit_group(
            &record.group_id,
            crate::audit_helpers::deferred_peel_resource_refused_event(
                hex::encode(record.id.as_slice()),
                Some(record.epoch),
                release_reason,
                retry_count,
                residence_ms,
            ),
        );
        if !predates_this_copy {
            self.events_buf
                .push_back(GroupEvent::TransportObjectResourceRefused {
                    group_id: record.group_id.clone(),
                    message_id: record.id.clone(),
                    resource,
                });
        }
        self.note_peel_deferred_row_retired(record);
        Ok(true)
    }

    /// Whether a released deferred row's envelope predates the Welcome that
    /// installed this local copy.
    ///
    /// The timestamp lives in the stored `RawTransport` payload, so this decodes
    /// the row the same way `make_room_in_the_removed_ring` does. The cost is
    /// one decode per released row, paid only on the release path — which is
    /// rate-limited by the residence and retry budgets it implements — and next
    /// to the storage write it accompanies it is free. Best-effort in both
    /// directions: an unreadable record or payload, or a copy that knows no
    /// Welcome time, answers `false` and keeps today's announcement.
    #[expect(
        clippy::disallowed_methods,
        reason = "reads only the copy's Welcome time, which no rewind changes, to choose an announcement"
    )]
    fn released_row_predates_local_copy(&self, record: &MessageRecord) -> bool {
        let Ok(group) = self.storage.get_group(&record.group_id) else {
            return false;
        };
        StoredMessagePayload::decode(&record.payload)
            .ok()
            .and_then(|payload| payload.as_raw_transport().map(|msg| msg.timestamp))
            .is_some_and(|timestamp| group.transport_message_predates_local_copy(timestamp))
    }

    /// In-memory half of [`fail_deferred_peel_rows_in_terminal_group`]:
    /// return each retired row's capacity slot and record the transition.
    ///
    /// Split from the durable half so a caller already inside a storage
    /// transaction — `disband::settle_disband_after_convergence`, whose
    /// idempotent re-entry never re-runs the settle body — can keep the row
    /// flip inside that transaction and reconcile the engine's own counters
    /// after it commits. Safe in that order: the counters are derived state,
    /// rebuilt from the durable rows by
    /// `ensure_peel_deferred_usage_initialized` on the next open, so a crash
    /// between the two loses nothing.
    pub(crate) fn release_retired_deferred_peel_rows(
        &mut self,
        retired: &[DeferredMessageMetadata],
    ) {
        for row in retired {
            self.audit_group(
                &row.group_id,
                crate::audit_helpers::message_state_transition_event(
                    hex::encode(row.id.as_slice()),
                    Some(MessageState::PeelDeferred),
                    MessageState::Failed,
                    Some(row.epoch),
                    "terminal_group",
                ),
            );
            self.note_peel_deferred_row_retired_by_id(&row.group_id, &row.id);
        }
    }

    pub(crate) fn mark_raw_transport_message_failed_if_awaiting_retry(
        &mut self,
        raw_msg_id: &MessageId,
        reason: &str,
    ) -> Result<(), EngineError> {
        self.retire_retryable_transport(raw_msg_id, MessageState::Failed, reason)
    }

    fn retire_retryable_transport(
        &mut self,
        raw_msg_id: &MessageId,
        state: MessageState,
        reason: &str,
    ) -> Result<(), EngineError> {
        match self.storage.get_message(raw_msg_id) {
            Ok(record)
                if matches!(
                    record.state,
                    MessageState::PeelDeferred | MessageState::Retryable
                ) =>
            {
                self.storage.update_message_state(raw_msg_id, state)?;
                self.audit_group(
                    &record.group_id,
                    crate::audit_helpers::message_state_transition_event(
                        hex::encode(raw_msg_id.as_slice()),
                        Some(record.state),
                        state,
                        Some(record.epoch),
                        reason,
                    ),
                );
                // Only a `PeelDeferred` row holds a flood-cap slot (mdk#339);
                // a `Retryable` row — input buffered pre-peel while the group
                // could not ingest — sits outside the cap.
                if record.state == MessageState::PeelDeferred {
                    self.note_peel_deferred_row_retired(&record);
                }
                Ok(())
            }
            Ok(_) | Err(StorageError::NotFound) => Ok(()),
            Err(err) => Err(EngineError::Storage(err)),
        }
    }

    /// Retire the raw transport wrapper that carried `content_msg_id`, now that
    /// a durable record stands for that content. No-op on the direct path,
    /// where wrapper and content share one id and therefore one row.
    ///
    /// This is the single mechanism behind "a `Buffered` outcome never lets the
    /// caller retire the wrapper" (AGENTS.md): every ingest site that returns
    /// `Buffered` after a peel calls this, so no caller has to guess which of
    /// them did.
    ///
    /// Deliberately not atomic with the content admission it follows. A
    /// wrapper left awaiting retry beside a durable content record is a
    /// legitimate state, not a torn one: internal replay and the sweep re-enter
    /// ingest below the transport-id dedup seam, and the content-record seam
    /// retires the wrapper on that pass.
    pub(crate) fn retire_raw_wrapper(
        &mut self,
        raw_msg_id: &MessageId,
        content_msg_id: &MessageId,
        reason: &str,
    ) -> Result<(), EngineError> {
        if raw_msg_id == content_msg_id {
            return Ok(());
        }
        self.retire_retryable_transport(raw_msg_id, MessageState::Processed, reason)
    }
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "tests read stored records directly to assert what the engine persisted"
)]
mod tests {
    use super::RowEpochs;
    use crate::engine::EngineBuilder;
    use crate::engine::test_support::{SeedProofSigner, legacy_group, signing_key};
    use cgka_traits::error::PeelerError;
    use cgka_traits::group_context::GroupContextSnapshot;
    use cgka_traits::ingest::PeeledMessage;
    use cgka_traits::message::{MessageState, StoredMessagePayload};
    use cgka_traits::peeler::TransportPeeler;
    use cgka_traits::storage::{GroupStorage, MessageStorage};
    use cgka_traits::transport::{
        EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage, TransportSource,
    };
    use cgka_traits::types::{EpochId, GroupId, MessageId};
    use std::sync::Arc;
    use storage_sqlite::SqliteAccountStorage;

    struct UnreachablePeeler;

    impl TransportPeeler for UnreachablePeeler {
        fn peel_group_message(
            &self,
            _msg: &cgka_traits::peeler::PreparedGroupMessage<'_>,
            _ctx: &GroupContextSnapshot,
        ) -> Result<PeeledMessage, PeelerError> {
            Err(PeelerError::DecryptFailed)
        }

        fn wrap_group_message(
            &self,
            _payload: &EncryptedPayload,
            _ctx: &GroupContextSnapshot,
        ) -> Result<TransportMessage, PeelerError> {
            Err(PeelerError::DecryptFailed)
        }
    }

    fn transport_message(id: &[u8], payload: &[u8]) -> TransportMessage {
        TransportMessage {
            id: MessageId::new(id.to_vec()),
            payload: payload.to_vec(),
            timestamp: Timestamp(0),
            causal_deps: vec![],
            source: TransportSource("store-test".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: vec![],
            },
        }
    }

    fn engine_with_stored_group() -> (
        SqliteAccountStorage,
        crate::engine::Engine<SqliteAccountStorage>,
        GroupId,
    ) {
        let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let signing_key = signing_key(b"store-test");
        let identity = signing_key.verifying_key().to_bytes().to_vec();
        let engine = EngineBuilder::new(storage.clone())
            .legacy_compatibility_profile()
            .identity(identity)
            .account_identity_proof_signer(Arc::new(SeedProofSigner(signing_key)))
            .peeler(Box::new(UnreachablePeeler))
            .build()
            .unwrap();

        let group_id = GroupId::new(vec![7u8; 16]);
        storage
            .put_group(&legacy_group(&group_id, 3, "store-test"))
            .unwrap();
        (storage, engine, group_id)
    }

    /// Genuine OpenMLS commit wire bytes from a standalone one-member group.
    /// The projection only parses the wire format, so the group needs no
    /// relation to the engine under test.
    fn real_commit_wire_bytes() -> Vec<u8> {
        use openmls::group::{MlsGroupCreateConfig, PURE_PLAINTEXT_WIRE_FORMAT_POLICY};
        use openmls::prelude::{
            BasicCredential, Ciphersuite, CredentialWithKey, LeafNodeParameters,
        };
        use openmls_basic_credential::SignatureKeyPair;
        use tls_codec::Serialize as _;

        let ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
        let provider = openmls_rust_crypto::OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(ciphersuite.signature_algorithm()).unwrap();
        let credential_with_key = CredentialWithKey {
            credential: BasicCredential::new(b"memo-test-member".to_vec()).into(),
            signature_key: signer.public().into(),
        };
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(ciphersuite)
            .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .build();
        let mut group =
            openmls::group::MlsGroup::new(&provider, &signer, &config, credential_with_key)
                .unwrap();
        let (commit_out, _welcome, _group_info) = group
            .self_update(&provider, &signer, LeafNodeParameters::default())
            .unwrap()
            .into_contents();
        commit_out.tls_serialize_detached().unwrap()
    }

    /// Regression for mdk#369: the idempotency short-circuit must compare the
    /// encoded payload, not just (group, epoch, state) — a second persist of
    /// the same id under a different `StoredMessagePayload` variant must
    /// overwrite, or a reader on the other processing path silently loses the
    /// record.
    #[test]
    fn same_key_persist_with_different_payload_variant_overwrites() {
        let (storage, engine, group_id) = engine_with_stored_group();
        let msg = transport_message(b"colliding-id", b"wire-bytes");

        engine
            .persist_transport_message(&msg, &group_id, EpochId(3), MessageState::Failed)
            .unwrap();
        engine
            .persist_openmls_wire_message(&msg, &group_id, EpochId(3), MessageState::Failed)
            .unwrap();

        let record = storage.get_message(&msg.id).unwrap();
        let stored = StoredMessagePayload::decode(&record.payload).unwrap();
        assert!(
            stored.as_openmls_wire().is_some(),
            "second persist with a different payload variant must overwrite the record"
        );

        // Fully identical re-persist still short-circuits without error.
        engine
            .persist_openmls_wire_message(&msg, &group_id, EpochId(3), MessageState::Failed)
            .unwrap();
        let record = storage.get_message(&msg.id).unwrap();
        let stored = StoredMessagePayload::decode(&record.payload).unwrap();
        assert!(stored.as_openmls_wire().is_some());

        // An own transport echo may re-enter through the raw ingest path while
        // an invite commit is still staged. It must not erase the
        // non-deliverable payload flavor and make the Welcome fetchable.
        let origin_commit_id = MessageId::new(b"origin-commit".to_vec());
        let mut staged_welcome = msg.clone();
        staged_welcome.envelope = TransportEnvelope::Welcome {
            recipient: cgka_traits::MemberId::new(vec![9; 32]),
        };
        engine
            .persist_stored_message_payload(
                staged_welcome.id.clone(),
                &group_id,
                RowEpochs::at(EpochId(3)),
                MessageState::Sent,
                StoredMessagePayload::staged_invite_welcome(
                    staged_welcome.clone(),
                    origin_commit_id.clone(),
                    None,
                    None,
                ),
                None,
            )
            .unwrap();
        engine
            .persist_transport_message_for_existing_group(
                &staged_welcome,
                &group_id,
                EpochId(3),
                MessageState::Sent,
            )
            .unwrap();
        let record = storage.get_message(&staged_welcome.id).unwrap();
        let stored = StoredMessagePayload::decode(&record.payload).unwrap();
        assert_eq!(
            stored.as_staged_invite_welcome().map(|(_, origin)| origin),
            Some(&origin_commit_id),
            "own echo must preserve staged Welcome ownership"
        );
    }

    #[test]
    fn canonical_content_and_processed_transport_id_admit_atomically() {
        let (storage, engine, first_group_id) = engine_with_stored_group();
        let mut second_group = storage.get_group(&first_group_id).unwrap();
        second_group.id = GroupId::new(vec![8u8; 16]);
        storage.put_group(&second_group).unwrap();
        let transport_id = MessageId::new(vec![0x91; 32]);
        storage
            .put_processed_transport_id(&first_group_id, &transport_id)
            .unwrap();
        let content = transport_message(b"new-canonical-content", b"wire-bytes");

        let admit = |id: &MessageId| {
            engine.persist_openmls_wire_message_with_processed_transport_id(
                &content,
                &second_group.id,
                EpochId(3),
                MessageState::Failed,
                id,
            )
        };
        let assert_conflict = |error: super::StorageError| {
            assert!(
                matches!(&error, super::StorageError::Backend(reason) if reason == "processed transport id is already assigned to another group"),
                "{error:?}"
            );
        };
        let error =
            admit(&transport_id).expect_err("a transport id cannot be reassigned across groups");
        let super::EngineError::Storage(conflict) = error else {
            panic!("expected a storage conflict, got {error:?}");
        };
        assert_conflict(conflict);
        assert!(matches!(
            storage.get_message(&content.id),
            Err(super::StorageError::NotFound)
        ));
        assert!(storage.has_processed_transport_id(&transport_id).unwrap());
        assert_conflict(
            storage
                .put_processed_transport_id(&second_group.id, &transport_id)
                .expect_err("second group must not own the colliding transport id"),
        );
        storage
            .put_processed_transport_id(&first_group_id, &transport_id)
            .expect("first group still owns the transport id");

        let fresh = MessageId::new(vec![0x92; 32]);
        admit(&fresh).unwrap();
        let stored = storage.get_message(&content.id).unwrap();
        assert_eq!(stored.group_id, second_group.id);
        assert_eq!(
            StoredMessagePayload::decode(&stored.payload)
                .unwrap()
                .as_openmls_wire(),
            Some(&content)
        );
        assert!(storage.has_processed_transport_id(&fresh).unwrap());
    }

    /// The commit-digest memo behind `deferred_peel_context`
    /// remembers a per-payload verdict keyed by `MessageId`. A same-id row
    /// overwritten under a different payload variant (RawTransport re-persisted
    /// as an OpenMLS-wire commit, the mdk#369 path above) must re-classify:
    /// a stale `None` verdict would hide the stored commit from the
    /// fingerprint and keep the deferred-peel gate armed.
    #[test]
    fn overwritten_payload_changes_peel_context_fingerprint() {
        let (_storage, mut engine, group_id) = engine_with_stored_group();
        let raw_row = transport_message(b"memo-overwritten-id", b"opaque-transport-bytes");
        // Hold the state at Created so only the incoming row's payload changes.
        engine
            .persist_transport_message(&raw_row, &group_id, EpochId(3), MessageState::Created)
            .unwrap();

        let before = engine.deferred_peel_context(&group_id).unwrap();
        // Second call runs against the now-populated memo; it must agree.
        assert_eq!(before, engine.deferred_peel_context(&group_id).unwrap());

        let commit_row = TransportMessage {
            payload: real_commit_wire_bytes(),
            ..raw_row
        };
        engine
            .persist_openmls_wire_message(&commit_row, &group_id, EpochId(3), MessageState::Created)
            .unwrap();

        let after = engine.deferred_peel_context(&group_id).unwrap();
        assert_ne!(
            before.full, after.full,
            "a RawTransport row overwritten as an OpenMLS-wire commit must \
             re-classify instead of reusing the memoized non-commit verdict"
        );
        // The retry budget's unit, pinned where the two halves diverge: this is
        // the one seam in the tree that adds a stored commit under a fixed
        // epoch and anchor set.
        assert_eq!(
            before.live, after.live,
            "a stored commit deepens the graph; it is not a new live context"
        );
    }
}
