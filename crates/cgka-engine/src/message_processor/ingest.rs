//! Inbound ingest path for [`Engine`]: peel, classify, apply or buffer.
//!
//! Inbound messages are peeled, classified, stored, and either applied or
//! buffered for convergence. Routing/dedup exclusions, local canonical state,
//! stale convergence input, and authenticated proposal rejection are distinct
//! typed outcomes. `Err` is reserved for storage, peeler, serialization, and
//! unclassified OpenMLS failures.

use super::store::RowEpochs;
use super::{DeferredPeelPayloadPreparationError, content_dedup_id, route_wrapped_group_message};
use crate::engine::{Engine, ScheduledSelfRemoveAutoCommit};
use crate::group_lifecycle::{self};
use crate::identity::member_id_of_processed_message;
use crate::openmls_projection::{
    CandidateBranchPeel, CandidateBranchPeelContext, OpenMlsContentKind, project_mls_message,
    retained_anchor_epoch_from_snapshot_name,
};
use crate::provider::EngineOpenMlsProvider;
use crate::snapshot_guard::{RewindSite, SnapshotRollbackGuard};
use crate::welcome_content::WelcomeContentId;
use cgka_traits::app_event::AppMessageRetentionDecision;
use cgka_traits::engine::{AutoPublish, GroupEvent, GroupStateChange};
use cgka_traits::error::{EngineError, PeelerError};
use cgka_traits::ingest::{
    IngestOutcome, InputRejectionCategory, LocalIngestState, PeeledContent,
    ProposalRejectionCategory, StaleReason,
};
use cgka_traits::message::{MessageState, StoredMessagePayload};
use cgka_traits::peeler::PreparedGroupMessage;
use cgka_traits::storage::{StorageError, StorageProvider};
use cgka_traits::transport::{EncryptedPayload, TransportMessage};
use cgka_traits::types::{EpochId, GroupId, MemberId, MessageId};
use openmls::framing::errors::{MessageDecryptionError, SecretTreeError};
use openmls::group::{MlsGroup, MlsGroupStateError, ProcessMessageError};
use openmls::prelude::{
    ContentType, MlsMessageBodyIn, MlsMessageIn, ProcessedMessage, ProcessedMessageContent,
    Proposal, ProtocolMessage, QueuedProposal, Sender, ValidationError,
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tls_codec::{Deserialize as _, Serialize as _};

/// Internal ingest result. An opaque row has no lineage verdict until a live
/// caller needs to report one. Retry sweeps only maintain its durable lifecycle;
/// classifying their discarded result would rescan the commit graph per row.
/// Keeping that absence in a separate variant prevents a placeholder lineage
/// from escaping as an apparently valid verdict when a caller starts using it.
pub(super) enum GroupMessageIngestOutcome {
    Outcome(IngestOutcome),
    Deferred(GroupId),
}

/// What a deferred-peel sweep offers the ingest seam for one retained row.
///
/// The candidate branch states this sweep materialized are offered to a row the
/// live context cannot read. Every sweep defers convergence until the complete
/// readable batch is retained. This also matters without a fork: applying a
/// recovered commit per row can prune an epoch before later raw rows are peeled.
/// Candidate contexts independently control which applications become branch
/// evidence; an enumeration halt must not change the batch drain policy.
///
/// [`candidate_branch_peel`]: crate::openmls_projection::candidate_branch_peel
#[derive(Clone, Copy)]
pub(crate) struct DeferredPeelSweep<'a> {
    drain: ConvergenceDrain,
    branch_contexts: &'a [CandidateBranchPeelContext],
    past_contexts: Option<&'a PastPeelContextCache>,
}

/// Secret-bearing, single-group cache held in the group's deferred-peel state
/// and never persisted. Each entry derives from one retained anchor, so it
/// outlives a bounded slice or a replay. A canonical change or a storage write
/// demotes the entries (see `DeferredPeelGroupState::past_peel_contexts`); a
/// demoted entry is reused only once its anchor's stored bytes still match
/// the fingerprint it was derived from. Inactive snapshots are cached as None;
/// failures are not cached and can be retried normally.
#[derive(Default)]
pub(super) struct PastPeelContextCache {
    contexts: Mutex<PastPeelContexts>,
}

/// Contexts by anchor snapshot name.
#[derive(Default)]
struct PastPeelContexts {
    /// The storage generation at which every `by_snapshot` entry is known
    /// valid without reading storage.
    generation: Option<u64>,
    by_snapshot: HashMap<String, PastPeelEntry>,
    /// Entries derived before the generation last moved. Each is reusable
    /// only after its anchor's fingerprint is read again and still matches.
    demoted: HashMap<String, PastPeelEntry>,
}

/// One anchor's derived context (`None` marks an anchor found inactive) and
/// the fingerprint of the anchor bytes it came from, when storage has one.
#[derive(Clone)]
struct PastPeelEntry {
    fingerprint: Option<[u8; 32]>,
    context: Option<Arc<PastPeelContext>>,
}

impl PastPeelContexts {
    fn clear(&mut self) {
        self.by_snapshot.clear();
        self.demoted.clear();
        self.generation = None;
    }

    /// Keep entries that a fingerprint can still revalidate; drop the rest.
    fn demote(&mut self) {
        for (name, entry) in self.by_snapshot.drain() {
            if entry.fingerprint.is_some() {
                self.demoted.insert(name, entry);
            }
        }
    }

    fn synchronize(&mut self, generation: Option<u64>) {
        if generation.is_none() {
            self.clear();
        } else if self.generation != generation {
            self.demote();
            self.generation = generation;
        }
    }
}

type PastPeelReplayState = (u64, Option<[u8; 32]>);

/// Holds a cache update through its storage commit. An error or panic at that
/// boundary must not leave contexts stamped with a rolled-back generation.
struct PastPeelContextUpdate<'a> {
    cache: &'a PastPeelContextCache,
    committed: bool,
}

impl Drop for PastPeelContextUpdate<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let mut contexts = self
                .cache
                .contexts
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            contexts.clear();
        }
    }
}

struct PastPeelContext {
    context: cgka_traits::group_context::GroupContextSnapshot,
    message_retention_seconds: Option<u64>,
}

impl PastPeelContextCache {
    fn synchronize_generation(&self, generation: Option<u64>) -> Result<(), EngineError> {
        self.contexts()?.synchronize(generation);
        Ok(())
    }

    /// Require a fingerprint check before any current entry is reused. A
    /// canonical change calls this; the anchors themselves may be unchanged.
    pub(super) fn demote(&self) -> Result<(), EngineError> {
        self.contexts()?.demote();
        Ok(())
    }

    /// Drop entries for anchors no longer retained, so exporter material
    /// never outlives the snapshot it came from.
    fn retain_snapshots(&self, retained: &[(EpochId, String)]) -> Result<(), EngineError> {
        let mut contexts = self.contexts()?;
        let keep = |name: &String| retained.iter().any(|(_, retained)| retained == name);
        contexts.by_snapshot.retain(|name, _| keep(name));
        contexts.demoted.retain(|name, _| keep(name));
        Ok(())
    }

    /// `None` on a miss; `Some(None)` for an anchor already found inactive.
    fn get(
        &self,
        snapshot_name: &str,
        generation: Option<u64>,
    ) -> Result<Option<Option<Arc<PastPeelContext>>>, EngineError> {
        let mut contexts = self.contexts()?;
        contexts.synchronize(generation);
        Ok(contexts
            .by_snapshot
            .get(snapshot_name)
            .map(|entry| entry.context.clone()))
    }

    /// The fingerprint a demoted entry for `snapshot_name` was derived from.
    fn demoted_fingerprint(&self, snapshot_name: &str) -> Result<Option<[u8; 32]>, EngineError> {
        Ok(self
            .contexts()?
            .demoted
            .get(snapshot_name)
            .and_then(|entry| entry.fingerprint))
    }

    /// Reinstate a demoted entry whose anchor was just read, unchanged
    /// (`fingerprint`), at exactly `generation`.
    fn promote(
        &self,
        snapshot_name: &str,
        fingerprint: [u8; 32],
        generation: Option<u64>,
    ) -> Result<Option<Option<Arc<PastPeelContext>>>, EngineError> {
        let mut contexts = self.contexts()?;
        contexts.synchronize(generation);
        if generation.is_none() || contexts.generation != generation {
            return Ok(None);
        }
        let Some(entry) = contexts.demoted.remove(snapshot_name) else {
            return Ok(None);
        };
        if entry.fingerprint != Some(fingerprint) {
            return Ok(None);
        }
        let context = entry.context.clone();
        contexts.by_snapshot.insert(snapshot_name.to_owned(), entry);
        Ok(Some(context))
    }

    fn begin_update(
        &self,
        generation: Option<u64>,
    ) -> Result<PastPeelContextUpdate<'_>, EngineError> {
        self.synchronize_generation(generation)?;
        Ok(PastPeelContextUpdate {
            cache: self,
            committed: false,
        })
    }

    fn insert(
        &self,
        snapshot_name: &str,
        fingerprint: Option<[u8; 32]>,
        context: Option<Arc<PastPeelContext>>,
        generation: Option<u64>,
    ) -> Result<(), EngineError> {
        let mut contexts = self.contexts()?;
        contexts.generation = generation;
        if generation.is_some() {
            contexts.demoted.remove(snapshot_name);
            contexts.by_snapshot.insert(
                snapshot_name.to_owned(),
                PastPeelEntry {
                    fingerprint,
                    context,
                },
            );
        } else {
            contexts.clear();
        }
        Ok(())
    }

    /// Observe the content and generation together only at replay boundaries,
    /// never on the ordinary cached-context path.
    pub(super) fn replay_state(
        storage: &impl StorageProvider,
        group_id: &GroupId,
    ) -> Result<Option<PastPeelReplayState>, EngineError> {
        let Some(before) = storage.past_peel_context_generation() else {
            return Ok(None);
        };
        let fingerprint = storage.group_replay_state_fingerprint(group_id)?;
        let after = storage.past_peel_context_generation();
        Ok((Some(before) == after).then_some((before, fingerprint)))
    }

    pub(super) fn advance_after_restore(
        &self,
        before: Option<PastPeelReplayState>,
        after: Option<PastPeelReplayState>,
    ) -> Result<(), EngineError> {
        let mut contexts = self.contexts()?;
        if let (Some((before_generation, before_state)), Some((after_generation, after_state))) =
            (before, after)
        {
            let unchanged = before_generation == after_generation
                || before_state
                    .zip(after_state)
                    .is_some_and(|(before, after)| before == after);
            if contexts.generation == Some(before_generation) && unchanged {
                contexts.generation = Some(after_generation);
                return Ok(());
            }
        }
        // Unproven: nothing stays valid unchecked, but a demoted entry can
        // still prove itself by fingerprint.
        contexts.demote();
        contexts.generation = None;
        Ok(())
    }

    fn contexts(&self) -> Result<std::sync::MutexGuard<'_, PastPeelContexts>, EngineError> {
        self.contexts
            .lock()
            .map_err(|_| EngineError::Backend("past peel cache poisoned".into()))
    }
}

/// What re-attempting a failed peel found, and how many retained-anchor
/// contexts it had to derive by rewinding live state because no cache held
/// them.
struct RecoveryPeel {
    recovery: Option<PastPeelRecovery>,
    derived_contexts: u64,
}

impl<'a> DeferredPeelSweep<'a> {
    /// Ordinary live ingest: no sweep, no candidate branches, no contest.
    pub(crate) const LIVE: Self = Self {
        drain: ConvergenceDrain::Now,
        branch_contexts: &[],
        past_contexts: None,
    };

    pub(crate) fn over_branches(peel: &'a CandidateBranchPeel) -> Self {
        Self {
            drain: ConvergenceDrain::DeferredToCaller,
            branch_contexts: &peel.contexts,
            past_contexts: None,
        }
    }

    pub(super) fn with_past_contexts(mut self, contexts: Option<&'a PastPeelContextCache>) -> Self {
        self.past_contexts = contexts;
        self
    }

    fn branch_contexts(&self) -> &'a [CandidateBranchPeelContext] {
        self.branch_contexts
    }

    /// Whether this sweep materialized a rival branch's state — i.e. whether it
    /// can read traffic this device's own lineage cannot.
    pub(crate) fn has_branch_contexts(&self) -> bool {
        !self.branch_contexts.is_empty()
    }

    /// When a sweep buffers evidence, the drain waits for the whole
    /// batch. See [`ConvergenceDrain::DeferredToCaller`].
    fn drain_policy(&self) -> ConvergenceDrain {
        self.drain
    }
}

/// What the ingest seam wants done when it hands a message to convergence.
struct ConvergenceHandoff<'a> {
    /// Stable low-cardinality label recorded when a raw transport wrapper
    /// leaves the deferred-peel retry lifecycle.
    wrapper_retirement_reason: &'a str,
    drain: ConvergenceDrain,
}

/// Whether buffering a message into convergence also drains the group.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConvergenceDrain {
    /// Drain immediately. One inbound message arrived and its caller wants the
    /// verdict that message produces.
    Now,
    /// Leave the drain to the caller, which runs exactly one over the whole
    /// batch it is buffering.
    ///
    /// A deferred-peel sweep recovers many rows at once and they are a single
    /// evidence set — often the two halves of one fork, since a sweep becomes
    /// productive precisely when a rival branch first becomes readable.
    /// Draining per row lets a pass freeze on a PREFIX of that set and settle a
    /// verdict the remaining rows would have changed, then terminalize the
    /// losers of a decision made on incomplete evidence.
    DeferredToCaller,
}

struct PastPeelRecovery {
    peeled: cgka_traits::ingest::PeeledMessage,
    source_epoch: EpochId,
    source: PeelRecoverySource,
    attempt_count: u64,
}

/// A direct receive's durable work, prepared before its transaction commits.
/// Application delivery and hot-state updates only happen after this returns.
enum DirectMessageContent {
    Application {
        event: Box<GroupEvent>,
        previous: Option<(MessageState, EpochId)>,
    },
    UnattributableApplication,
    InvalidApplicationPayload,
    RejectedApplication(InputRejectionCategory),
    Proposal(Box<QueuedProposal>),
    RejectedProposal(ProposalRejectionCategory),
    ExternalJoinProposal,
    OwnEcho,
    UnexpectedCommit,
}

struct DirectApplicationContext<'a> {
    group_id: &'a GroupId,
    msg: &'a TransportMessage,
    msg_epoch: EpochId,
    current_epoch: EpochId,
    recovered_source_retention: Option<(EpochId, Option<u64>)>,
}

/// Which non-live context read a message the live peel could not.
enum PeelRecoverySource {
    /// A retained snapshot of an epoch on this device's own canonical lineage,
    /// carrying the retention policy in force in that state.
    RetainedAnchor {
        snapshot_name: String,
        message_retention_seconds: Option<u64>,
    },
    /// A candidate branch state materialized by the convergence sweep — a
    /// lineage this device has NOT adopted.
    ///
    /// Deliberately carries no retention policy. A message readable only under
    /// an unadopted branch never reaches the live apply, which is the sole
    /// consumer of one; holding a field here would invite a future caller to
    /// read a retention policy out of a lineage this device has not accepted.
    CandidateBranch { branch_id: String },
}

impl PeelRecoverySource {
    /// Stable low-cardinality label for the forensic audit trail.
    fn label(&self) -> String {
        match self {
            Self::RetainedAnchor { snapshot_name, .. } => snapshot_name.clone(),
            Self::CandidateBranch { branch_id } => format!("candidate-branch-{branch_id}"),
        }
    }

    fn is_candidate_branch(&self) -> bool {
        matches!(self, Self::CandidateBranch { .. })
    }

    /// The `(source epoch, retention)` pair the live apply may consume — `None`
    /// for a context the live apply is not reachable from.
    fn live_apply_retention(&self, source_epoch: EpochId) -> Option<(EpochId, Option<u64>)> {
        match self {
            Self::RetainedAnchor {
                message_retention_seconds,
                ..
            } => Some((source_epoch, *message_retention_seconds)),
            Self::CandidateBranch { .. } => None,
        }
    }
}

struct RetainedSelfRemoveProposal {
    leaf: openmls::prelude::LeafNodeIndex,
    digest: [u8; 32],
    queued: QueuedProposal,
}

enum ScheduledAutoCommitReplay {
    Staged,
    NotApplicable,
}

/// Which lower bound on "this local copy's history" an epoch sits below.
///
/// Reported apart rather than collapsed to a boolean because they are
/// different statements about the device: `PreMembership` says it was not in
/// the group yet, `BelowCopyInstall` says it was, in an interval this copy
/// replaced. See [`Engine::epoch_below_this_copys_history`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum BelowCopyHistory {
    /// Below `Group::join_epoch` — before this device's first membership.
    PreMembership,
    /// Below `Group::local_copy_install_epoch` — before the Welcome that
    /// installed the CURRENT copy, which is where a replacement copy's own
    /// history begins.
    BelowCopyInstall,
}

impl<S: StorageProvider> Engine<S> {
    fn terminalize_rejected_message(
        &mut self,
        group_id: &GroupId,
        msg_id: &MessageId,
        raw_msg_id: Option<&MessageId>,
        reported_epoch: Option<EpochId>,
        reason: &'static str,
        outcome: IngestOutcome,
    ) -> Result<IngestOutcome, EngineError> {
        match reported_epoch {
            Some(epoch) => {
                self.update_stored_message_state_reported_at(msg_id, MessageState::Failed, epoch)?;
            }
            None => {
                self.update_stored_message_state(msg_id, MessageState::Failed)?;
            }
        }
        if let Some(raw_msg_id) = raw_msg_id {
            self.mark_raw_transport_message_failed_if_awaiting_retry(raw_msg_id, reason)?;
        }
        self.audit_group(
            group_id,
            marmot_forensics::AuditEventKind::Rejection {
                msg_id: hex::encode(msg_id.as_slice()),
                reason: reason.to_string(),
            },
        );
        Ok(outcome)
    }

    fn terminalize_rejected_proposal(
        &mut self,
        group_id: &GroupId,
        msg_id: &MessageId,
        raw_msg_id: Option<&MessageId>,
        reported_epoch: Option<EpochId>,
        category: ProposalRejectionCategory,
    ) -> Result<IngestOutcome, EngineError> {
        let reason = crate::app_components::proposal_rejection_category_tag(category);
        self.terminalize_rejected_message(
            group_id,
            msg_id,
            raw_msg_id,
            reported_epoch,
            reason,
            IngestOutcome::Rejected { category },
        )
    }

    /// Whether a delivery that hit the Welcome content dedup marker names a
    /// KeyPackage publication this device never held
    /// (`group_lifecycle::joined_welcome_names_another_key_package`).
    pub(crate) fn joined_welcome_names_another_key_package(
        &self,
        content_id: Option<&WelcomeContentId>,
        peeled: Option<&cgka_traits::ingest::PeeledMessage>,
    ) -> Result<bool, EngineError> {
        let (
            Some(content_id),
            Some(cgka_traits::ingest::PeeledMessage {
                content:
                    PeeledContent::Welcome {
                        bytes,
                        key_package_event_id: Some(claimed),
                        ..
                    },
                ..
            }),
        ) = (content_id, peeled)
        else {
            return Ok(false);
        };
        if !content_id.is_settled(self.storage.as_ref())? {
            return Ok(false);
        }
        let ciphersuite =
            welcome_ciphersuite_from_bytes(bytes.as_slice()).unwrap_or(self.ciphersuite);
        let lifecycle = match self.storage.maintenance_storage() {
            Some(maintenance) => maintenance.key_package_lifecycle(u16::from(ciphersuite))?,
            None => None,
        };
        Ok(group_lifecycle::joined_welcome_names_another_key_package(
            lifecycle.as_ref(),
            Some(claimed),
        ))
    }

    /// Route an account-inbox delivery: one for another client is ignored, and
    /// one for this client stops here for the caller to unseal, since the
    /// engine never calls the account signer.
    pub(crate) fn ingest_welcome(&self, recipient: &MemberId) -> IngestOutcome {
        // Welcome recipients are checked at the engine layer as well as the
        // transport layer. Test harnesses broadcast messages to all clients,
        // and multi-device or broadcast transports may break a one-pubkey-per-
        // member assumption. `NotForThisClient` also makes routing failures
        // easier to distinguish from decryption failures.
        if recipient != self.identity.self_id() {
            return IngestOutcome::Ignored {
                category: InputRejectionCategory::WrongRecipient,
            };
        }
        IngestOutcome::InboxSealed
    }

    /// Finish an account-inbox delivery addressed to this client, given the
    /// caller's unseal result. A failed unseal gets the disposition a failed
    /// peel got before sealing left the engine.
    pub(crate) fn ingest_welcome_unsealed(
        &mut self,
        msg: &TransportMessage,
        unsealed: Result<cgka_traits::ingest::PeeledMessage, PeelerError>,
        ratchet_tree: Option<&[u8]>,
    ) -> Result<IngestOutcome, EngineError> {
        let peeled = match unsealed {
            Ok(cgka_traits::ingest::PeeledMessage {
                content: PeeledContent::GroupRecovery { recovery },
                ..
            }) => {
                // Account control has no engine-owned durable disposition. The
                // runtime must authorize and persist it before receipt dedup.
                self.retryable_unpersisted_ingest_id = Some(msg.id.clone());
                return Ok(IngestOutcome::GroupRecovery { recovery });
            }
            result => result.map_err(EngineError::Peeler),
        };
        let prepared = peeled.and_then(|peeled| {
            let content_id = WelcomeContentId::of(&peeled)?;
            Ok((peeled, content_id))
        });
        let (peeled_welcome, content_id, joined) = match prepared {
            Ok((peeled, content_id)) => {
                let joined = self.do_join_welcome(
                    msg.clone(),
                    (&peeled, content_id.clone()),
                    group_lifecycle::WelcomeRoute::Delivery,
                    ratchet_tree,
                );
                (Some(peeled), Some(content_id), joined)
            }
            Err(error) => (None, None, Err(error)),
        };
        self.welcome_join_outcome(msg, content_id, peeled_welcome.as_ref(), joined)
    }

    /// The ingest outcome of a Welcome join, shared by both Welcome routes.
    /// Any classifiable failure is terminal input, not a failure of the drain;
    /// storage and internal transition failures still propagate.
    pub(crate) fn welcome_join_outcome(
        &mut self,
        msg: &TransportMessage,
        content_id: Option<WelcomeContentId>,
        peeled_welcome: Option<&cgka_traits::ingest::PeeledMessage>,
        joined: Result<GroupId, EngineError>,
    ) -> Result<IngestOutcome, EngineError> {
        match joined {
            Ok(gid) => {
                self.persist_transport_message(msg, &gid, EpochId(0), MessageState::Processed)?;
                Ok(IngestOutcome::Processed)
            }
            Err(EngineError::WelcomeAlreadyProcessed) => {
                self.storage.put_ingress_dedup_marker(&msg.id)?;
                // Another device's delivery of a Welcome this device already
                // joined is not addressed to it either. Only this wrapper is
                // remembered, as for the same delivery before the join.
                let category = if self
                    .joined_welcome_names_another_key_package(content_id.as_ref(), peeled_welcome)?
                {
                    InputRejectionCategory::NotAddressedToThisDevice
                } else {
                    InputRejectionCategory::Duplicate
                };
                Ok(IngestOutcome::Ignored { category })
            }
            Err(EngineError::InvalidTransition(error)) => {
                // The offer may have arrived under another transport wrapper.
                // It owns the content but must remain eligible for ordinary
                // trusted-removal reentry as well as explicit confirmation.
                let content_id = content_id.ok_or(EngineError::InvalidWelcome)?;
                if self.storage.list_welcomes()?.iter().any(|candidate| {
                    candidate
                        .rejoin
                        .as_ref()
                        .is_some_and(|rejoin| content_id.offered_by(rejoin))
                }) {
                    Ok(IngestOutcome::LocalState {
                        state: LocalIngestState::RejoinConfirmationRequired,
                    })
                } else {
                    Err(EngineError::InvalidTransition(error))
                }
            }
            Err(EngineError::Peeler(PeelerError::WrongRecipient)) => {
                self.storage.put_ingress_dedup_marker(&msg.id)?;
                Ok(IngestOutcome::Ignored {
                    category: InputRejectionCategory::WrongRecipient,
                })
            }
            Err(EngineError::WelcomeAuthorBlocked) => {
                if let Some(checker) = &self.welcome_author_block_checker {
                    checker.record_blocked_welcome_dismissed(&msg.id)?;
                }
                self.storage.put_ingress_dedup_marker(&msg.id)?;
                Ok(IngestOutcome::Ignored {
                    category: InputRejectionCategory::WrongRecipient,
                })
            }
            Err(
                EngineError::WelcomeNotAddressedToThisDevice
                | EngineError::Peeler(PeelerError::NotAddressedToThisDevice),
            ) => {
                // Another device's delivery, not a failed join. Only this
                // wrapper is remembered: this device's own delivery can
                // carry the same Welcome content and must still open.
                self.storage.put_ingress_dedup_marker(&msg.id)?;
                Ok(IngestOutcome::Ignored {
                    category: InputRejectionCategory::NotAddressedToThisDevice,
                })
            }
            Err(EngineError::ReInitDeferred) => {
                // Deferred without writing an ingress dedup marker so settlement or
                // re-evaluation on the predecessor group can join cleanly.
                let group_id = self
                    .storage
                    .list_welcomes()?
                    .into_iter()
                    .find(|w| w.message_id == msg.id)
                    .and_then(|w| w.reinit_deferred.map(|d| d.old_group_id))
                    .unwrap_or_else(|| GroupId::new(vec![]));
                Ok(IngestOutcome::Buffered {
                    group_id,
                    epoch: EpochId(0),
                })
            }
            Err(EngineError::ReInitDeferredCapacity { group_id }) => {
                // Non-terminal capacity refusal: never write an ingress dedup marker so
                // same-id redelivery can retry once deferred capacity frees up.
                Ok(IngestOutcome::ResourceRefused {
                    group_id,
                    resource: cgka_traits::ingest::InboundResourceLimit::TransportDeferredCapacity,
                })
            }
            Err(error) if group_lifecycle::terminal_welcome_error(&error) => {
                self.storage.put_ingress_dedup_marker(&msg.id)?;
                let category = match error {
                    EngineError::MissingWelcomeKeyPackage => {
                        InputRejectionCategory::MissingWelcomeKeyPackage
                    }
                    EngineError::Peeler(PeelerError::InvalidSignature)
                    | EngineError::InvalidCredentialIdentity(_)
                    | EngineError::InvalidAccountIdentityProof(_) => {
                        InputRejectionCategory::InvalidSignature
                    }
                    EngineError::MissingRequiredCapabilities { .. }
                    | EngineError::UnsupportedCiphersuite { .. } => {
                        InputRejectionCategory::UnsupportedRequiredFeature
                    }
                    EngineError::NotGroupAdmin { .. }
                    | EngineError::UnexpectedDeviceGroupWelcome
                    | EngineError::ReInitPredecessorMismatch
                    | EngineError::ReInitLeafMismatch
                    | EngineError::ReInitAuthorizationFailed(_)
                    | EngineError::Peeler(PeelerError::LegacyWelcomeRejected) => {
                        InputRejectionCategory::AuthorizationFailed
                    }
                    _ => InputRejectionCategory::InvalidEncoding,
                };
                Ok(IngestOutcome::Ignored { category })
            }
            Err(other) => Err(other),
        }
    }

    pub(crate) fn ingest_group_message(
        &mut self,
        msg: &TransportMessage,
        transport_group_id: Vec<u8>,
    ) -> Result<IngestOutcome, EngineError> {
        match self.ingest_group_message_from_sweep(
            msg,
            transport_group_id,
            DeferredPeelSweep::LIVE,
        )? {
            GroupMessageIngestOutcome::Outcome(outcome) => Ok(outcome),
            GroupMessageIngestOutcome::Deferred(group_id) => {
                let lineage = self.deferral_lineage(&group_id)?;
                Ok(IngestOutcome::TransportDeferred { group_id, lineage })
            }
        }
    }

    /// [`Self::ingest_group_message`] on behalf of a deferred-peel sweep.
    ///
    /// The sweep supplies the candidate branch states it materialized, which
    /// the peel-recovery fallback offers to a row the live context cannot read;
    /// a non-empty set also marks the graph contested, which changes how a
    /// recovered application message is routed (see the evidence guard below).
    /// Every other step, from dedup to terminal classification, is shared with
    /// the ordinary path.
    pub(super) fn ingest_group_message_from_sweep(
        &mut self,
        msg: &TransportMessage,
        transport_group_id: Vec<u8>,
        sweep: DeferredPeelSweep<'_>,
    ) -> Result<GroupMessageIngestOutcome, EngineError> {
        let reported = |outcome| Ok(GroupMessageIngestOutcome::Outcome(outcome));
        let group_id = self.resolve_or_backfill_group_id_for_transport(&transport_group_id)?;

        // Before a fresh Welcome, no group message may restart abandoned work.
        // After joining, use MLS validation and its join-epoch bound: outer
        // transport timestamps cannot safely reject traffic from skewed clocks.
        if self.storage.is_group_forgotten(&group_id)? {
            return reported(IngestOutcome::Ignored {
                category: InputRejectionCategory::UnknownGroup,
            });
        }

        // Authenticated terminal evidence is permanent. Drop late traffic
        // before the missing-OpenMLS fallback can retain it as retryable
        // unknown-group input.
        if self.storage.disband_tombstone(&group_id)?.is_some()
            || self.has_reinit_tombstone(&group_id)?
        {
            self.storage.put_ingress_dedup_marker(&msg.id)?;
            return reported(IngestOutcome::Ignored {
                category: InputRejectionCategory::UnknownGroup,
            });
        }

        // A failed rewind restore quarantines its group before anything below
        // reads the group's record (mdk#3272).
        self.quarantine_failed_rewinds();

        // A copy already marked removed refuses group traffic on the durable
        // record alone — before hydration and before the OpenMLS load — so
        // continued relay traffic for a group this device left costs no epoch
        // load. The `!is_active()` arm below is only reached before the marker
        // exists: it realizes the removal, writes it, and from then on this
        // gate answers.
        //
        // Refused, but RETAINED in the removed copy's bounded ring
        // (`retain_transport_message_refused_while_removed`). A removed device
        // is routinely re-added by an admin, and commits published between that
        // Welcome's minting and its delivery arrive here. Nothing re-fetches an
        // id this gate refuses — the relay SDK marks an event seen on first
        // arrival whatever the engine answered, the app's backfill is unfloored
        // and the transport cursor is account-wide, and the join arms no fetch
        // — so the bytes in hand are the device's only copy. Keeping them lets
        // `do_join_welcome`'s `replay_buffered_messages` apply them at the
        // re-join with no relay involvement. The ring is what keeps that from
        // being unbounded ledger growth for a group this device left.
        //
        // A row already retained when this fires keeps exactly the state it
        // has, because the helper only writes when there is no row. The two
        // seams that retire a replayed row — `replay_buffered_messages` and
        // `reingest_deferred_peel_row` — handle `Removed` explicitly for that
        // reason: their catch-alls would stamp an unresolved row `Processed`,
        // and `recorded_message_outcome` answers `Duplicate` for every terminal
        // state, so a never-applied message would be dead for this device
        // (graph seeding is not the hazard: it skips raw-transport payloads).
        //
        // A quarantined group's record is not live state and the gated read
        // refuses it (mdk#364, mdk#3272): after a failed rewind restore its
        // `removed` flag is a retained anchor's. Its input goes straight to
        // the quarantine gate below, which retains it.
        if self.quarantined_reason(&group_id).is_none() {
            if let Some(record) = self
                .stored_group_record(&group_id)?
                .filter(|group| group.removed)
            {
                self.retain_transport_message_refused_while_removed(msg, &group_id, record.epoch)?;
                return reported(IngestOutcome::LocalState {
                    state: LocalIngestState::Removed,
                });
            }

            // mdk#1161: an inbound message for a seeded-but-unhydrated group
            // runs that group's full hydration first, so the peel below sees
            // validated live state. A hydration failure quarantines the group
            // and the quarantine gate below retains this input for post-repair
            // replay.
            let _ = self.ensure_hydrated(&group_id);
        }

        // Quarantine gate (mdk#364): a group frozen by hydration
        // quarantine must not process any input — its OpenMLS state may load
        // fine (e.g. MemberValidationFailed) and a merged commit would call
        // set_stable, silently re-activating a group validation rejected.
        // Retain the raw transport durably instead: PeelDeferred rows are
        // excluded from settlement math and replay through
        // retry_deferred_peels once repair clears the quarantine.
        if self.quarantined_reason(&group_id).is_some() {
            let prepared = match self.prepare_deferred_peel_payload(msg) {
                Ok(prepared) => prepared,
                Err(DeferredPeelPayloadPreparationError::Storage(error)) => {
                    return Err(EngineError::Storage(error));
                }
                Err(DeferredPeelPayloadPreparationError::CodecLimit) => {
                    return reported(self.peel_deferred_capacity_refused(&group_id, &msg.id));
                }
            };
            let deferred_payload_bytes = prepared.encoded_payload.len();
            if self.has_peel_deferred_capacity(
                &group_id,
                prepared.previous_payload_bytes,
                deferred_payload_bytes,
            )? {
                self.persist_encoded_transport_message_for_existing_group(
                    msg,
                    &group_id,
                    EpochId(0),
                    MessageState::PeelDeferred,
                    prepared.encoded_payload,
                )?;
                self.note_peel_deferred_row_persisted(&group_id, &msg.id, deferred_payload_bytes);
                self.audit_group(
                    &group_id,
                    crate::audit_helpers::message_state_changed_event(
                        hex::encode(msg.id.as_slice()),
                        MessageState::PeelDeferred,
                        crate::message_disposition::MessageDisposition::Quarantined.tag(),
                    ),
                );
            } else {
                return reported(self.peel_deferred_capacity_refused(&group_id, &msg.id));
            }
            return reported(IngestOutcome::LocalState {
                state: LocalIngestState::Quarantined,
            });
        }

        // mdk#971: sync a durable Unrecoverable halt into memory before the
        // can_ingest gate so a restart cannot accept group-state changes on an
        // unrepaired base. Runs before the OpenMLS provider borrow below.
        let _ = self.sync_unrecoverable_halt_from_storage(&group_id)?;
        self.resume_unfinished_staging_cleanup(&group_id)?;

        // Load MlsGroup from storage.
        let mut mls_group = match self.take_mls_group(&group_id) {
            Ok(Some(g)) => g,
            Ok(None) => {
                self.persist_transport_message_for_existing_group(
                    msg,
                    &group_id,
                    EpochId(0),
                    MessageState::Retryable,
                )?;
                // Unknown-group traffic is deliberately not retained when
                // no group row exists (#740: unknown-route floods must
                // not consume storage), so this ignore is not terminal
                // evidence either. Keep the id out of the in-memory seen
                // cache: if this client later joins the group (a Welcome
                // that raced behind its commits), relay redelivery of the
                // same event must process instead of classifying as a
                // duplicate of a message that left no durable record.
                self.retryable_unpersisted_ingest_id = Some(msg.id.clone());
                return reported(IngestOutcome::Ignored {
                    category: InputRejectionCategory::UnknownGroup,
                });
            }
            Err(e) => {
                return Err(EngineError::Backend(format!("load: {e:?}")));
            }
        };

        // Must be ingestible in current EpochState. PendingPublish / Merging
        // store the transport message for deterministic replay once the
        // group returns to Stable.
        let current_epoch = EpochId(mls_group.epoch().as_u64());
        if !mls_group.is_active() && !self.reinit_candidate_pending(&group_id)? {
            // The persisted OpenMLS group state is `Inactive`: retained
            // canonical state records our own removal. This is
            // authenticated evidence (a merged commit removed our leaf),
            // not a decrypt failure, so later input for this group is
            // `SelfEvicted` and must perform "realizing removal" when not
            // already done (member-departure.md), instead of classifying
            // as ordinary stale traffic while the group still presents as
            // active.
            //
            // Same rule as the record gate above, for the same reason: this is
            // the FIRST post-removal message on a copy the marker has not
            // reached yet, and the likeliest shape for it is a commit racing
            // ahead of a re-add Welcome. It joins the same bounded ring, and
            // this arm owes it more than the gate does — the arm runs once per
            // copy, so a message dropped here has no second chance at all.
            // A `Failed` row would be no better than dropping it:
            // `replay_buffered_messages` admits only
            // `Created | Retryable | PeelDeferred`, and `Failed` answers
            // `Duplicate` on redelivery. An already-retained row keeps exactly
            // the state it has — the `Removed` arms in
            // `replay_buffered_messages` and `reingest_deferred_peel_row` keep
            // it that way.
            self.realize_self_eviction(&group_id, current_epoch)?;
            self.return_unmodified_mls_group(&group_id, mls_group);
            // Stamped with the record's own epoch, matching the gate above and
            // the floor `do_join_welcome` hands
            // `reopen_rows_refused_by_the_removed_copy`; realization writes the
            // marker but does not advance the epoch. Re-reading the record also
            // discharges the retention helper's group-existence precondition:
            // no record, no ring to retain into.
            if let Some(record) = self.stored_group_record(&group_id)? {
                self.retain_transport_message_refused_while_removed(msg, &group_id, record.epoch)?;
            }
            return reported(IngestOutcome::LocalState {
                state: LocalIngestState::Removed,
            });
        }
        if !self.epoch_manager.can_ingest(&group_id) {
            // No peel happened, so nobody opened these bytes: the row stays the
            // only redelivery source, which is why no caller may read this
            // `Buffered` as licence to retire it (AGENTS.md, "a `Buffered`
            // outcome never lets the caller retire the wrapper"). Write-once for
            // the same reason `retain_transport_message_refused_while_removed`
            // is: internal replay re-enters ingest below the durable dedup seam,
            // and re-stamping a `PeelDeferred` row `Retryable` would drop its
            // deferred-peel lifecycle and leak its flood-cap slot (mdk#339).
            if !self.raw_transport_row_awaiting_retry(&msg.id)? {
                self.persist_transport_message(
                    msg,
                    &group_id,
                    current_epoch,
                    MessageState::Retryable,
                )?;
            }
            self.return_unmodified_mls_group(&group_id, mls_group);
            return reported(IngestOutcome::Buffered {
                group_id,
                epoch: current_epoch,
            });
        }

        let live_past_contexts = if sweep.past_contexts.is_none() {
            self.past_peel_contexts(&group_id)
        } else {
            None
        };
        let sweep = DeferredPeelSweep {
            drain: sweep.drain,
            branch_contexts: sweep.branch_contexts,
            past_contexts: sweep.past_contexts.or(live_past_contexts.as_deref()),
        };

        // Peel only after the group and its ingest gate have been checked.
        let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, self.storage.mls_storage());
        let raw_msg_id = msg.id.clone();
        let msg_id_hex = hex::encode(raw_msg_id.as_slice());
        let (prepared, peel_result) = if !mls_group.is_active() {
            match self.peeler.prepare_group_message(msg) {
                Ok(prepared) => (Some(prepared), Err(PeelerError::DecryptFailed)),
                Err(error) => (None, Err(error)),
            }
        } else {
            let ctx = group_lifecycle::build_group_context_snapshot(&mls_group, &provider)?;
            match self.peeler.prepare_group_message(msg) {
                Ok(prepared) => {
                    let result = self.peeler.peel_group_message(&prepared, &ctx);
                    (Some(prepared), result)
                }
                Err(error) => (None, Err(error)),
            }
        };
        // Plain decrypt misses are expected for future epochs, pre-join
        // messages, and retained-snapshot fallback. The terminal state
        // transition below is the useful audit breadcrumb for no-snapshot
        // deferrals; logging every raw miss here swamps the audit receiver
        // with routine retry noise.
        if !matches!(&peel_result, Err(PeelerError::DecryptFailed)) {
            let raw_outcome = match &peel_result {
                Ok(_) => marmot_forensics::PeelerOutcomeKind::Success,
                Err(PeelerError::StaleEpoch { .. }) => {
                    marmot_forensics::PeelerOutcomeKind::StaleEpoch
                }
                Err(PeelerError::Malformed(_)) => marmot_forensics::PeelerOutcomeKind::Malformed,
                Err(PeelerError::InvalidSignature) => {
                    marmot_forensics::PeelerOutcomeKind::InvalidSignature
                }
                Err(PeelerError::WrongRecipient) => {
                    marmot_forensics::PeelerOutcomeKind::WrongRecipient
                }
                Err(_) => marmot_forensics::PeelerOutcomeKind::Other,
            };
            self.audit_group(
                &group_id,
                marmot_forensics::AuditEventKind::PeelerOutcome {
                    msg_id: msg_id_hex.clone(),
                    // Artifact kind is unknown until after the peel succeeds.
                    artifact_kind: None,
                    outcome: raw_outcome,
                    fallback_snapshot_used: false,
                    fallback_snapshot_name: None,
                    fallback_snapshot_source_epoch: None,
                    fallback_attempt_count: None,
                    error_kind: match &peel_result {
                        Err(e) => Some(crate::audit_helpers::peeler_error_kind(e).to_string()),
                        Ok(_) => None,
                    },
                    detail: match &peel_result {
                        Err(e) => Some(format!("{e}")),
                        Ok(_) => None,
                    },
                },
            );
        }
        let mut recovered_source_retention = None;
        // Set when the message was readable ONLY under a candidate branch's
        // state, i.e. it belongs to a lineage this device has not adopted.
        let mut recovered_from_candidate_branch = false;
        let peeled = match peel_result {
            Ok(p) => p,
            Err(PeelerError::DecryptFailed) => {
                let recovered = match self.try_peel_group_message_from_recovery_contexts(
                    prepared.as_ref(),
                    &group_id,
                    current_epoch,
                    sweep,
                ) {
                    Ok(peel) => {
                        self.engine_metrics
                            .note_past_peel_context_derivations(peel.derived_contexts);
                        peel.recovery
                    }
                    // Defense-in-depth for the public TransportPeeler
                    // contract: a malformed or invalid-signature verdict
                    // raised only by the snapshot fallback is terminal on
                    // this seam too — never an aborted drain (mdk#707). Not
                    // reachable via the production Nostr peeler (both
                    // checks are deterministic in the message bytes, so
                    // the direct peel catches them first); MissingContext /
                    // storage errors keep propagating as genuine engine
                    // faults.
                    Err(EngineError::Peeler(
                        rejection @ (PeelerError::Malformed(_) | PeelerError::InvalidSignature),
                    )) => {
                        let category = if matches!(rejection, PeelerError::InvalidSignature) {
                            InputRejectionCategory::InvalidSignature
                        } else {
                            InputRejectionCategory::InvalidEncoding
                        };
                        self.return_unmodified_mls_group(&group_id, mls_group);
                        return reported(self.terminal_peel_rejection_ignored(
                            &raw_msg_id,
                            &msg.id,
                            "malformed_payload_snapshot_fallback",
                            category,
                        )?);
                    }
                    Err(EngineError::Peeler(PeelerError::WrongRecipient)) => {
                        self.return_unmodified_mls_group(&group_id, mls_group);
                        return reported(self.terminal_peel_rejection_ignored(
                            &raw_msg_id,
                            &msg.id,
                            "wrong_recipient_snapshot_fallback",
                            InputRejectionCategory::WrongRecipient,
                        )?);
                    }
                    Err(e) => return Err(e),
                };
                if let Some(recovery) = recovered {
                    recovered_source_retention =
                        recovery.source.live_apply_retention(recovery.source_epoch);
                    recovered_from_candidate_branch = recovery.source.is_candidate_branch();
                    self.audit_group(
                        &group_id,
                        marmot_forensics::AuditEventKind::PeelerOutcome {
                            msg_id: msg_id_hex.clone(),
                            artifact_kind: None,
                            outcome: marmot_forensics::PeelerOutcomeKind::Success,
                            fallback_snapshot_used: true,
                            fallback_snapshot_name: Some(recovery.source.label()),
                            fallback_snapshot_source_epoch: Some(recovery.source_epoch.0),
                            fallback_attempt_count: Some(recovery.attempt_count),
                            error_kind: None,
                            detail: Some("recovered_after_decrypt_failed".to_string()),
                        },
                    );
                    recovery.peeled
                } else {
                    // Flood cap (mdk#339): raw transport ids are
                    // attacker-controllable, so retained rows are capped
                    // per group; at the cap, new undecryptable input is
                    // dropped unpersisted and transport redelivery is the
                    // recovery path once the backlog drains.
                    let prepared = match self.prepare_deferred_peel_payload(msg) {
                        Ok(prepared) => prepared,
                        Err(DeferredPeelPayloadPreparationError::Storage(error)) => {
                            self.return_unmodified_mls_group(&group_id, mls_group);
                            return Err(EngineError::Storage(error));
                        }
                        Err(DeferredPeelPayloadPreparationError::CodecLimit) => {
                            self.return_unmodified_mls_group(&group_id, mls_group);
                            return reported(
                                self.peel_deferred_capacity_refused(&group_id, &msg.id),
                            );
                        }
                    };
                    let deferred_payload_bytes = prepared.encoded_payload.len();
                    if !self.has_peel_deferred_capacity(
                        &group_id,
                        prepared.previous_payload_bytes,
                        deferred_payload_bytes,
                    )? {
                        tracing::debug!(
                            target: "cgka_engine::message_processor",
                            method = "ingest_group_message",
                            "peel-deferred row cap reached; dropping undecryptable input unpersisted"
                        );
                        self.return_unmodified_mls_group(&group_id, mls_group);
                        return reported(self.peel_deferred_capacity_refused(&group_id, &msg.id));
                    }
                    self.persist_encoded_transport_message_for_existing_group(
                        msg,
                        &group_id,
                        current_epoch,
                        MessageState::PeelDeferred,
                        prepared.encoded_payload,
                    )?;
                    self.note_peel_deferred_row_persisted(
                        &group_id,
                        &msg.id,
                        deferred_payload_bytes,
                    );
                    // A stable peel context may never change again. Keep
                    // the group scheduled so the durable residence
                    // deadline can retire this row without unrelated
                    // traffic.
                    self.schedule_pending_convergence_group(&group_id);
                    self.audit_group(
                        &group_id,
                        crate::audit_helpers::message_state_changed_event(
                            msg_id_hex.clone(),
                            MessageState::PeelDeferred,
                            crate::message_disposition::MessageDisposition::RetryPending.tag(),
                        ),
                    );
                    self.return_unmodified_mls_group(&group_id, mls_group);
                    return Ok(GroupMessageIngestOutcome::Deferred(group_id));
                }
            }
            Err(PeelerError::StaleEpoch {
                message_epoch,
                context_epoch,
            }) => {
                let recovered = match self.try_peel_group_message_from_recovery_contexts(
                    prepared.as_ref(),
                    &group_id,
                    current_epoch,
                    sweep,
                ) {
                    Ok(peel) => {
                        self.engine_metrics
                            .note_past_peel_context_derivations(peel.derived_contexts);
                        peel.recovery
                    }
                    // Defense-in-depth for the public TransportPeeler
                    // contract: a malformed or invalid-signature verdict
                    // raised only by the snapshot fallback is terminal on
                    // this seam too — never an aborted drain (mdk#707). Not
                    // reachable via the production Nostr peeler (both
                    // checks are deterministic in the message bytes, so
                    // the direct peel catches them first); MissingContext /
                    // storage errors keep propagating as genuine engine
                    // faults.
                    Err(EngineError::Peeler(
                        rejection @ (PeelerError::Malformed(_) | PeelerError::InvalidSignature),
                    )) => {
                        let category = if matches!(rejection, PeelerError::InvalidSignature) {
                            InputRejectionCategory::InvalidSignature
                        } else {
                            InputRejectionCategory::InvalidEncoding
                        };
                        self.return_unmodified_mls_group(&group_id, mls_group);
                        return reported(self.terminal_peel_rejection_ignored(
                            &raw_msg_id,
                            &msg.id,
                            "malformed_payload_snapshot_fallback",
                            category,
                        )?);
                    }
                    Err(EngineError::Peeler(PeelerError::WrongRecipient)) => {
                        self.return_unmodified_mls_group(&group_id, mls_group);
                        return reported(self.terminal_peel_rejection_ignored(
                            &raw_msg_id,
                            &msg.id,
                            "wrong_recipient_snapshot_fallback",
                            InputRejectionCategory::WrongRecipient,
                        )?);
                    }
                    Err(e) => return Err(e),
                };
                if let Some(recovery) = recovered {
                    recovered_source_retention =
                        recovery.source.live_apply_retention(recovery.source_epoch);
                    recovered_from_candidate_branch = recovery.source.is_candidate_branch();
                    self.audit_group(
                        &group_id,
                        marmot_forensics::AuditEventKind::PeelerOutcome {
                            msg_id: msg_id_hex.clone(),
                            artifact_kind: None,
                            outcome: marmot_forensics::PeelerOutcomeKind::Success,
                            fallback_snapshot_used: true,
                            fallback_snapshot_name: Some(recovery.source.label()),
                            fallback_snapshot_source_epoch: Some(recovery.source_epoch.0),
                            fallback_attempt_count: Some(recovery.attempt_count),
                            error_kind: None,
                            detail: Some("recovered_after_stale_epoch".to_string()),
                        },
                    );
                    recovery.peeled
                } else {
                    // Terminal peel failure. Retire the raw deferred row
                    // (if this came via the retry lifecycle) so it stops
                    // holding a per-group cap slot (mdk#339); a no-op on
                    // the direct path where no deferred row exists.
                    self.mark_raw_transport_message_failed_if_awaiting_retry(
                        &raw_msg_id,
                        "stale_epoch_no_snapshot",
                    )?;
                    self.persist_transport_message(
                        msg,
                        &group_id,
                        current_epoch,
                        MessageState::Failed,
                    )?;
                    self.audit_group(
                        &group_id,
                        crate::audit_helpers::message_state_changed_event(
                            msg_id_hex.clone(),
                            MessageState::Failed,
                            "stale_epoch_no_snapshot",
                        ),
                    );
                    self.return_unmodified_mls_group(&group_id, mls_group);
                    return reported(IngestOutcome::Stale {
                        reason: StaleReason::AlreadyAtEpoch {
                            current: context_epoch,
                            msg_epoch: message_epoch,
                        },
                    });
                }
            }
            Err(rejection @ (PeelerError::Malformed(_) | PeelerError::InvalidSignature)) => {
                // Structurally-invalid or unauthenticated content is
                // ordinary hostile input: anyone can publish to the
                // cleartext routing tag without group membership, and no
                // epoch context can ever make it valid. Terminal —
                // propagating an error here would abort the caller's whole
                // transport drain on one garbage event, starving every
                // message queued behind it. Dropped unpersisted for the
                // same reason as the mdk#339 flood cap: transport ids are
                // attacker-controllable, so durable rows keyed by them
                // would grow without bound. Retire the raw deferred row if
                // this arrived via the retry lifecycle; a no-op on the
                // direct path.
                let reason = if matches!(rejection, PeelerError::InvalidSignature) {
                    "invalid_signature"
                } else {
                    "malformed_payload"
                };
                let category = if matches!(rejection, PeelerError::InvalidSignature) {
                    InputRejectionCategory::InvalidSignature
                } else {
                    InputRejectionCategory::InvalidEncoding
                };
                self.return_unmodified_mls_group(&group_id, mls_group);
                return reported(self.terminal_peel_rejection_ignored(
                    &raw_msg_id,
                    &msg.id,
                    reason,
                    category,
                )?);
            }
            Err(PeelerError::WrongRecipient) => {
                self.return_unmodified_mls_group(&group_id, mls_group);
                return reported(self.terminal_peel_rejection_ignored(
                    &raw_msg_id,
                    &msg.id,
                    "wrong_recipient",
                    InputRejectionCategory::WrongRecipient,
                )?);
            }
            Err(e) => return Err(EngineError::Peeler(e)),
        };
        let mls_bytes = match peeled.content {
            PeeledContent::MlsMessage { bytes } => bytes,
            PeeledContent::Welcome { .. } | PeeledContent::GroupRecovery { .. } => {
                // A group-message envelope that peels to account-inbox content is
                // malformed: terminal. Retire the raw deferred row first
                // so its cap slot is released (mdk#339).
                self.mark_raw_transport_message_failed_if_awaiting_retry(
                    &raw_msg_id,
                    "peeled_welcome_in_group_message",
                )?;
                self.persist_transport_message(
                    msg,
                    &group_id,
                    current_epoch,
                    MessageState::Failed,
                )?;
                self.return_unmodified_mls_group(&group_id, mls_group);
                return reported(IngestOutcome::Ignored {
                    category: InputRejectionCategory::InvalidEncoding,
                });
            }
        };

        // foundation/wire-envelopes.md + protocol-core/inbound-processing.md:
        // the canonical dedup/replay id MUST be stable for the carried
        // protocol bytes and MUST NOT depend on the transport event id. The
        // transport id only acts as the cheap pre-filter at the top of
        // `do_ingest`; the same MLS message re-wrapped in a fresh kind-445
        // envelope (new ephemeral key + nonce -> new transport id, which any
        // member can produce) MUST collapse to a single duplicate outcome.
        // Rebind every downstream storage / convergence / fork-recovery row
        // and the in-memory dedup sets to this content-derived id.
        let content_id = content_dedup_id(&mls_bytes);
        if let Some(outcome) = self.recorded_message_outcome(&content_id)? {
            // Peeling proved which durable content record this wrapper carries.
            // Remember the exact wrapper outside the bounded hostile-input
            // marker pool so a later restart can short-circuit before peel.
            self.storage
                .put_processed_transport_id(&group_id, &raw_msg_id)?;
            // This wrapper is one of the arbitrarily many re-wraps a member can
            // mint for the same MLS bytes, and the content record already
            // stands for them. See AGENTS.md, "a `Buffered` outcome never lets
            // the caller retire the wrapper".
            self.retire_raw_wrapper(&raw_msg_id, &content_id, "content_record_already_durable")?;
            return reported(outcome);
        }
        if self.seen_message_ids.contains(&content_id) {
            self.return_unmodified_mls_group(&group_id, mls_group);
            return reported(IngestOutcome::Ignored {
                category: InputRejectionCategory::Duplicate,
            });
        }
        if self.sent_message_ids.contains(&content_id) {
            self.return_unmodified_mls_group(&group_id, mls_group);
            return reported(IngestOutcome::Ignored {
                category: InputRejectionCategory::OwnEcho,
            });
        }
        let content_msg = TransportMessage {
            id: content_id,
            ..msg.clone()
        };
        // Shadow `msg` for the remainder of this function so every
        // `persist_*`, `update_stored_message_state`, and convergence-buffer
        // storage id keys on the content-derived id. The original transport
        // `msg` is only read above the peel, before this shadow.
        let msg = &content_msg;
        let openmls_msg = TransportMessage {
            payload: mls_bytes.clone(),
            ..msg.clone()
        };

        // Parse into ProtocolMessage. Grab its epoch before process_message
        // consumes it — we need it for the fork-detection branch below.
        let msg_in = match MlsMessageIn::tls_deserialize_exact(mls_bytes.as_slice()) {
            Ok(msg_in) => msg_in,
            Err(_) => {
                // The transport envelope authenticated successfully, but
                // a member is still free to wrap arbitrary bytes. Treat a
                // structurally invalid MLS message as terminal hostile
                // input: returning `Err` here aborts the transport drain
                // and lets the same poison event redeliver forever.
                self.persist_openmls_wire_message_with_processed_transport_id(
                    &openmls_msg,
                    &group_id,
                    current_epoch,
                    MessageState::Failed,
                    &raw_msg_id,
                )?;
                self.mark_raw_transport_message_failed_if_awaiting_retry(
                    &raw_msg_id,
                    "malformed_mls_message",
                )?;
                self.return_unmodified_mls_group(&group_id, mls_group);
                return reported(IngestOutcome::Ignored {
                    category: InputRejectionCategory::InvalidEncoding,
                });
            }
        };
        let body = msg_in.extract();
        let proto: ProtocolMessage = match body {
            MlsMessageBodyIn::PrivateMessage(p) => p.into(),
            MlsMessageBodyIn::PublicMessage(p) => p.into(),
            _ => {
                self.persist_openmls_wire_message_with_processed_transport_id(
                    &openmls_msg,
                    &group_id,
                    current_epoch,
                    MessageState::Failed,
                    &raw_msg_id,
                )?;
                // Peeled successfully but the MLS body is neither a
                // public nor private message: terminal. Retire the raw
                // deferred row so it leaves the retry lifecycle (mdk#339).
                self.mark_raw_transport_message_failed_if_awaiting_retry(
                    &raw_msg_id,
                    "non_mls_message_body",
                )?;
                self.return_unmodified_mls_group(&group_id, mls_group);
                return reported(IngestOutcome::Ignored {
                    category: InputRejectionCategory::InvalidEncoding,
                });
            }
        };

        let msg_epoch = EpochId(proto.epoch().as_u64());
        let msg_content_type = proto.content_type();
        let below_this_copys_history = self.epoch_below_this_copys_history(&group_id, msg_epoch);

        // Pre-membership classification (mdk#339): an application
        // message whose MLS epoch precedes this device's join epoch can
        // never be decrypted here by design — OpenMLS holds no secrets
        // for epochs before the welcome. Classify it terminal before any
        // OpenMLS processing instead of feeding it the retry lifecycle.
        if msg_content_type == ContentType::Application
            && msg_epoch < current_epoch
            && below_this_copys_history == Some(BelowCopyHistory::PreMembership)
        {
            let tag = crate::message_disposition::MessageDisposition::PreMembershipEvent.tag();
            self.persist_openmls_wire_message_with_processed_transport_id(
                &openmls_msg,
                &group_id,
                current_epoch,
                MessageState::Failed,
                &raw_msg_id,
            )?;
            self.audit_group(
                &group_id,
                crate::audit_helpers::message_state_changed_event(
                    hex::encode(msg.id.as_slice()),
                    MessageState::Failed,
                    tag,
                ),
            );
            self.mark_raw_transport_message_failed_if_awaiting_retry(&raw_msg_id, tag)?;
            self.return_unmodified_mls_group(&group_id, mls_group);
            return reported(IngestOutcome::Stale {
                reason: StaleReason::PreMembership,
            });
        }

        // A message this device could read only under a CANDIDATE BRANCH's
        // state belongs to a lineage it has not adopted. Canonical OpenMLS
        // processing cannot accept it — at the same epoch number the rival
        // branch holds different epoch secrets, so `process_message` fails to
        // decrypt — and this seam must derive nothing from it either way. It
        // enters convergence as input for the pass that adjudicates that
        // branch, which is the only seam that authenticates it.
        //
        // While a sweep holds a rival branch's state, an application message
        // takes that same seam whichever context read it. Branch selection
        // weighs app witnesses, and a witness weighs nothing unless the pass
        // sees it. Routing only the rival branch's witnesses into the pass
        // while applying this device's own directly hands the pass a biased
        // sample: the branch this device occupies collects no witnesses and
        // selection is driven off it by construction — the split-brain,
        // inverted. Commits need no such rule; `commit_should_enter_convergence`
        // below decides on epoch, which is already provenance-blind.
        //
        // Keyed on captured contexts, NOT on graph contested-ness. A contested sweep
        // whose enumeration halted holds no rival state, so it reads only this
        // device's own branch — and the pass it would feed almost certainly
        // cannot read the rival either, having halted on the same missing
        // checkpoint or the same budget. Routing traffic there restores no
        // symmetry; it only adds noise.
        //
        // Never admit a message whose claimed epoch predates this copy's own
        // history (`join_epoch` / `local_copy_install_epoch`): candidate
        // branches only extend states at or above that floor, so anything
        // below it belongs to the stale direct-rejection arms below. Commits
        // always take the single history/anchor gate in
        // `commit_should_enter_convergence` below so a candidate-branch outer
        // wrapper cannot smuggle an unanchored or out-of-horizon past commit
        // into convergence.
        let evidence_for_a_contested_pass =
            msg_content_type == ContentType::Application && sweep.has_branch_contexts();
        if below_this_copys_history.is_none()
            && msg_content_type != ContentType::Commit
            && (recovered_from_candidate_branch || evidence_for_a_contested_pass)
        {
            return reported(self.buffer_openmls_message_into_convergence(
                group_id,
                &openmls_msg,
                msg,
                &raw_msg_id,
                msg_epoch,
                ConvergenceHandoff {
                    wrapper_retirement_reason: if recovered_from_candidate_branch {
                        "recovered_under_candidate_branch"
                    } else {
                        "app_evidence_for_contested_pass"
                    },
                    drain: sweep.drain_policy(),
                },
            )?);
        }

        // Set when convergence admission is refused ONLY because the
        // fork-source anchor snapshot is gone for an epoch authenticated local
        // history proves this copy actually held. Within the rewind horizon
        // that absence is abnormal by construction — every canonical
        // advance retains a source-epoch anchor and pruning runs only
        // beyond the horizon — so the WrongEpoch arm below must fail
        // closed loudly instead of silently classifying the rival stale.
        // Commits claiming epochs below this copy's own history — before the
        // device's join epoch, before the current copy was installed, or
        // unanchored epochs never traversed by a creator / legacy record —
        // keep the stale fallback.
        //
        // One rule for every member: an in-horizon rival commit enters
        // distributed convergence whether or not this device is itself
        // the committer that advanced past the rival's source epoch. Own
        // commits materialize inside the pass from their commit-addressed
        // checkpoints, so a committer adjudicates its rival exactly like
        // an observer does.
        let mut convergence_refused_for_missing_anchor = false;
        let commit_should_enter_convergence = if msg_content_type == ContentType::Commit {
            if below_this_copys_history.is_some() {
                false
            } else if msg_epoch >= current_epoch {
                true
            } else {
                let policy = self
                    .convergence_policy_for_group(&group_id)
                    .map_err(|e| EngineError::Backend(format!("load convergence policy: {e}")))?;
                let within_rewind_horizon = current_epoch.0.saturating_sub(msg_epoch.0)
                    <= policy.convergence.max_rewind_commits;
                if !within_rewind_horizon {
                    false
                } else {
                    let anchored_epochs: std::collections::BTreeSet<u64> = self
                        .storage
                        .list_group_snapshots(&group_id)?
                        .into_iter()
                        .filter_map(|name| retained_anchor_epoch_from_snapshot_name(&name))
                        .collect();
                    if anchored_epochs.contains(&msg_epoch.0)
                        || self.active_pass_has_anchored_commit_below(
                            &group_id,
                            msg_epoch,
                            &anchored_epochs,
                        )?
                    {
                        true
                    } else {
                        let proven_local_history = match self.live_group_record(&group_id) {
                            Ok(group) => crate::openmls_projection::missing_anchor_is_proven_local_history_with_anchored_epochs(
                                self.storage.as_ref(),
                                &self.rewinds,
                                &self.crypto,
                                &group,
                                msg_epoch.0,
                                &anchored_epochs,
                            )?,
                            Err(EngineError::Storage(StorageError::NotFound)) => false,
                            Err(error) => return Err(error),
                        };
                        convergence_refused_for_missing_anchor = proven_local_history;
                        false
                    }
                }
            }
        } else {
            false
        };
        if commit_should_enter_convergence {
            return reported(self.buffer_openmls_message_into_convergence(
                group_id,
                &openmls_msg,
                msg,
                &raw_msg_id,
                msg_epoch,
                ConvergenceHandoff {
                    wrapper_retirement_reason: if recovered_from_candidate_branch {
                        "recovered_under_candidate_branch"
                    } else {
                        "buffered_into_convergence"
                    },
                    drain: sweep.drain_policy(),
                },
            )?);
        }
        if msg_content_type == ContentType::Application
            && below_this_copys_history.is_none()
            && msg_epoch > current_epoch
        {
            return reported(self.buffer_openmls_message_into_convergence(
                group_id,
                &openmls_msg,
                msg,
                &raw_msg_id,
                msg_epoch,
                ConvergenceHandoff {
                    wrapper_retirement_reason: "buffered_into_convergence",
                    drain: sweep.drain_policy(),
                },
            )?);
        }

        // Retained input, wrapper identity, receive-ratchet progress and any
        // accepted application output share one durable unit. Failed output
        // writes leave the ratchet and wrapper retryable (mdk#2872). Processing
        // rejections leave the closure as values so the error branches below
        // still transition their retained input.
        let processed = match self.storage.with_transaction(|storage| {
            // A commit row's epoch is the epoch it forks from, and the
            // `commit_should_enter_convergence` decision above left only
            // past-epoch commits on this path. See the commit-row rule in
            // `AGENTS.md`; the forensic row keeps reporting `current_epoch`.
            let row_epoch = if msg_content_type == ContentType::Commit {
                msg_epoch
            } else {
                current_epoch
            };
            self.persist_openmls_wire_message_with_processed_transport_id_at(
                &openmls_msg,
                &group_id,
                RowEpochs::row_at(row_epoch, current_epoch),
                MessageState::Created,
                &raw_msg_id,
            )?;
            let processed = match mls_group.process_message(&provider, proto) {
                Ok(processed) => processed,
                // Retain decrypt/validation failures for the existing error-row
                // transitions below, rather than rolling their input back.
                Err(error) => return Ok(Err(error)),
            };
            self.prepare_direct_message_content(
                storage,
                &mls_group,
                processed,
                DirectApplicationContext {
                    group_id: &group_id,
                    msg: &openmls_msg,
                    msg_epoch,
                    current_epoch,
                    recovered_source_retention,
                },
            )
            .map(Ok)
        })? {
            Ok(p) => p,
            // Every arm below transitions a row that may carry a commit's
            // source epoch, so all of them report `current_epoch` explicitly:
            // `update_stored_message_state`'s default would emit the row epoch.
            // The success-path arms further down keep the plain form, because
            // only application and proposal rows, persisted at `current_epoch`,
            // reach them; the commit arm among them reports explicitly too.
            Err(e) if process_message_error_is_too_distant_in_the_past(&e) => {
                // Refine the historical classification (mdk#339):
                // below either of this copy's floors the message was never
                // openable here by design — before the join epoch this device
                // was not a member, and below the install epoch this copy holds
                // no state and never will. Above both, the device was a member
                // at the source epoch and its secrets have simply aged out.
                use crate::message_disposition::MessageDisposition;
                let (reason, tag) = match below_this_copys_history {
                    Some(BelowCopyHistory::PreMembership) => (
                        StaleReason::PreMembership,
                        MessageDisposition::PreMembershipEvent.tag(),
                    ),
                    Some(BelowCopyHistory::BelowCopyInstall) => (
                        StaleReason::PredatesLocalCopy,
                        MessageDisposition::PredatesLocalCopy.tag(),
                    ),
                    None => (
                        StaleReason::BeyondAppRetention,
                        MessageDisposition::AppPayloadRetentionExpired.tag(),
                    ),
                };
                // The row may carry the message's own epoch; the forensic
                // trail must not.
                self.update_stored_message_state_reported_at(
                    &msg.id,
                    MessageState::Failed,
                    current_epoch,
                )?;
                self.mark_raw_transport_message_failed_if_awaiting_retry(&raw_msg_id, tag)?;
                return reported(IngestOutcome::Stale { reason });
            }
            Err(ProcessMessageError::ValidationError(ValidationError::WrongEpoch)) => {
                let current = EpochId(mls_group.epoch().as_u64());

                // An in-horizon rival commit refused convergence admission
                // only because its fork-source anchor is gone SHOULD have
                // been adjudicated by distributed convergence. Falling
                // through to the stale fallback would retire the retained
                // row and leave our own (possibly losing) branch with
                // nothing recorded. Keep it loud and retained instead —
                // but derive no durable terminal state from it, because
                // `msg_epoch` is unauthenticated here by construction.
                if convergence_refused_for_missing_anchor {
                    // The retained content row is now the durable convergence
                    // witness for this rival and the group is scheduled for a
                    // pass.
                    self.retire_raw_wrapper(
                        &raw_msg_id,
                        &msg.id,
                        "fork_rival_missing_retained_anchor",
                    )?;
                    return reported(
                        self.unadjudicable_fork_rival_without_anchor(group_id, &msg.id, msg_epoch)?,
                    );
                }

                self.update_stored_message_state_reported_at(
                    &msg.id,
                    MessageState::Failed,
                    current,
                )?;
                return reported(IngestOutcome::Stale {
                    reason: StaleReason::AlreadyAtEpoch { current, msg_epoch },
                });
            }
            Err(ProcessMessageError::GroupStateError(MlsGroupStateError::UseAfterEviction)) => {
                if self.reinit_candidate_pending(&group_id)? {
                    self.update_stored_message_state_reported_at(
                        &msg.id,
                        MessageState::Retryable,
                        current_epoch,
                    )?;
                    self.schedule_pending_convergence_group(&group_id);
                    self.return_unmodified_mls_group(&group_id, mls_group);
                    return reported(IngestOutcome::Buffered {
                        group_id,
                        epoch: msg_epoch,
                    });
                }
                // OpenMLS states authoritatively that our own leaf was
                // removed (the group state records eviction). Surface the
                // removal instead of silently dropping the message: this
                // is the `SelfEvicted` outcome, and processing it must
                // perform "realizing removal" when not already done
                // (member-departure.md). Normally the `is_active` gate
                // above classifies this first; this arm keeps the
                // realization obligation attached to the authenticated
                // OpenMLS signal itself.
                //
                // It does NOT follow that gate's "write no row on our own
                // removal" rule, because here the row is already written:
                // `persist_openmls_wire_message_with_processed_transport_id`
                // committed the content row and marked the raw transport id
                // processed before `process_message` ran, so redelivery answers
                // `Duplicate` off that id whatever state this row carries.
                // Writing nothing would buy the message nothing.
                //
                // Defense in depth, so the state it does write is the
                // conservative one: `process_message` raises this error only
                // from `unprotect_message`'s `is_active()` check, on the same
                // in-memory group the gate above already passed. Should it fire
                // anyway, the content row stays `Failed` — and a later re-join's
                // re-open, which takes raw transport rows only, leaves it there.
                self.update_stored_message_state_reported_at(
                    &msg.id,
                    MessageState::Failed,
                    current_epoch,
                )?;
                self.realize_self_eviction(&group_id, current_epoch)?;
                return reported(IngestOutcome::LocalState {
                    state: LocalIngestState::Removed,
                });
            }
            Err(e) => {
                if crate::app_components::is_parent_dependent_process_message_error(
                    &e,
                    msg_content_type,
                ) {
                    // Sender and membership-tag authentication can depend
                    // on a retained same-epoch parent. Try every retained
                    // branch before classifying the proposal as terminal.
                    //
                    // The pass below can report `Buffered`, so the wrapper is
                    // retired here: see AGENTS.md, "a `Buffered` outcome never
                    // lets the caller retire the wrapper".
                    self.retire_raw_wrapper(
                        &raw_msg_id,
                        &msg.id,
                        "parent_dependent_proposal_converged",
                    )?;
                    let result = self
                        .converge_stored_openmls_messages(&group_id)
                        .map_err(|error| EngineError::Backend(format!("converge: {error}")))?;
                    return reported(convergence_ingest_outcome(
                        &result,
                        msg,
                        group_id,
                        current_epoch,
                    ));
                }
                if let Some(rejection) =
                    crate::app_components::classify_direct_process_message_rejection(
                        &e,
                        msg_content_type,
                    )
                {
                    return match rejection {
                        crate::app_components::DirectProcessMessageRejection::ProposalOrCommit(
                            category,
                        ) => reported(self.terminalize_rejected_proposal(
                            &group_id,
                            &msg.id,
                            Some(&raw_msg_id),
                            Some(current_epoch),
                            category,
                        )?),
                        crate::app_components::DirectProcessMessageRejection::Application(
                            category,
                        ) => reported(self.terminalize_rejected_message(
                            &group_id,
                            &msg.id,
                            Some(&raw_msg_id),
                            Some(current_epoch),
                            crate::audit_helpers::input_rejection_category_tag(category),
                            IngestOutcome::Ignored { category },
                        )?),
                    };
                }
                self.update_stored_message_state_reported_at(
                    &msg.id,
                    MessageState::Retryable,
                    current_epoch,
                )?;
                return Err(EngineError::Backend(format!("process_message: {e:?}")));
            }
        };

        match processed {
            DirectMessageContent::Application { event, previous } => {
                let event = *event;
                let transition = crate::audit_helpers::message_state_transition_event(
                    hex::encode(msg.id.as_slice()),
                    previous.map(|(state, _)| state),
                    MessageState::Processed,
                    previous.map(|(_, epoch)| epoch),
                    "state_update",
                );
                self.audit_group(&group_id, transition);
                self.events_buf.push_back(event);
                // Publish hot state only after the receive/output transaction
                // commits. A failure drops the taken group and reloads the
                // rolled-back ratchet on retry.
                self.seen_message_ids.insert(msg.id.clone());
                self.return_mls_group(&group_id, mls_group);
                reported(IngestOutcome::Processed)
            }
            DirectMessageContent::UnattributableApplication => {
                tracing::warn!(
                    target: "cgka_engine::message_processor",
                    method = "ingest_group_message",
                    "dropping application message with unattributable sender"
                );
                self.update_stored_message_state(&msg.id, MessageState::Failed)?;
                self.mark_raw_transport_message_failed_if_awaiting_retry(
                    &raw_msg_id,
                    "unattributable_sender",
                )?;
                reported(IngestOutcome::Ignored {
                    category: InputRejectionCategory::InvalidSignature,
                })
            }
            DirectMessageContent::InvalidApplicationPayload => {
                tracing::warn!(
                    target: "cgka_engine::message_processor",
                    method = "ingest_group_message",
                    "dropping application message with invalid Marmot app event",
                );
                self.update_stored_message_state(&msg.id, MessageState::Failed)?;
                self.mark_raw_transport_message_failed_if_awaiting_retry(
                    &raw_msg_id,
                    "invalid_app_payload",
                )?;
                reported(IngestOutcome::Ignored {
                    category: InputRejectionCategory::InvalidEncoding,
                })
            }
            DirectMessageContent::RejectedApplication(category) => {
                self.update_stored_message_state(&msg.id, MessageState::Failed)?;
                self.mark_raw_transport_message_failed_if_awaiting_retry(
                    &raw_msg_id,
                    crate::audit_helpers::input_rejection_category_tag(category),
                )?;
                reported(IngestOutcome::Ignored { category })
            }
            DirectMessageContent::Proposal(queued) => {
                if let Err(rejection) =
                    crate::app_components::authorize_standalone_proposal(&mls_group, &queued)
                {
                    return reported(self.terminalize_rejected_proposal(
                        &group_id,
                        &msg.id,
                        Some(&raw_msg_id),
                        None,
                        rejection.category,
                    )?);
                }
                // Ask the auto-committer policy whether we should commit
                // this proposal. OpenMLS does not auto-enqueue processed
                // proposals, so store it before attempting to commit the
                // pending proposal queue.
                let decision_report =
                    crate::auto_committer::decide_with_reason(&mls_group, &queued);
                let decision_str = match &decision_report.decision {
                    crate::auto_committer::AutoCommitDecision::Commit => "commit",
                    crate::auto_committer::AutoCommitDecision::Observe => "observe",
                };
                self.audit_group(
                    &group_id,
                    marmot_forensics::AuditEventKind::AutoCommitDecision {
                        proposal_kind: crate::audit_helpers::proposal_kind_str(queued.proposal())
                            .to_string(),
                        decision: decision_str.to_string(),
                        reason: Some(decision_report.reason.to_string()),
                    },
                );
                if matches!(
                    decision_report.decision,
                    crate::auto_committer::AutoCommitDecision::Commit
                ) {
                    self.schedule_self_remove_auto_commit(
                        &group_id,
                        &msg.id,
                        msg_epoch,
                        self.convergence_now_ms(),
                    )?;
                }
                self.return_mls_group(&group_id, mls_group);
                // A failed convergence batch reopens on new selection input
                // when its pass is next loaded (mdk#2684), and a proposal at
                // the current epoch is stored without loading it. Schedule
                // that load; a pass that cannot be read gets one too.
                if self
                    .storage
                    .convergence_pass(&group_id)
                    .map_or(true, |pass| {
                        pass.is_some_and(|pass| pass.is_active() && pass.retry.is_some())
                    })
                {
                    self.schedule_pending_convergence_group(&group_id);
                }
                self.valid_proposal_groups.insert(group_id);
                reported(IngestOutcome::Processed)
            }
            DirectMessageContent::RejectedProposal(category) => {
                reported(self.terminalize_rejected_proposal(
                    &group_id,
                    &msg.id,
                    Some(&raw_msg_id),
                    None,
                    category,
                )?)
            }
            DirectMessageContent::ExternalJoinProposal => {
                reported(self.terminalize_rejected_proposal(
                    &group_id,
                    &msg.id,
                    Some(&raw_msg_id),
                    None,
                    ProposalRejectionCategory::UnsupportedProposal,
                )?)
            }
            DirectMessageContent::OwnEcho => {
                // This normally returns through the durable sent-content
                // marker before OpenMLS processing. Keep the library-level
                // classification as a safe fallback, but do not merge the
                // pending commit: MDK applies local commits only through
                // its explicit publish-before-apply confirmation path.
                self.update_stored_message_state(&msg.id, MessageState::Processed)?;
                self.mark_raw_transport_message_failed_if_awaiting_retry(&raw_msg_id, "own_echo")?;
                self.seen_message_ids.insert(msg.id.clone());
                reported(IngestOutcome::Ignored {
                    category: InputRejectionCategory::OwnEcho,
                })
            }
            DirectMessageContent::UnexpectedCommit => {
                // Direct ingest never stages a commit: one at or above the live
                // epoch entered convergence above, and OpenMLS refuses every
                // other with `WrongEpoch`. Merging belongs to convergence alone,
                // so retain the message for diagnosis and retry instead.
                self.update_stored_message_state_reported_at(
                    &msg.id,
                    MessageState::Retryable,
                    current_epoch,
                )?;
                Err(EngineError::Backend(
                    "direct ingest staged a commit outside convergence".into(),
                ))
            }
        }
    }

    /// Prepare direct application output inside the receive transaction.
    /// Rejected payloads remain values so their retained rows still receive the
    /// same terminal disposition after commit; genuine storage/preparation
    /// errors roll back receive progress and drop the taken group.
    fn prepare_direct_message_content(
        &self,
        storage: &S,
        mls_group: &MlsGroup,
        processed: ProcessedMessage,
        context: DirectApplicationContext<'_>,
    ) -> Result<DirectMessageContent, EngineError> {
        let carries_forbidden_safe_aad =
            crate::app_components::forbidden_safe_aad_component(&processed).is_some();
        let sender_id = member_id_of_processed_message(&processed, mls_group);
        let sender_leaf_index = match processed.sender() {
            Sender::Member(leaf) => Some(leaf.u32()),
            _ => None,
        };
        let bytes = match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(bytes) => {
                if carries_forbidden_safe_aad {
                    return Ok(DirectMessageContent::RejectedApplication(
                        InputRejectionCategory::InvalidEncoding,
                    ));
                }
                bytes
            }
            ProcessedMessageContent::ProposalMessage(queued) => {
                if carries_forbidden_safe_aad {
                    return Ok(DirectMessageContent::RejectedProposal(
                        ProposalRejectionCategory::InvalidEncoding,
                    ));
                }
                // This required profile read belongs to the receive transaction:
                // a storage failure must leave the ratchet and wrapper retryable.
                // Policy rejection stays a value for ordinary terminalization.
                if let Err(error) = self.strict_cutover_rejects_legacy_group_addition(
                    context.group_id,
                    matches!(queued.proposal(), Proposal::Add(_)),
                ) {
                    return match error {
                        EngineError::InvalidTransition(_) => {
                            Ok(DirectMessageContent::RejectedProposal(
                                ProposalRejectionCategory::UnsupportedProposal,
                            ))
                        }
                        error => Err(error),
                    };
                }
                return Ok(DirectMessageContent::Proposal(queued));
            }
            ProcessedMessageContent::ExternalJoinProposalMessage(_) => {
                return Ok(DirectMessageContent::ExternalJoinProposal);
            }
            ProcessedMessageContent::OwnPendingCommit
            | ProcessedMessageContent::OwnPrivateMessage => {
                return Ok(DirectMessageContent::OwnEcho);
            }
            ProcessedMessageContent::StagedCommitMessage(_)
            | ProcessedMessageContent::UnresolvedAppDataCommit(_) => {
                return Ok(DirectMessageContent::UnexpectedCommit);
            }
        };
        let Some(sender) = sender_id else {
            return Ok(DirectMessageContent::UnattributableApplication);
        };
        let payload = bytes.into_bytes();
        let app_event = match crate::app_payload::validate_app_payload_for_sender(&payload, &sender)
        {
            Ok(event) => event,
            Err(_) => return Ok(DirectMessageContent::InvalidApplicationPayload),
        };
        let DirectApplicationContext {
            group_id,
            msg,
            msg_epoch,
            current_epoch,
            recovered_source_retention,
        } = context;
        if app_event.kind == crate::reinit::KIND_REINIT_KEY_PACKAGE_REQUEST {
            let Some(leaf_index) = sender_leaf_index else {
                return Ok(DirectMessageContent::UnattributableApplication);
            };
            if let Err(err) = crate::reinit::validate_inbound_reinit_request_event(
                mls_group, leaf_index, &sender, &app_event,
            ) {
                return Ok(DirectMessageContent::RejectedApplication(match err {
                    EngineError::ReInitAuthorizationFailed(_) => {
                        InputRejectionCategory::AuthorizationFailed
                    }
                    _ => InputRejectionCategory::InvalidEncoding,
                }));
            }
        } else if app_event.kind == crate::reinit::KIND_REINIT_KEY_PACKAGE_OFFER {
            let Some(leaf_index) = sender_leaf_index else {
                return Ok(DirectMessageContent::UnattributableApplication);
            };
            let mut group = self.live_group_record_in(storage, group_id)?;
            match crate::reinit::record_valid_reinit_offer_in_group(
                &self.crypto,
                mls_group,
                &mut group,
                leaf_index,
                &sender,
                &app_event,
                self.wall_clock.now().0,
            ) {
                Ok(()) => {
                    storage.put_group_keeping_roster(&group)?;
                }
                Err(EngineError::Storage(err)) => return Err(EngineError::Storage(err)),
                Err(
                    EngineError::ReInitAuthorizationFailed(_) | EngineError::ReInitLeafMismatch,
                ) => {
                    return Ok(DirectMessageContent::RejectedApplication(
                        InputRejectionCategory::AuthorizationFailed,
                    ));
                }
                Err(_) => {
                    return Ok(DirectMessageContent::RejectedApplication(
                        InputRejectionCategory::InvalidEncoding,
                    ));
                }
            }
        }
        let needs_authority = cgka_traits::reporting::requires_source_authority(app_event.kind);
        let historical_source = if needs_authority && msg_epoch != current_epoch {
            if let Some(snapshot) = crate::app_payload::retained_source_snapshot(
                self.storage.as_ref(),
                group_id,
                msg_epoch,
            )? {
                use sha2::{Digest, Sha256};
                let request = cgka_traits::app_event::PendingAppMessageAuthority {
                    group_id: group_id.clone(),
                    message_id: msg.id.clone(),
                    epoch: msg_epoch,
                    sender: sender.clone(),
                    payload_digest: Sha256::digest(&payload).into(),
                    retention: None,
                };
                crate::app_payload::historical_source(
                    self.storage.as_ref(),
                    &self.rewinds,
                    &self.crypto,
                    self.entropy.as_ref(),
                    &request,
                    &snapshot,
                    &msg.payload,
                )?
            } else {
                None
            }
        } else {
            None
        };
        let retention_seconds = if msg_epoch == current_epoch {
            Some(crate::app_components::message_retention_seconds_of_group(mls_group)?.unwrap_or(0))
        } else {
            // Successful authentication supplies both policies in one
            // visit. If it remains unresolved, retain the ordinary
            // source-epoch retention fallback; missing moderation proof
            // must not exempt report explanations from expiry.
            let recovered = historical_source
                .as_ref()
                .map(|source| source.retention_seconds)
                .or_else(|| {
                    recovered_source_retention.and_then(|(epoch, seconds)| {
                        (epoch == msg_epoch).then_some(seconds.unwrap_or(0))
                    })
                });
            match recovered {
                Some(seconds) => Some(seconds),
                None => self
                    .message_retention_seconds_for_retained_source_epoch(
                        group_id,
                        msg_epoch,
                        current_epoch,
                    )?
                    .map(|seconds| seconds.unwrap_or(0)),
            }
        };
        let authority = if needs_authority && msg_epoch == current_epoch {
            Some(crate::app_payload::source_authority(mls_group, &sender)?)
        } else {
            historical_source.map(|source| source.authority)
        };
        let encrypted_media_secret = if msg_epoch == current_epoch {
            crate::app_payload::encrypted_media_source_secret(mls_group, &self.crypto, &app_event)?
        } else {
            None
        };
        let event = GroupEvent::MessageReceived {
            group_id: group_id.clone(),
            message_id: msg.id.clone(),
            sender,
            sender_leaf_index,
            epoch: msg_epoch,
            payload,
            authority,
            retention: retention_seconds
                .map(|seconds| AppMessageRetentionDecision::new(app_event.created_at, seconds)),
            encrypted_media_secret,
        };
        let previous = self
            .storage
            .get_message(&msg.id)
            .ok()
            .map(|record| (record.state, record.epoch));
        self.storage
            .update_message_state(&msg.id, MessageState::Processed)?;
        self.storage.put_pending_application_event(&event)?;
        if let GroupEvent::MessageReceived {
            sender,
            sender_leaf_index: Some(leaf),
            epoch,
            ..
        } = &event
        {
            crate::ratchet_tree_custody::record_canonical_leaf_application_completion(
                self.storage.as_ref(),
                group_id,
                *leaf,
                sender,
                *epoch,
                self.wall_clock.now().0,
            )?;
        }
        Ok(DirectMessageContent::Application {
            event: Box::new(event),
            previous,
        })
    }

    pub(crate) fn stage_due_self_remove_auto_commit(
        &mut self,
        group_id: &GroupId,
        now_ms: u64,
    ) -> Result<bool, EngineError> {
        if self.load_leave_request_state(group_id)?.is_some() {
            self.drop_self_remove_auto_commit_schedules_for_group(group_id);
            return Ok(false);
        }
        if let Some(state) = self.epoch_manager.state(group_id)
            && !state.is_stable()
        {
            if self
                .scheduled_self_remove_auto_commits
                .values()
                .any(|scheduled| &scheduled.group_id == group_id)
            {
                self.schedule_pending_convergence_group(group_id);
            }
            return Ok(false);
        }

        loop {
            let Some(schedule) = self
                .scheduled_self_remove_auto_commits
                .values()
                .filter(|scheduled| &scheduled.group_id == group_id)
                .min_by(|left, right| {
                    left.due_at_ms.cmp(&right.due_at_ms).then_with(|| {
                        left.proposal_id
                            .as_slice()
                            .cmp(right.proposal_id.as_slice())
                    })
                })
                .cloned()
            else {
                return Ok(false);
            };
            if schedule.due_at_ms > now_ms {
                self.schedule_pending_convergence_group(group_id);
                return Ok(false);
            }

            self.scheduled_self_remove_auto_commits
                .remove(&schedule.proposal_id);
            let replayed = self.replay_scheduled_self_remove_auto_commit(schedule.clone());
            match replayed {
                Err(error) => {
                    // A failed preparation has not consumed the retained
                    // proposal. Keep its original deadline so a transient
                    // failure cannot make the host forget this departure.
                    self.scheduled_self_remove_auto_commits
                        .insert(schedule.proposal_id.clone(), schedule);
                    self.schedule_pending_convergence_group(group_id);
                    return Err(error);
                }
                Ok(ScheduledAutoCommitReplay::Staged) => {
                    self.drop_self_remove_auto_commit_schedules_for_group(group_id);
                    return Ok(true);
                }
                Ok(ScheduledAutoCommitReplay::NotApplicable) => continue,
            }
        }
    }

    fn replay_scheduled_self_remove_auto_commit(
        &mut self,
        schedule: ScheduledSelfRemoveAutoCommit,
    ) -> Result<ScheduledAutoCommitReplay, EngineError> {
        let group = match self.live_group_record(&schedule.group_id) {
            Ok(group) => group,
            Err(EngineError::Storage(StorageError::NotFound)) => {
                return Ok(ScheduledAutoCommitReplay::NotApplicable);
            }
            Err(err) => return Err(err),
        };
        if group.epoch != schedule.source_epoch {
            return Ok(ScheduledAutoCommitReplay::NotApplicable);
        }

        // Resume any failed OpenMLS staging cleanup from an earlier attempt
        // before loading `mls_group` and checking `has_pending_proposals()`.
        self.resume_unfinished_staging_cleanup(&schedule.group_id)?;

        let mut mls_group = {
            let mls_group = self.load_mls_group(&schedule.group_id)?;
            if EpochId(mls_group.epoch().as_u64()) != schedule.source_epoch {
                return Ok(ScheduledAutoCommitReplay::NotApplicable);
            }
            mls_group
        };

        let selected = self.retained_self_remove_proposals_for_local_commit(
            &schedule.group_id,
            schedule.source_epoch,
            &mut mls_group,
        )?;
        if selected.is_empty() {
            return Ok(ScheduledAutoCommitReplay::NotApplicable);
        }

        if self.stage_auto_commit_for_queued_proposals(
            &schedule.group_id,
            &mut mls_group,
            selected,
        )? {
            Ok(ScheduledAutoCommitReplay::Staged)
        } else {
            self.schedule_self_remove_auto_commit(
                &schedule.group_id,
                &schedule.proposal_id,
                schedule.source_epoch,
                self.convergence_now_ms(),
            )?;
            Ok(ScheduledAutoCommitReplay::NotApplicable)
        }
    }

    fn retained_self_remove_proposals_for_local_commit(
        &self,
        group_id: &GroupId,
        source_epoch: EpochId,
        mls_group: &mut MlsGroup,
    ) -> Result<Vec<QueuedProposal>, EngineError> {
        let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, self.storage.mls_storage());
        let mut candidates = Vec::new();
        for record in self.storage.list_messages(group_id, source_epoch)? {
            if record.epoch != source_epoch
                || !matches!(
                    record.state,
                    MessageState::Created
                        | MessageState::Retryable
                        | MessageState::ConvergenceDeferred
                        | MessageState::Processed
                )
            {
                continue;
            }
            let Ok(stored_payload) = StoredMessagePayload::decode(&record.payload) else {
                continue;
            };
            let Some(message) = stored_payload.as_openmls_wire() else {
                continue;
            };
            let Ok(projection) = project_mls_message(&message.payload) else {
                continue;
            };
            if projection.kind != OpenMlsContentKind::Proposal
                || projection.source_epoch != Some(source_epoch.0)
            {
                continue;
            }
            let Ok(msg_in) = MlsMessageIn::tls_deserialize_exact(message.payload.as_slice()) else {
                continue;
            };
            let proto: ProtocolMessage = match msg_in.extract() {
                MlsMessageBodyIn::PrivateMessage(private) => private.into(),
                MlsMessageBodyIn::PublicMessage(public) => public.into(),
                _ => continue,
            };
            let Ok(processed) = mls_group.process_message(&provider, proto) else {
                continue;
            };
            let ProcessedMessageContent::ProposalMessage(queued) = processed.into_content() else {
                continue;
            };
            if !matches!(queued.proposal(), Proposal::SelfRemove)
                || crate::app_components::authorize_standalone_proposal(mls_group, &queued).is_err()
                || !matches!(
                    crate::auto_committer::decide_with_reason(mls_group, &queued).decision,
                    crate::auto_committer::AutoCommitDecision::Commit
                )
            {
                continue;
            }
            let Sender::Member(leaf) = queued.sender() else {
                continue;
            };
            let mut digest = [0u8; 32];
            digest.copy_from_slice(&Sha256::digest(message.payload.as_slice()));
            candidates.push(RetainedSelfRemoveProposal {
                leaf: *leaf,
                digest,
                queued: *queued,
            });
        }

        let selection_inputs: Vec<_> = candidates
            .iter()
            .map(|candidate| (candidate.leaf, candidate.digest))
            .collect();
        let selected = crate::auto_committer::select_lowest_digest_per_leaf(&selection_inputs);
        Ok(selected
            .into_iter()
            .map(|index| candidates[index].queued.clone())
            .collect())
    }

    fn stage_auto_commit_for_queued_proposals(
        &mut self,
        group_id: &GroupId,
        mls_group: &mut MlsGroup,
        queued_proposals: Vec<QueuedProposal>,
    ) -> Result<bool, EngineError> {
        if queued_proposals.is_empty() {
            return Ok(false);
        }
        self.epoch_manager.ensure_pending_space()?;
        for queued in &queued_proposals {
            let decision_report = crate::auto_committer::decide_with_reason(mls_group, queued);
            let decision_str = match &decision_report.decision {
                crate::auto_committer::AutoCommitDecision::Commit => "commit",
                crate::auto_committer::AutoCommitDecision::Observe => "observe",
            };
            self.audit_group(
                group_id,
                marmot_forensics::AuditEventKind::AutoCommitDecision {
                    proposal_kind: crate::audit_helpers::proposal_kind_str(queued.proposal())
                        .to_string(),
                    decision: decision_str.to_string(),
                    reason: Some(decision_report.reason.to_string()),
                },
            );
            if !matches!(
                decision_report.decision,
                crate::auto_committer::AutoCommitDecision::Commit
            ) || crate::app_components::authorize_standalone_proposal(mls_group, queued).is_err()
            {
                return Ok(false);
            }
        }

        let auto_proposal_kind = "self_remove".to_string();

        let is_stable = self
            .epoch_manager
            .state(group_id)
            .is_none_or(|s| s.is_stable());
        if !is_stable {
            self.audit_group(
                group_id,
                marmot_forensics::AuditEventKind::AutoCommitDecision {
                    proposal_kind: auto_proposal_kind,
                    decision: "observe".to_string(),
                    reason: Some("group_not_stable".to_string()),
                },
            );
            self.schedule_pending_convergence_group(group_id);
            return Ok(false);
        }

        let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, self.storage.mls_storage());
        // This path must never consume unrelated pending proposals. In normal
        // engine operation retained inbound proposals live in MessageStorage,
        // not OpenMLS's proposal store; a non-empty store therefore means some
        // other operation owns it and SelfRemove preparation waits.
        if mls_group.has_pending_proposals() {
            self.schedule_pending_convergence_group(group_id);
            return Ok(false);
        }

        let pre_commit_epoch = EpochId(mls_group.epoch().as_u64());
        let pre_commit_ctx = group_lifecycle::build_group_context_snapshot(mls_group, &provider)?;
        // OpenMLS's `commit_to_pending_proposals`, whose UpdatePath tags this
        // device's leaf when the leaf needs a tag.
        let leaf_node_parameters = self.own_commit_leaf_parameters(mls_group, &[])?;
        let stored_proposal_refs: Vec<_> = queued_proposals
            .iter()
            .map(|queued| queued.proposal_reference_ref().clone())
            .collect();
        // Store the selected SelfRemove proposals and stage the commit in one
        // storage transaction so a failure or crash between them cannot leave
        // proposals stranded in OpenMLS without a matching pending commit.
        let commit_out = self.storage.with_transaction(|tx_storage| {
            let tx_provider =
                EngineOpenMlsProvider::<S>::new(&self.crypto, tx_storage.mls_storage());
            let tx_mls_storage =
                <EngineOpenMlsProvider<'_, S> as openmls_traits::OpenMlsProvider>::storage(
                    &tx_provider,
                );
            for queued in queued_proposals {
                mls_group
                    .store_pending_proposal(tx_mls_storage, queued)
                    .map_err(|e| EngineError::Backend(format!("store_pending: {e:?}")))?;
            }
            let group_ciphersuite = mls_group.ciphersuite();
            let signer = self.signer_for_ciphersuite(group_ciphersuite)?;
            let commit = mls_group
                .commit_builder()
                .consume_proposal_store(true)
                .leaf_node_parameters(leaf_node_parameters)
                .load_psks(tx_mls_storage)
                .map_err(|e| EngineError::Backend(format!("auto_commit load_psks: {e:?}")))?
                .build(
                    <EngineOpenMlsProvider<'_, S> as openmls_traits::OpenMlsProvider>::crypto(
                        &tx_provider,
                    ),
                    &signer,
                    |_| true,
                )
                .map_err(|e| EngineError::Backend(format!("auto_commit build: {e:?}")))?
                .stage_commit(&tx_provider)
                .map_err(|e| EngineError::Backend(format!("auto_commit stage: {e:?}")))?
                .into_commit();
            Ok::<_, EngineError>(commit)
        })?;
        let mut pending_commit_guard = self.arm_pending_commit_guard(group_id.clone());
        for stored_proposal_ref in stored_proposal_refs {
            pending_commit_guard.set_stored_proposal_ref(stored_proposal_ref);
        }
        let staged_commit = mls_group
            .pending_commit()
            .ok_or_else(|| EngineError::Backend("auto-commit produced no pending commit".into()))?;
        crate::commit_class::authorize_own_staged_commit(
            mls_group,
            group_id,
            self.identity.self_id(),
            staged_commit,
        )?;
        crate::app_components::validate_current_profile_invariants_for_staged_commit(
            mls_group,
            staged_commit,
            mls_group.own_leaf_index(),
        )?;
        crate::account_identity_proof::validate_staged_commit_account_identity_proofs(
            staged_commit,
            mls_group,
            self.identity.self_id(),
            mls_group.ciphersuite(),
        )?;
        let commit_bytes = commit_out
            .tls_serialize_detached()
            .map_err(|e| EngineError::Serialize(format!("{e:?}")))?;
        let wrapped = self
            .peeler
            .wrap_group_message(
                &EncryptedPayload {
                    ciphertext: commit_bytes.clone(),
                    aad: vec![],
                },
                &pre_commit_ctx,
            )
            .map_err(EngineError::Peeler)?;
        let wrapped = route_wrapped_group_message(wrapped, &pre_commit_ctx);
        // Derive the pending membership projection before exposing any sent
        // artifacts. A late group write rolls back the Commit and marker too.
        let new_epoch = EpochId(pre_commit_epoch.0.saturating_add(1));
        let removed_leaf_keys = staged_commit
            .queued_proposals()
            .filter_map(|proposal| {
                if !matches!(proposal.proposal(), openmls::prelude::Proposal::SelfRemove) {
                    return None;
                }
                let openmls::prelude::Sender::Member(index) = proposal.sender() else {
                    return None;
                };
                mls_group
                    .members()
                    .find(|member| member.index == *index)
                    .map(|member| member.signature_key)
            })
            .collect::<Vec<_>>();
        let mut projected = self.live_group_record(group_id)?;
        projected.epoch = new_epoch;
        projected
            .members
            .retain(|member| !removed_leaf_keys.contains(&member.credential));
        let staged =
            cgka_traits::engine_state::StagedCommitHandle::from_bytes(group_id.as_slice().to_vec());
        let prepared_pending = self.epoch_manager.prepare_pending(
            group_id.clone(),
            pre_commit_epoch,
            new_epoch,
            staged,
            crate::epoch_manager::PendingKind::GroupEvolution,
            self.current_audit_context.clone(),
        )?;
        let pending_ref = prepared_pending.pending_ref();
        self.record_sent_openmls_message_with_group(
            &wrapped,
            commit_bytes.as_slice(),
            &projected,
            pre_commit_epoch,
        )?;
        self.invalidate_deferred_peel_candidate_cache(group_id);
        self.epoch_manager.commit_pending(prepared_pending);

        self.track_pending_origin_commit(pending_ref, wrapped.id.clone());
        self.auto_publish_buf.push_back(AutoPublish {
            msg: wrapped,
            pending: pending_ref,
            welcomes: Vec::new(),
        });
        pending_commit_guard.disarm();
        Ok(true)
    }

    /// Realize our own removal from `group_id` (member-departure.md,
    /// "Realizing removal"): emit the self-removed state notification and mark
    /// the local group copy removed. State-derived and idempotent — when the
    /// copy is already marked removed the notification was already surfaced,
    /// so this is a no-op. The record and its history are retained (the copy
    /// is kept inactive, never deleted). Callers must only invoke this on
    /// authenticated evidence of eviction (the local MLS group state records
    /// our removal), never on a bare decrypt failure.
    ///
    /// Marker, roster, outbound invalidation, deferred-row retirement, and
    /// leave-intent cleanup commit together. Only then are native events and
    /// account activity emitted. A storage failure leaves realization retryable
    /// without leaking a partial notification or releasing capacity early.
    /// Events remain memory-only; this provides storage-error retryability,
    /// not durable event delivery across process death.
    pub(crate) fn realize_self_eviction(
        &mut self,
        group_id: &GroupId,
        epoch: EpochId,
    ) -> Result<(), EngineError> {
        let mut group = match self.live_group_record(group_id) {
            Ok(group) => group,
            Err(EngineError::Storage(StorageError::NotFound)) => return Ok(()),
            Err(err) => return Err(err),
        };
        if group.removed {
            return Ok(());
        }
        // OpenMLS's `Inactive` state does not record WHY our leaf left the
        // tree. The durable leave request is local, authenticated intent to
        // leave, so when one is pending the departure being realized is our
        // own leave: attribute it as `MemberLeft` (actor = self), matching the
        // direct seam's SelfRemove classification. Without one the removal is
        // attributed as involuntary with an unknown actor — the accepted
        // degradation when the removing commit itself was never applied.
        let had_leave_request = self.load_leave_request_state(group_id)?.is_some();
        // Privacy-safe breadcrumb: aggregate signal only, no group/member ids
        // (observability.md).
        tracing::info!(
            target: "cgka_engine::message_processor",
            method = "realize_self_eviction",
            "realized own removal for a group whose canonical state records eviction"
        );
        let member = self.identity.self_id().clone();
        let (actor, change) = if had_leave_request {
            (
                Some(member.clone()),
                GroupStateChange::MemberLeft { member },
            )
        } else {
            (None, GroupStateChange::MemberRemoved { member })
        };
        let (canonical_members, disbanded) = self.with_mls_group(group_id, |mls_group| {
            Ok((
                crate::group_lifecycle::marmot_members(mls_group),
                crate::app_components::lifecycle_of_group(mls_group)?
                    == Some(cgka_traits::app_components::GroupLifecycleV1::Disbanded),
            ))
        })?;
        // Losing this device does not imply its account's sibling leaves left.
        let account_departed = !canonical_members
            .iter()
            .any(|active| &active.id == self.identity.self_id());
        group.members = canonical_members;
        let prepared = self.storage.with_transaction(|storage| {
            if disbanded {
                // A disband removed this leaf and has not settled yet. Its
                // committer alone is left in the tree; the roster holds the
                // members it ended, which the apply that merged it wrote from
                // its evidence (`disband::former_members_of`).
                storage.put_group_keeping_roster(&group)?;
            } else {
                storage.put_group_with_roster(
                    &group,
                    &cgka_traits::storage::CommittedMembers::of_members(&group.members),
                )?;
            }
            crate::reinit::delete_local_reinit_offers_for_group(storage, group_id)?;
            super::prepare_local_group_termination(storage, group_id)
        })?;
        if account_departed {
            self.push_group_state_change(group_id, epoch, actor, change, None);
        }
        self.finish_local_group_termination(group_id, prepared, true);
        Ok(())
    }

    fn terminal_peel_rejection_ignored(
        &mut self,
        raw_msg_id: &MessageId,
        msg_id: &MessageId,
        reason: &'static str,
        category: InputRejectionCategory,
    ) -> Result<IngestOutcome, EngineError> {
        self.mark_raw_transport_message_failed_if_awaiting_retry(raw_msg_id, reason)?;
        self.seen_message_ids.insert(msg_id.clone());
        Ok(IngestOutcome::Ignored { category })
    }

    /// Which "not this copy's history" floor `msg_epoch` sits below, if any.
    ///
    /// A commit below either floor is not a rival of anything — this copy could
    /// never rewind to that epoch — so the missing-anchor alarm must not fire
    /// for it. An application message below either floor is likewise past this
    /// copy's reach, and the two floors are reported apart because they are
    /// different statements about the device, and the classification the
    /// application sees says which one it is.
    ///
    /// Two independent floors, evaluated from one record load:
    ///
    /// - `join_epoch`: epochs before this device's first membership were never
    ///   decryptable here by design (mdk#339).
    /// - `local_copy_install_epoch`: epochs before the CURRENT copy was
    ///   installed. A replacement Welcome deliberately resets `join_epoch` to
    ///   zero so prior-interval application messages stay decryptable, which
    ///   leaves the commits published during an eviction era with no floor at
    ///   all: in-horizon, anchor-less, and so indistinguishable from a rival
    ///   whose anchor this device lost. They are not rivals — this copy holds
    ///   no state at those epochs and never will, the same fact
    ///   `openmls_projection::retire_commits_superseded_by_replacement_welcome`
    ///   uses to terminalize the retained ones.
    ///
    /// Genuine anchor loss on the copy's OWN history — at or above the install
    /// epoch — is untouched and still fails closed loudly through
    /// `unadjudicable_fork_rival_without_anchor`.
    ///
    /// Best-effort in the same way as the fields themselves: `EpochId(0)`
    /// means "unknown" and applies no floor.
    fn epoch_below_this_copys_history(
        &self,
        group_id: &GroupId,
        msg_epoch: EpochId,
    ) -> Option<BelowCopyHistory> {
        let group = self.live_group_record(group_id).ok()?;
        let below = |floor: EpochId| floor.0 > 0 && msg_epoch < floor;
        if below(group.join_epoch) {
            Some(BelowCopyHistory::PreMembership)
        } else if below(group.local_copy_install_epoch) {
            Some(BelowCopyHistory::BelowCopyInstall)
        } else {
            None
        }
    }

    /// Loud, non-terminal handling for an in-horizon rival commit whose
    /// fork-source anchor snapshot is gone (pre-mechanism database, storage
    /// loss). The rival SHOULD have been adjudicated by distributed
    /// convergence; without the anchor the rival cannot even be admitted to a
    /// pass here, and silently dropping it would leave the device on its own —
    /// possibly losing — branch with nothing recorded anywhere. So: keep the
    /// retained content row, record the refusal in the audit log, and schedule
    /// the group so convergence gives the rival a verdict from canonical state.
    /// Canonical state is left untouched here.
    ///
    /// # This seam derives NO durable terminal state, deliberately
    ///
    /// It used to. Reaching here means OpenMLS rejected the message with
    /// `WrongEpoch`, and `validate_framing` — which raises that error — is the
    /// FIRST statement of `decrypt_message`, strictly upstream of membership-tag
    /// and signature verification. Nothing cryptographic has run, and nothing
    /// could: the membership MAC needs the claimed epoch's membership key and
    /// the signature covers that epoch's serialized group context, and both live
    /// in the very anchor snapshot that is missing by precondition. `msg_epoch`
    /// is therefore raw attacker input that no check downstream can ever
    /// corroborate.
    ///
    /// A durable `unrecoverable` marker derived from it handed any group member
    /// — or a removed member whose epoch snapshot is still retained, via the
    /// snapshot-fallback peel — a fire-and-forget freeze: one parseable datagram
    /// naming any in-horizon epoch for which the victim holds no anchor, and the
    /// group is permanently un-ingestable, across restarts, exitable only by a
    /// replacement Welcome or disband. Nothing about the victim's storage had to
    /// be known; a device with a legitimate gap (`join_epoch == 0` legacy
    /// records defeat the pre-membership carve-out) is exactly the target.
    ///
    /// Parking the rival `ConvergenceDeferred` was the same defect one level
    /// down: a durable disposition is a verdict, and this seam has none to
    /// give. The row this seam leaves alone is the one ingest already persisted
    /// `Created` — still retained, still pass-opening, and carrying the epoch
    /// the rival forks from like every other commit row (see the persist site
    /// above).
    ///
    /// # Retiring that row is the repair path's job, not this seam's
    ///
    /// Leaving it pass-opening is what keeps the coordinator's verdict
    /// reachable, and the pass seeder re-derives each retained commit's source
    /// epoch from its own wire bytes regardless of the column this seam wrote —
    /// so for a genuine anchor gap the row keeps re-deriving the halt until
    /// something evicts it. That eviction belongs to a seam holding
    /// authenticated material: `group_lifecycle::do_join_welcome` retires
    /// unresolved commits below the replacement Welcome's own `MlsGroup::epoch()`
    /// (`openmls_projection::retire_commits_superseded_by_replacement_welcome`),
    /// in the same transaction that discards this device's superseded MLS copy.
    /// Without it a verified repair does not stick: the group exits the halt and
    /// the next convergence drain walks it straight back in.
    ///
    /// # The local half is not lost
    ///
    /// "Our anchor set has a gap inside the rewind horizon" is a LOCAL fact with
    /// zero attacker input, and it is the only half that could justify a hard
    /// stop. Evaluating it belongs on a seam that reads no inbound bytes —
    /// session open, i.e. the per-group full hydration behind
    /// `Engine::ensure_hydrated`, alongside `sync_unrecoverable_halt_from_storage`.
    /// Whether a gap there SHOULD hard-stop a group is a product decision and is
    /// deliberately not made here.
    fn unadjudicable_fork_rival_without_anchor(
        &mut self,
        group_id: GroupId,
        msg_id: &MessageId,
        row_epoch: EpochId,
    ) -> Result<IngestOutcome, EngineError> {
        // `Buffered` promises a later replay of the retained row, and
        // applications open passes off `drain_pending_convergence_groups`, so
        // the seam owes the group a schedule. The insert is idempotent and
        // in-memory.
        self.schedule_pending_convergence_group(&group_id);
        self.audit_group(
            &group_id,
            marmot_forensics::AuditEventKind::Rejection {
                msg_id: hex::encode(msg_id.as_slice()),
                reason: "fork_rival_missing_retained_anchor".to_string(),
            },
        );
        Ok(IngestOutcome::Buffered {
            group_id,
            epoch: row_epoch,
        })
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "routing resolves a quarantined group too, so its input reaches the retaining gate"
    )]
    fn group_id_for_transport_group_id(
        &self,
        transport_group_id: &[u8],
    ) -> Result<GroupId, EngineError> {
        let direct = GroupId::new(transport_group_id.to_vec());
        match self.storage.get_group(&direct) {
            Ok(group) => {
                if self.storage.disband_tombstone(&group.id)?.is_none()
                    && group.reinitialized.is_none()
                {
                    return Ok(group.id);
                }
            }
            Err(StorageError::NotFound) => {}
            Err(err) => return Err(EngineError::Storage(err)),
        }

        // #740: for Nostr-routed groups the `transport_group_id` (nostr_group_id)
        // differs from the MLS group id, so the direct lookup above misses on the
        // normal production path. Resolve via the authoritative in-memory index
        // (built at hydration and group establishment; see
        // `Engine::transport_group_id_index`) instead of the former O(groups)
        // scan that deserialized every joined `MlsGroup`. That scan ran BEFORE
        // payload authentication, so a peer flooding kind-445 events with unknown
        // `transport_group_id`s forced attacker-paced CPU + storage I/O. A miss
        // now costs one hash probe: the id is not one of our groups, so fall
        // through to the direct id and let the unknown-group / NotForThisClient
        // handling drop it without any per-event scan.
        if let Some(group_id) = self.transport_group_id_index.get(transport_group_id) {
            return Ok(group_id.clone());
        }

        Ok(direct)
    }

    /// Maximum backfill-pending groups probed (MLS-loaded) per unknown
    /// inbound route. Small so one attacker-supplied route id never turns
    /// into account-wide work; the background pipeline drains the rest.
    const ROUTE_BACKFILL_PROBES_PER_MISS: usize = 4;

    /// [`Self::group_id_for_transport_group_id`] plus the route backfill for
    /// groups whose durable route set is missing or stale (mdk#1161): while
    /// any such group remains, an index miss cannot be trusted, so this loads
    /// pending groups' MLS state to persist + index their current route and
    /// retries the match.
    ///
    /// Bounded per event: one unknown inbound route probes at most
    /// [`ROUTE_BACKFILL_PROBES_PER_MISS`] pending groups — never the whole
    /// account — so an attacker-supplied route id cannot force O(groups) MLS
    /// loads in a single request (the amplification mdk#408 closed). The
    /// remainder stays queued for later misses and for the app-layer
    /// background hydration pipeline, which drains backfill-pending groups
    /// first. A pending id leaves the set only on a successful route index or
    /// the explicit terminal "group has no routing component" disposition; an
    /// MLS load failure keeps the id pending because full hydration owns that
    /// failure — every backfill-pending group is also in `unhydrated_groups`,
    /// so `ensure_hydrated` will either index its route or quarantine it.
    #[expect(
        clippy::disallowed_methods,
        reason = "routing must resolve quarantined groups; the probe reads only an unhydrated route-pending group"
    )]
    fn resolve_or_backfill_group_id_for_transport(
        &mut self,
        transport_group_id: &[u8],
    ) -> Result<GroupId, EngineError> {
        let resolved = self.group_id_for_transport_group_id(transport_group_id)?;
        if self.route_backfill_pending.is_empty()
            || self
                .transport_group_id_index
                .contains_key(transport_group_id)
            || self.storage.get_group(&resolved).is_ok()
        {
            return Ok(resolved);
        }
        let probes: Vec<GroupId> = self
            .route_backfill_pending
            .iter()
            .take(Self::ROUTE_BACKFILL_PROBES_PER_MISS)
            .cloned()
            .collect();
        let mut matched = None;
        for group_id in probes {
            let mls_gid = openmls::group::GroupId::from_slice(group_id.as_slice());
            let mls_group = {
                let provider = crate::provider::EngineOpenMlsProvider::<S>::new(
                    &self.crypto,
                    self.storage.mls_storage(),
                );
                match openmls::group::MlsGroup::load(
                    <crate::provider::EngineOpenMlsProvider<'_, S> as openmls_traits::OpenMlsProvider>::storage(
                        &provider,
                    ),
                    &mls_gid,
                ) {
                    Ok(Some(group)) => group,
                    // Unreadable MLS state: keep the id pending — full
                    // hydration owns the failure and will quarantine or
                    // repair it; the per-miss budget bounds re-probes.
                    _ => continue,
                }
            };
            match crate::app_components::transport_group_id_of_group(&mls_group) {
                Ok(route) => {
                    let is_match = route == transport_group_id;
                    let current_epoch = cgka_traits::types::EpochId(mls_group.epoch().as_u64());
                    self.route_backfill_pending.remove(&group_id);
                    self.index_transport_group_route(route, &group_id, current_epoch);
                    if is_match && matched.is_none() {
                        matched = Some(group_id);
                    }
                }
                Err(_) => {
                    // Terminal for routing: the group carries no routing
                    // component, so there is no route to backfill.
                    self.route_backfill_pending.remove(&group_id);
                }
            }
        }
        Ok(matched.unwrap_or(resolved))
    }

    /// Hand an authenticated-later message to the convergence seam and report
    /// that pass's verdict for it.
    ///
    /// The content-derived row is now the durable convergence witness, so a raw
    /// transport wrapper that arrived through the deferred-peel retry lifecycle
    /// leaves that lifecycle here instead of being re-peeled on every later
    /// replay (mdk#339). No-op on the direct path, where no wrapper exists.
    ///
    /// `row_epoch` is what the convergence buffer stamps on that witness row —
    /// the message's own MLS epoch — and is therefore what a `Buffered` verdict
    /// here reports.
    fn buffer_openmls_message_into_convergence(
        &mut self,
        group_id: GroupId,
        openmls_msg: &TransportMessage,
        msg: &TransportMessage,
        raw_msg_id: &MessageId,
        row_epoch: EpochId,
        handoff: ConvergenceHandoff<'_>,
    ) -> Result<IngestOutcome, EngineError> {
        let ConvergenceHandoff {
            wrapper_retirement_reason,
            drain,
        } = handoff;
        let now = self.convergence_now();
        self.buffer_openmls_convergence_message_with_time(
            &group_id,
            openmls_msg.clone(),
            now,
            Some(raw_msg_id),
        )
        .map_err(|e| EngineError::Backend(format!("buffer convergence: {e}")))?;
        self.retire_raw_wrapper(raw_msg_id, &msg.id, wrapper_retirement_reason)?;
        if drain == ConvergenceDrain::DeferredToCaller {
            // Durably buffered and awaiting the caller's single drain. There is
            // no verdict to report yet — by design: the point of deferring is
            // that no verdict be reached until the whole batch is in.
            return Ok(IngestOutcome::Buffered {
                group_id,
                epoch: row_epoch,
            });
        }
        let result = self
            .converge_stored_openmls_messages_with_deadline(
                &group_id,
                now,
                Some(self.background_slice_deadline()),
            )
            .map_err(|e| EngineError::Backend(format!("converge: {e}")))?;
        Ok(convergence_ingest_outcome(
            &result, msg, group_id, row_epoch,
        ))
    }

    /// Re-attempt a failed peel against every context this device can offer:
    /// the candidate branch states the caller supplies, then the retained
    /// past-epoch anchors.
    ///
    /// Branch contexts come first because they need no storage access at all —
    /// they are owned values whose exporter secret was derived while the
    /// candidate state was materialized. A sweep or a publish-cycle replay
    /// passes the group's cache, so each historical anchor is materialized
    /// once, live state restored, and the owned context reused until canonical
    /// state changes. Ordinary live inputs share the same group-owned cache.
    fn try_peel_group_message_from_recovery_contexts(
        &self,
        prepared: Option<&PreparedGroupMessage<'_>>,
        group_id: &GroupId,
        current_epoch: EpochId,
        sweep: DeferredPeelSweep<'_>,
    ) -> Result<RecoveryPeel, EngineError> {
        let Some(msg) = prepared else {
            return Ok(RecoveryPeel {
                recovery: None,
                derived_contexts: 0,
            });
        };
        for (index, branch) in sweep.branch_contexts().iter().enumerate() {
            match self.peeler.peel_group_message(msg, &branch.context) {
                Ok(peeled) => {
                    return Ok(RecoveryPeel {
                        recovery: Some(PastPeelRecovery {
                            peeled,
                            source_epoch: EpochId(branch.tip_epoch),
                            source: PeelRecoverySource::CandidateBranch {
                                branch_id: branch.branch_id.clone(),
                            },
                            attempt_count: index as u64 + 1,
                        }),
                        derived_contexts: 0,
                    });
                }
                Err(PeelerError::DecryptFailed | PeelerError::StaleEpoch { .. }) => continue,
                Err(err) => return Err(EngineError::Peeler(err)),
            }
        }
        self.try_peel_group_message_from_available_snapshots(
            msg,
            group_id,
            current_epoch,
            sweep.past_contexts,
        )
    }

    fn try_peel_group_message_from_available_snapshots(
        &self,
        msg: &PreparedGroupMessage<'_>,
        group_id: &GroupId,
        current_epoch: EpochId,
        cache: Option<&PastPeelContextCache>,
    ) -> Result<RecoveryPeel, EngineError> {
        let snapshots = self.available_past_peel_snapshots(group_id)?;
        if let Some(cache) = cache {
            cache.synchronize_generation(self.storage.past_peel_context_generation())?;
            cache.retain_snapshots(&snapshots)?;
        }
        let mut attempt_count = 0_u64;
        let mut derived_contexts = 0_u64;
        for (source_epoch, snapshot_name) in snapshots {
            if source_epoch >= current_epoch {
                continue;
            }
            attempt_count = attempt_count.saturating_add(1);
            let cached = match cache {
                Some(cache) => self.cached_past_peel_context(cache, group_id, &snapshot_name)?,
                None => None,
            };
            let context = match cached {
                Some(context) => context,
                None => {
                    derived_contexts = derived_contexts.saturating_add(1);
                    self.derive_past_peel_context(group_id, &snapshot_name, cache)?
                }
            };
            let Some(context) = context else {
                continue;
            };
            let peeled = self.peeler.peel_group_message(msg, &context.context);
            match peeled {
                Ok(peeled) => {
                    return Ok(RecoveryPeel {
                        recovery: Some(PastPeelRecovery {
                            peeled,
                            source_epoch,
                            source: PeelRecoverySource::RetainedAnchor {
                                snapshot_name,
                                message_retention_seconds: context.message_retention_seconds,
                            },
                            attempt_count,
                        }),
                        derived_contexts,
                    });
                }
                Err(PeelerError::DecryptFailed | PeelerError::StaleEpoch { .. }) => continue,
                Err(err) => return Err(EngineError::Peeler(err)),
            }
        }
        Ok(RecoveryPeel {
            recovery: None,
            derived_contexts,
        })
    }

    /// A cached context for `snapshot_name`: valid at the current generation,
    /// or demoted and proven unchanged by re-reading its anchor's fingerprint
    /// with no write in between. One indexed read instead of a rewind.
    fn cached_past_peel_context(
        &self,
        cache: &PastPeelContextCache,
        group_id: &GroupId,
        snapshot_name: &str,
    ) -> Result<Option<Option<Arc<PastPeelContext>>>, EngineError> {
        if let Some(hit) = cache.get(snapshot_name, self.storage.past_peel_context_generation())? {
            return Ok(Some(hit));
        }
        let Some(fingerprint) = cache.demoted_fingerprint(snapshot_name)? else {
            return Ok(None);
        };
        let before = self.storage.past_peel_context_generation();
        let current = self
            .storage
            .group_snapshot_fingerprint(group_id, snapshot_name)?;
        if before.is_none() || before != self.storage.past_peel_context_generation() {
            return Ok(None);
        }
        if current != Some(fingerprint) {
            return Ok(None);
        }
        cache.promote(snapshot_name, fingerprint, before)
    }

    fn derive_past_peel_context(
        &self,
        group_id: &GroupId,
        snapshot_name: &str,
        cache: Option<&PastPeelContextCache>,
    ) -> Result<Option<Arc<PastPeelContext>>, EngineError> {
        // Restore live state before peeling. Contexts own only
        // the exporter material and authenticated retention policy they need.
        let mut hasher = Sha256::new();
        hasher.update(b"cgka-engine-peel-restore/v2");
        hasher.update(group_id.as_slice());
        hasher.update(snapshot_name.as_bytes());
        let suffix = hex::encode(&hasher.finalize()[..8]);
        let own_context = |(context, message_retention_seconds)| {
            Arc::new(PastPeelContext {
                context,
                message_retention_seconds,
            })
        };
        if self.storage.past_peel_context_generation().is_none() {
            // Without the generation no cached context can be validated, so
            // capture this one in a committing window and never cache it.
            if let Some(cache) = cache {
                cache.synchronize_generation(None)?;
            }
            let guard = SnapshotRollbackGuard::rewind(
                self.storage.as_ref(),
                &self.rewinds,
                group_id.clone(),
                RewindSite::PastPeelContext,
                &suffix,
                snapshot_name,
            )??;
            crate::test_crash_hooks::pause_if_requested("past-peel-after-rewind");
            let context = self.context_from_rewound_group(group_id);
            guard.commit()?;
            return Ok(context?.map(own_context));
        }
        if self.storage.supports_readonly_overlay() {
            // Hold the exclusive transaction boundary required by
            // `past_peel_context_generation` so foreign writers cannot replace
            // the snapshot between reading its fingerprint/bytes and stamping
            // the cache, while reading into an isolated ephemeral in-memory
            // OpenMLS store so zero SQLite rows, WAL frames, or fsyncs occur.
            let (context, mut update) = self.storage.with_transaction(|storage| {
                let update = cache
                    .map(|cache| cache.begin_update(storage.past_peel_context_generation()))
                    .transpose()?;
                let fingerprint = if update.is_some() {
                    storage.group_snapshot_fingerprint(group_id, snapshot_name)?
                } else {
                    None
                };
                let image = storage
                    .load_group_state_snapshot_readonly(group_id, snapshot_name)?
                    .ok_or_else(|| {
                        EngineError::Backend(
                            "backing store missing read-only snapshot loader".into(),
                        )
                    })?;
                crate::test_crash_hooks::pause_if_requested("past-peel-after-rewind");
                let context = self
                    .context_from_mls_storage(&image.openmls, group_id)?
                    .map(own_context);
                if let Some(update) = &update {
                    update.cache.insert(
                        snapshot_name,
                        fingerprint,
                        context.clone(),
                        storage.past_peel_context_generation(),
                    )?;
                }
                Ok::<_, EngineError>((context, update))
            })?;
            if let Some(update) = &mut update {
                update.committed = true;
            }
            return Ok(context);
        }
        let (context, mut update) = self.storage.with_transaction(|storage| {
            // Recheck under the writer lock: a foreign replacement before this
            // transaction invalidates existing entries, even if our own restore
            // would otherwise hide its generation change.
            let update = cache
                .map(|cache| cache.begin_update(storage.past_peel_context_generation()))
                .transpose()?;
            // Read under the same writer lock as the restore, so the
            // fingerprint names exactly the bytes the context comes from.
            let fingerprint = if update.is_some() {
                storage.group_snapshot_fingerprint(group_id, snapshot_name)?
            } else {
                None
            };
            let context = SnapshotRollbackGuard::contained(
                storage,
                &self.rewinds,
                group_id,
                RewindSite::PastPeelContext,
                &suffix,
                |storage| {
                    storage.rollback_group_state_keeping_live_records(group_id, snapshot_name)?;
                    crate::test_crash_hooks::pause_if_requested("past-peel-after-rewind");
                    self.context_from_rewound_group(group_id)
                },
            )?
            .map(own_context);
            if let Some(update) = &update {
                // The guard has restored and released its snapshot, but no
                // other writer can run before this exact generation is stamped.
                update.cache.insert(
                    snapshot_name,
                    fingerprint,
                    context.clone(),
                    storage.past_peel_context_generation(),
                )?;
            }
            Ok::<_, EngineError>((context, update))
        })?;
        if let Some(update) = &mut update {
            update.committed = true;
        }
        Ok(context)
    }

    /// Whether a collecting convergence pass already holds an unresolved commit
    /// at an anchored source epoch strictly below `msg_epoch`. Only then can
    /// the active pass replay `msg_epoch` from an existing anchor without
    /// requiring `openmls-retained-anchor-{msg_epoch}`. Narrowing to
    /// `Collecting` is intentional: once a pass leaves `Collecting`, its frozen
    /// member set is fixed and cannot admit a newly arriving commit anyway.
    fn active_pass_has_anchored_commit_below(
        &self,
        group_id: &GroupId,
        msg_epoch: EpochId,
        anchored_epochs: &std::collections::BTreeSet<u64>,
    ) -> Result<bool, EngineError> {
        let Some(pass) = self.storage.convergence_pass(group_id)? else {
            return Ok(false);
        };
        if pass.phase != cgka_traits::ConvergencePassPhase::Collecting {
            return Ok(false);
        }
        for member in &pass.members {
            if member.role != cgka_traits::ConvergencePassMemberRole::CommitEdge
                || member.source_epoch >= msg_epoch.0
                || !anchored_epochs.contains(&member.source_epoch)
            {
                continue;
            }
            let state = match self.storage.get_message(&member.message_id) {
                Ok(record) => record.state,
                Err(StorageError::NotFound) => continue,
                Err(error) => return Err(EngineError::Storage(error)),
            };
            if crate::openmls_projection::unresolved_commit_state(state) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Resolve retention from the exact retained MLS state for a delayed
    /// application message. The outer `Option` distinguishes a recovered
    /// source decision from an unavailable historical policy; the inner
    /// `Option` is the component's disabled/absent state.
    fn message_retention_seconds_for_retained_source_epoch(
        &self,
        group_id: &GroupId,
        source_epoch: EpochId,
        current_epoch: EpochId,
    ) -> Result<Option<Option<u64>>, EngineError> {
        let mut hasher = Sha256::new();
        hasher.update(b"cgka-engine-retention-restore/v1");
        hasher.update(group_id.as_slice());
        hasher.update(source_epoch.0.to_be_bytes());
        hasher.update(current_epoch.0.to_be_bytes());
        crate::openmls_projection::with_retained_anchor_group(
            self.storage.as_ref(),
            &self.rewinds,
            &self.crypto,
            group_id,
            source_epoch,
            RewindSite::RetentionSource,
            &format!(
                "{}-{}",
                current_epoch.0,
                hex::encode(&hasher.finalize()[..8])
            ),
            |historical_group, _| {
                crate::app_components::message_retention_seconds_of_group(historical_group)
                    .map(Some)
            },
        )
    }

    /// Derive the encrypted-media exporter secret of an epoch on this device's
    /// canonical lineage from that epoch's retained anchor.
    ///
    /// OpenMLS exports only from the live epoch. Replay and live ingest attach
    /// the secret to `MessageReceived` while the group sits at the source
    /// epoch, and canonical apply derives it up front for late applications
    /// it would otherwise prune; this serves the rest: a delayed message read
    /// from retained past-epoch secrets outside a pass, and explicit downloads
    /// of attachments whose key was never cached, while the epoch's anchor is
    /// still retained.
    ///
    /// `Ok(None)` means no usable anchor: none retained for `epoch`, the
    /// anchor restores a different epoch, or its own leaf is evicted.
    pub fn retained_encrypted_media_exporter_secret(
        &self,
        group_id: &GroupId,
        epoch: EpochId,
    ) -> Result<Option<cgka_traits::SecretBytes>, EngineError> {
        // A quarantined group's MLS state may load fine; never export it.
        self.ensure_group_live(group_id)?;
        crate::openmls_projection::retained_anchor_media_secret(
            self.storage.as_ref(),
            &self.rewinds,
            &self.crypto,
            group_id,
            epoch,
        )
    }

    pub(crate) fn available_past_peel_snapshots(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<(EpochId, String)>, EngineError> {
        let mut snapshots = Vec::new();
        for snapshot_name in self.storage.list_group_snapshots(group_id)? {
            if let Some(epoch) = retained_anchor_epoch_from_snapshot_name(&snapshot_name) {
                snapshots.push((EpochId(epoch), snapshot_name));
            }
        }
        snapshots.sort_by(|(a_epoch, a_name), (b_epoch, b_name)| {
            b_epoch.cmp(a_epoch).then_with(|| a_name.cmp(b_name))
        });
        snapshots.dedup_by(|(a_epoch, a_name), (b_epoch, b_name)| {
            a_epoch == b_epoch && a_name == b_name
        });
        Ok(snapshots)
    }

    /// `Ok(None)` means the retained snapshot cannot serve as a peel source:
    /// its own leaf is evicted, so OpenMLS refuses every exporter derivation
    /// (`UseAfterEviction`). A re-added member keeps such snapshots from its
    /// pre-removal era; they must be skipped like an undecryptable snapshot,
    /// not surfaced as an ingest failure.
    /// The exporter context and retention policy of `group_id`'s live
    /// OpenMLS state, which a past-peel window has rewound onto an anchor.
    fn context_from_mls_storage(
        &self,
        mls: &S::Mls,
        group_id: &GroupId,
    ) -> Result<
        Option<(
            cgka_traits::group_context::GroupContextSnapshot,
            Option<u64>,
        )>,
        EngineError,
    > {
        let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, mls);
        let mls_group = self
            .load_mls_group_in(mls, group_id)?
            .ok_or_else(|| EngineError::UnknownGroup(group_id.clone()))?;
        if !mls_group.is_active() {
            return Ok(None);
        }
        let message_retention_seconds =
            crate::app_components::message_retention_seconds_of_group(&mls_group)?;
        Ok(Some((
            group_lifecycle::build_group_context_snapshot(&mls_group, &provider)?,
            message_retention_seconds,
        )))
    }

    fn context_from_rewound_group(
        &self,
        group_id: &GroupId,
    ) -> Result<
        Option<(
            cgka_traits::group_context::GroupContextSnapshot,
            Option<u64>,
        )>,
        EngineError,
    > {
        self.context_from_mls_storage(self.storage.mls_storage(), group_id)
    }
}

fn process_message_error_is_too_distant_in_the_past<E>(err: &ProcessMessageError<E>) -> bool {
    matches!(
        err,
        ProcessMessageError::ValidationError(ValidationError::NoPastEpochData)
            | ProcessMessageError::ValidationError(ValidationError::UnableToDecrypt(
                MessageDecryptionError::SecretTreeError(SecretTreeError::TooDistantInThePast),
            ))
    )
}

/// Snapshot the two avatar-bearing component byte blobs (avatar-url and
/// blossom-image) so a before/after comparison can detect an avatar change.
///
/// Presence is normalized: an absent component (`None`) and the canonical
/// "absent" encoding both collapse to `None`, so this inbound diff matches the
/// own-commit diff in `update_group_data` and a "clear an already-absent
/// avatar" commit converges to no row on every client.
pub(crate) fn avatar_component_snapshot(mls_group: &MlsGroup) -> [Option<Vec<u8>>; 2] {
    let snapshot = |component_id| {
        crate::app_components::app_component_data_of_group(mls_group, component_id)
            .filter(|bytes| crate::app_components::avatar_component_present(component_id, bytes))
    };
    [
        snapshot(cgka_traits::app_components::GROUP_AVATAR_URL_COMPONENT_ID),
        snapshot(cgka_traits::app_components::GROUP_BLOSSOM_IMAGE_COMPONENT_ID),
    ]
}

fn convergence_ingest_outcome(
    result: &crate::canonicalization::CanonicalizationResult,
    msg: &TransportMessage,
    group_id: GroupId,
    epoch: EpochId,
) -> IngestOutcome {
    let message_id = hex::encode(msg.id.as_slice());
    let content_message_id = hex::encode(content_dedup_id(&msg.payload).as_slice());

    // Was this exact message classified by the canonicalize pass? Map
    // the disposition to a typed outcome so callers can log by category
    // instead of treating every non-accepted result as "Buffered, retry
    // later" — a message that was dropped (BeyondAnchor) or invalidated
    // (LosingBranch) is terminal.
    let accepted = result
        .accepted_commits
        .iter()
        .chain(&result.accepted_proposals)
        .chain(&result.accepted_app_messages)
        .any(|accepted| accepted == &message_id || accepted == &content_message_id);
    if accepted && result.convergence_status == crate::canonicalization::ConvergenceStatus::Settled
    {
        return IngestOutcome::Processed;
    }

    if result
        .already_seen
        .iter()
        .any(|seen| seen.message_id == message_id || seen.message_id == content_message_id)
    {
        return IngestOutcome::Ignored {
            category: InputRejectionCategory::Duplicate,
        };
    }

    // `dropped_messages` and most `invalidated_app_messages` reasons
    // are terminal — the engine can never accept them, so reporting
    // Buffered would mislead callers into expecting a later retry.
    //
    // The one retryable invalidation reason is
    // `UndecryptableInCanonicalState`: the message arrived for a
    // future epoch the local context can't yet peel. A subsequent
    // canonicalize pass that advances the MLS context will re-evaluate
    // it. Keep that case as Buffered.
    if let Some(dropped) = result.dropped_messages.iter().find(|dropped| {
        dropped.message_id == message_id || dropped.message_id == content_message_id
    }) {
        if let Some(category) = dropped.rejection_category {
            return IngestOutcome::Rejected { category };
        }
        use crate::canonicalization::DroppedMessageReason;
        return match dropped.reason {
            DroppedMessageReason::BeyondRollbackHorizon => IngestOutcome::Stale {
                reason: StaleReason::BeyondRollbackHorizon,
            },
            DroppedMessageReason::BeyondAnchor => IngestOutcome::Stale {
                reason: StaleReason::BeyondAnchor,
            },
            DroppedMessageReason::BeyondAppRetention => IngestOutcome::Stale {
                reason: StaleReason::BeyondAppRetention,
            },
            DroppedMessageReason::InvalidAgainstCandidateState => IngestOutcome::Stale {
                reason: StaleReason::InvalidAgainstCanonicalState,
            },
            DroppedMessageReason::UnsupportedPolicy => IngestOutcome::Ignored {
                category: InputRejectionCategory::UnsupportedRequiredFeature,
            },
            DroppedMessageReason::Malformed => IngestOutcome::Ignored {
                category: InputRejectionCategory::InvalidEncoding,
            },
        };
    }
    if let Some(inv) = result
        .invalidated_app_messages
        .iter()
        .find(|inv| inv.message_id == message_id || inv.message_id == content_message_id)
    {
        use crate::canonicalization::InvalidatedAppMessageReason;
        match inv.reason {
            InvalidatedAppMessageReason::UndecryptableInCanonicalState => {
                // Possibly retryable on a later pass; fall through to
                // Buffered so the application keeps the message and
                // waits for branch selection to advance.
            }
            InvalidatedAppMessageReason::LosingBranch => {
                return IngestOutcome::Stale {
                    reason: StaleReason::LosingBranch,
                };
            }
            InvalidatedAppMessageReason::BeyondAnchor => {
                return IngestOutcome::Stale {
                    reason: StaleReason::BeyondAnchor,
                };
            }
            InvalidatedAppMessageReason::BeyondAppRetention => {
                return IngestOutcome::Stale {
                    reason: StaleReason::BeyondAppRetention,
                };
            }
        }
    }

    IngestOutcome::Buffered { group_id, epoch }
}

fn welcome_ciphersuite_from_bytes(bytes: &[u8]) -> Option<openmls_traits::types::Ciphersuite> {
    let msg_in = MlsMessageIn::tls_deserialize_exact(bytes).ok()?;
    match msg_in.extract() {
        MlsMessageBodyIn::Welcome(welcome) => Some(welcome.ciphersuite()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    //! A sweep defers draining even when it has no candidate contexts.
    //! `openmls_projection::candidate_branch_peel_halt_tests` independently
    //! checks how enumeration reports a real fork when it halts.

    use super::{ConvergenceDrain, DeferredPeelSweep};
    use crate::openmls_projection::CandidateBranchPeel;

    #[test]
    fn an_uncontested_sweep_defers_while_live_ingest_drains_immediately() {
        let uncontested = CandidateBranchPeel {
            contested: false,
            contexts: Vec::new(),
            replay_probe_count: 0,
        };

        let sweep = DeferredPeelSweep::over_branches(&uncontested);
        assert!(!sweep.has_branch_contexts());
        assert!(matches!(
            sweep.drain_policy(),
            ConvergenceDrain::DeferredToCaller
        ));
        assert!(matches!(
            DeferredPeelSweep::LIVE.drain_policy(),
            ConvergenceDrain::Now
        ));
    }

    #[test]
    fn canonical_dispositions_report_typed_ingest_outcomes() {
        use crate::canonicalization::{
            AlreadySeen, CanonicalizationResult, ConvergenceStatus, DroppedMessage,
            DroppedMessageReason, InvalidatedAppMessage, InvalidatedAppMessageReason, MessageKind,
        };
        use cgka_traits::ingest::{
            IngestOutcome, InputRejectionCategory, ProposalRejectionCategory, StaleReason,
        };
        use cgka_traits::transport::{
            Timestamp, TransportEnvelope, TransportMessage, TransportSource,
        };
        use cgka_traits::types::{EpochId, GroupId, MessageId};
        use sha2::{Digest, Sha256};

        let empty = || CanonicalizationResult {
            previous_tip: 9,
            selected_tip: Some(9),
            selected_fork_epoch: Some(8),
            selected_branch_id: Some("selected".into()),
            candidate_count: 1,
            eligible_count: 1,
            convergence_status: ConvergenceStatus::Settled,
            accepted_commits: vec![],
            accepted_proposals: vec![],
            accepted_app_messages: vec![],
            deferred_messages: vec![],
            invalidated_app_messages: vec![],
            dropped_messages: vec![],
            already_seen: vec![],
            queued_outbound_intents: vec![],
            publishable_outbound_messages: vec![],
            errors: vec![],
            #[cfg(feature = "test-conformance-snapshot")]
            replay_probe_count: 0,
            selection_trace: None,
        };
        // Current callers have rebound the id to the inner protocol bytes,
        // while the payload may still be the outer sealed carrier.
        let message = TransportMessage {
            id: MessageId::new(Sha256::digest(b"canonical inner protocol bytes").to_vec()),
            payload: b"outer sealed carrier".to_vec(),
            timestamp: Timestamp(1),
            causal_deps: vec![],
            source: TransportSource("test".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: vec![0x93; 32],
            },
        };
        assert_ne!(message.id, super::content_dedup_id(&message.payload));
        let id = hex::encode(message.id.as_slice());
        let other = hex::encode([0x71; 32]);
        let group = GroupId::new(vec![0x42; 16]);
        let buffered = || IngestOutcome::Buffered {
            group_id: group.clone(),
            epoch: EpochId(9),
        };
        let check = |result: &CanonicalizationResult, expected| {
            assert_eq!(
                super::convergence_ingest_outcome(result, &message, group.clone(), EpochId(9)),
                expected
            );
        };
        check(&empty(), buffered());
        for kind in [
            MessageKind::Commit,
            MessageKind::Proposal,
            MessageKind::AppMessage,
        ] {
            for (classified, expected) in [(&id, IngestOutcome::Processed), (&other, buffered())] {
                let mut result = empty();
                match kind {
                    MessageKind::Commit => &mut result.accepted_commits,
                    MessageKind::Proposal => &mut result.accepted_proposals,
                    MessageKind::AppMessage => &mut result.accepted_app_messages,
                }
                .push(classified.clone());
                check(&result, expected);
                result.convergence_status = ConvergenceStatus::Syncing;
                check(&result, buffered());
            }
        }
        for (classified, expected) in [
            (
                &id,
                IngestOutcome::Ignored {
                    category: InputRejectionCategory::Duplicate,
                },
            ),
            (&other, buffered()),
        ] {
            let mut result = empty();
            result.already_seen.push(AlreadySeen {
                message_id: classified.clone(),
                kind: MessageKind::AppMessage,
            });
            check(&result, expected);
        }
        for (reason, kind, expected) in [
            (
                DroppedMessageReason::BeyondRollbackHorizon,
                MessageKind::Commit,
                IngestOutcome::Stale {
                    reason: StaleReason::BeyondRollbackHorizon,
                },
            ),
            (
                DroppedMessageReason::BeyondAnchor,
                MessageKind::Commit,
                IngestOutcome::Stale {
                    reason: StaleReason::BeyondAnchor,
                },
            ),
            (
                DroppedMessageReason::BeyondAppRetention,
                MessageKind::AppMessage,
                IngestOutcome::Stale {
                    reason: StaleReason::BeyondAppRetention,
                },
            ),
            (
                DroppedMessageReason::InvalidAgainstCandidateState,
                MessageKind::Proposal,
                IngestOutcome::Stale {
                    reason: StaleReason::InvalidAgainstCanonicalState,
                },
            ),
            // Preserve the closed result enum's defensive/legacy mappings,
            // independently of which reasons current producers construct.
            (
                DroppedMessageReason::UnsupportedPolicy,
                MessageKind::Commit,
                IngestOutcome::Ignored {
                    category: InputRejectionCategory::UnsupportedRequiredFeature,
                },
            ),
            (
                DroppedMessageReason::Malformed,
                MessageKind::Commit,
                IngestOutcome::Ignored {
                    category: InputRejectionCategory::InvalidEncoding,
                },
            ),
        ] {
            for (classified, expected) in [(&id, expected), (&other, buffered())] {
                let mut result = empty();
                result.dropped_messages.push(DroppedMessage {
                    message_id: classified.clone(),
                    kind,
                    reason,
                    rejection_category: None,
                });
                check(&result, expected);
            }
        }
        let mut rejected = empty();
        rejected.dropped_messages.push(DroppedMessage {
            message_id: id.clone(),
            kind: MessageKind::Proposal,
            reason: DroppedMessageReason::InvalidAgainstCandidateState,
            rejection_category: Some(ProposalRejectionCategory::AuthorizationFailed),
        });
        check(
            &rejected,
            IngestOutcome::Rejected {
                category: ProposalRejectionCategory::AuthorizationFailed,
            },
        );
        for (reason, expected) in [
            (
                InvalidatedAppMessageReason::LosingBranch,
                IngestOutcome::Stale {
                    reason: StaleReason::LosingBranch,
                },
            ),
            (
                InvalidatedAppMessageReason::BeyondAnchor,
                IngestOutcome::Stale {
                    reason: StaleReason::BeyondAnchor,
                },
            ),
            (
                InvalidatedAppMessageReason::BeyondAppRetention,
                IngestOutcome::Stale {
                    reason: StaleReason::BeyondAppRetention,
                },
            ),
            // Old results used invalidation for a future application. That
            // compatibility case still promises retained work, never a verdict.
            (
                InvalidatedAppMessageReason::UndecryptableInCanonicalState,
                buffered(),
            ),
        ] {
            for (classified, expected) in [(&id, expected), (&other, buffered())] {
                let mut result = empty();
                result.invalidated_app_messages.push(InvalidatedAppMessage {
                    message_id: classified.clone(),
                    epoch: 9,
                    reason,
                    decrypted_payload_ref: None,
                });
                check(&result, expected);
            }
        }
    }

    #[test]
    fn welcome_join_outcome_preserves_unavailable_without_dedup_markers() {
        use cgka_traits::Timestamp;
        use cgka_traits::error::EngineError;
        use cgka_traits::group::ProtocolProfile;
        use cgka_traits::storage::MessageStorage as _;
        use cgka_traits::transport::{TransportEnvelope, TransportMessage, TransportSource};
        use cgka_traits::types::{MemberId, MessageId};
        use storage_sqlite::SqliteAccountStorage;

        let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let key = crate::engine::test_support::signing_key(b"unit-outcome-unavail");
        let recipient = MemberId::new(key.verifying_key().to_bytes().to_vec());
        let mut engine = crate::EngineBuilder::new(storage.clone())
            .identity(recipient.as_slice().to_vec())
            .account_identity_proof_signer(std::sync::Arc::new(
                crate::engine::test_support::SeedProofSigner(key),
            ))
            .protocol_profile(ProtocolProfile::Current)
            .peeler(Box::new(crate::engine::test_support::PassthroughPeeler))
            .build()
            .unwrap();

        let delivery_id = MessageId::new(b"unavail-delivery-id".to_vec());
        let content_id =
            crate::welcome_content::WelcomeContentId::of(&cgka_traits::ingest::PeeledMessage {
                id: delivery_id.clone(),
                group_id: None,
                sender: None,
                content: cgka_traits::ingest::PeeledContent::Welcome {
                    created_at: None,
                    bytes: b"welcome-bytes".to_vec(),
                    key_package_event_id: None,
                    ratchet_tree_reference: None,
                    key_package_ref: None,
                    pq_welcome: None,
                },
                origin: TransportMessage {
                    id: delivery_id.clone(),
                    payload: b"welcome-bytes".to_vec(),
                    timestamp: Timestamp(0),
                    causal_deps: Vec::new(),
                    source: TransportSource("test".into()),
                    envelope: TransportEnvelope::Welcome {
                        recipient: recipient.clone(),
                    },
                },
            })
            .unwrap();
        let content_marker = crate::message_processor::content_dedup_id(b"welcome-bytes");
        let msg = TransportMessage {
            id: delivery_id.clone(),
            payload: b"welcome-bytes".to_vec(),
            timestamp: Timestamp(0),
            causal_deps: Vec::new(),
            source: TransportSource("test".into()),
            envelope: TransportEnvelope::Welcome { recipient },
        };

        let result = engine.welcome_join_outcome(
            &msg,
            Some(content_id),
            None,
            Err(EngineError::WelcomeRatchetTreeUnavailable),
        );
        assert!(matches!(
            result,
            Err(EngineError::WelcomeRatchetTreeUnavailable)
        ));
        assert!(!storage.has_ingress_dedup_marker(&delivery_id).unwrap());
        assert!(!storage.has_ingress_dedup_marker(&content_marker).unwrap());
    }
}
