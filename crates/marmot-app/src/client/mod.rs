use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use cgka_traits::app_components::{
    AppComponentData, AppComponentSet, BLOSSOM_LOCATOR_KIND_V1, BlobStoreEndpointV1,
    BlobStoreEndpointV2, ENCRYPTED_MEDIA_FORMAT_V1, ENCRYPTED_MEDIA_FORMAT_V2,
    EncryptedMediaPolicyV1, EncryptedMediaPolicyV2, GROUP_ADMIN_POLICY_COMPONENT_ID,
    GROUP_AVATAR_URL_COMPONENT_ID, GROUP_BLOSSOM_IMAGE_COMPONENT_ID,
    GROUP_ENCRYPTED_MEDIA_EXPORTER_CACHE_KEY, GROUP_MESSAGE_RETENTION_COMPONENT_ID,
    GROUP_PROFILE_COMPONENT_ID, NOSTR_ROUTING_COMPONENT_ID, encode_nostr_routing_v1,
};
use cgka_traits::app_event::MarmotAppEvent as MarmotInnerEvent;
use cgka_traits::capabilities::GroupCapabilities;
use cgka_traits::engine::{CreateGroupRequest, KeyPackage, SendIntent};
use cgka_traits::group::ProtocolProfile;
use cgka_traits::transport::TransportEnvelope;
use cgka_traits::{
    EngineError, GroupId, MessageId, SecretBytes, TransportAdapter, TransportEndpoint,
    TransportGroupSync,
};
use marmot_forensics::{AuditEventContext, ForensicRecorder as _};
use marmot_session::{
    AccountError, CompletedWelcomePublishTask, PreparedWelcomePublishTask, PublishWork,
    SessionEffects, TransportRoutingPolicy,
};
use rand::Rng as _;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use storage_sqlite::{
    PreparedGroupImageUploadRecord, PreparedGroupImageUploadState, PreparedGroupImageUploadStatus,
};
use zeroize::Zeroizing;

#[cfg(any(test, feature = "test-support"))]
use crate::MediaUploadRequest;
use crate::groups::{
    GroupConfirmationProjection, add_group, fail_if_publish_failed, publish_failure_error,
    send_summary_from_effects, validate_group_profile,
};
use crate::ids::{admin_pubkey_from_account_id_hex, admin_pubkey_from_member_id};
use crate::media::{
    BlossomHttpTransport, EncryptedMediaVersion, MediaOperationPolicy,
    fetch_group_image_with_transport, prepare_group_image_upload, upload_group_image,
    upload_prepared_group_image,
};
use crate::messages::{
    AppMessageIntent, build_inner_event, build_inner_event_with_media_reply, encode_inner_event,
};
use crate::notifications;
use crate::performance_timer::PerformanceTimer;
use crate::{
    AccountState, AppBlobEndpoint, AppCreateGroupOptions, AppDisbandRequest, AppError,
    AppGroupAdminPolicyComponent, AppGroupAvatarUrlComponent, AppGroupEncryptedMediaComponent,
    AppGroupImageComponent, AppGroupImageInput, AppGroupMemberRecord,
    AppGroupMessageRetentionComponent, AppGroupMlsState, AppGroupRecord, AppInitialGroupImage,
    AppPreparedGroupImageUpload, AppPreparedGroupImageUploadState, AppQuarantinedGroup,
    AppRoutingState, AppRuntime, AppTransportRouting, CanonicalCreatedGroup,
    GroupInviteDeclineResult, MarmotApp, MarmotRelayPlane, MarmotRelayPlaneAccountAdapter,
    MediaAttachmentReference, MediaDownloadResult, MediaUploadResult, PendingWelcomeDelivery,
    SelfMembership, SendSummary,
};
use marmot_observability::AppPerformanceOperation;
use marmot_observability::PerformanceRecorder;

const PREPARED_MEMBER_REPORT_VERSION: u8 = 1;

mod audit;
mod audit_recovery;
#[cfg(test)]
pub(crate) use audit_recovery::recorded_v5_rows;
mod audit_v5_app_update;
pub(crate) mod audit_v5_probe;
mod chat_history;
#[cfg(feature = "test-policy-overrides")]
pub use chat_history::DevSealedHistoryBundle;
#[cfg(all(test, feature = "test-policy-overrides"))]
pub(crate) use chat_history::{export_history, newest_bundles_start};
pub(crate) mod backup_restore;
pub(crate) mod backup_writer;
pub(crate) mod backups;
pub(crate) mod compromise_warning;
pub(crate) mod delivery_spill;
pub(crate) mod device_group;
mod device_group_moves;
pub(crate) mod device_heartbeats;
pub(crate) mod device_inactivity;
pub(crate) mod device_pairing;
mod device_removal;
mod device_renames;
pub(crate) mod device_security;
mod group_facts;
mod history_delivery;
pub(crate) mod history_imports;
pub(crate) use backup_writer::BackupPassOutcome;
pub(crate) use history_delivery::{HistoryFetchOutcome, HistoryUploadOutcome};
pub(crate) mod history_recovery;
pub(crate) mod inbox_sealer;
mod invitation_decisions;
use invitation_decisions::AccountLeaveReason;
pub(crate) mod account_pq_seed;
pub(crate) mod invite_plans;
mod invite_recovery;
mod link_chat_progress;
pub(crate) mod linked_device_chats;
pub(crate) mod peer_pq_keys;
mod private_key_packages;
mod projection;
pub(crate) mod push;
pub(crate) mod push_v2_readiness;
pub(crate) mod ratchet_tree_custody;
pub(crate) use ratchet_tree_custody::RatchetTreeCustodyOutcome;
pub(crate) mod ratchet_tree_receive;
pub(crate) use ratchet_tree_receive::{
    AcceptExternalTreeInviteStep, ConfirmRejoinStep, DeferredRatchetTreeWelcomeResult,
    PreparedAcceptExternalTreeInviteFetch, PreparedAcceptExternalTreeInviteFinish,
    PreparedConfirmRejoinFetch, PreparedConfirmRejoinFinish, RatchetTreeFetchOutcome,
};
pub use ratchet_tree_receive::{
    ExternalTreeInviteAcceptOutcome, ExternalTreeInviteHost, PendingExternalTreeInvite,
};
pub(crate) mod read_state;
mod receipts;
pub(crate) mod recovery;
pub(crate) mod relay_checks;
mod retention;
pub(crate) mod sibling_add_retries;
pub(crate) mod sibling_chat_gaps;
pub(crate) mod sibling_recovery;
pub(crate) mod sign_ins;
pub(crate) mod sign_out;
mod small_state;
mod sync;
#[cfg(test)]
pub(crate) mod upload_cleanup_tests;
pub(crate) mod upload_holds;
pub(crate) mod welcome_route_lookups;
pub(crate) mod welcome_waves;
pub(crate) mod worker_due;

pub(crate) use history_recovery::recovery_coverage::LiveCoverage;
pub(crate) use push::PushFetchClock;
use push::event_wakes_members;
#[cfg(all(test, feature = "test-policy-overrides"))]
pub(crate) use push::{AcceptedPushAnnounce, PushAnnounceTiming};
#[cfg(test)]
pub(crate) use push::{TestPushNowGuard, TestPushOverride, TestPushOverrideGuard};
#[cfg(test)]
pub(crate) use sync::epoch_stall_now_ms;
pub(crate) use sync::{
    CommittedSyncProgress, ConvergenceScheduleState, DrainCompletion, DrainYieldSignal,
    EpochBackfillRunOutcome, LiveDeliveryOutcome, RetainedSendWake,
};

/// How long a due self-update waits for unresolved epoch-gap recovery before
/// it proceeds anyway (mdk#2258). Periodic rotation runs every 24 to 36 days,
/// so a day's delay costs little, while the bound keeps forged gap evidence
/// from suppressing rotation.
const EPOCH_GAP_SELF_UPDATE_HOLD_MS: u64 = 24 * 60 * 60 * 1_000;

/// The future `start` builds, boxed in this plain function. `Box::pin` called
/// in an async body still builds the future in that body's poll frame, and
/// every poll of the body then carries it. Maintenance, and the device-group
/// test fixtures that drive it, await each step through this so their poll
/// frames hold only boxes: unboxed, maintenance's phases alone took over half
/// a MiB of a debug test thread's stack at once (mdk#2412).
#[inline(never)]
pub(crate) fn boxed<F: Future>(start: impl FnOnce() -> F) -> std::pin::Pin<Box<F>> {
    Box::pin(start())
}

#[cfg(test)]
pub(crate) fn dummy_for_future_size<T>() -> T {
    unreachable!("compile-time future-size probe; never executed")
}

#[cfg(test)]
pub(crate) fn future_size<F: Future>(_: impl FnOnce() -> F) -> usize {
    std::mem::size_of::<F>()
}

pub(crate) fn self_update_waits_for_epoch_gap(open_since_ms: u64, now_ms: u64) -> bool {
    now_ms.saturating_sub(open_since_ms) < EPOCH_GAP_SELF_UPDATE_HOLD_MS
}

/// How long a commit may stay owed to a group relay before group changes are
/// refused (mdk#2255). A commit confirms on its first acknowledgement and the
/// slower relays are cut off and retried after 30 s, so a healthy relay is
/// briefly owed after nearly every commit. The grace covers that first retry.
pub(crate) const COMMIT_DELIVERY_GATE_GRACE_SECS: u64 = 2 * 60;

fn commit_delivery_gates_change(since_secs: u64, now_secs: u64, grace_secs: u64) -> bool {
    now_secs.saturating_sub(since_secs) >= grace_secs
}

/// Whether an undelivered-commit acknowledgement admits a group change
/// (mdk#2333): something gates, and every commit that gates is one the user
/// acknowledged. One that starts gating since, such as a commit confirmed
/// after the acknowledgement, needs a new one.
fn acknowledgement_covers(
    acknowledged: &HashSet<cgka_traits::MessageId>,
    gating: &[&cgka_traits::MessageId],
) -> bool {
    !gating.is_empty() && gating.iter().all(|commit| acknowledged.contains(*commit))
}

#[cfg(test)]
mod commit_delivery_gate_tests {
    use super::{
        COMMIT_DELIVERY_GATE_GRACE_SECS, acknowledgement_covers, commit_delivery_gates_change,
    };

    /// mdk#2333: an acknowledgement admits a change only while it covers every
    /// gating commit, the ones inside their grace when it was given included.
    #[test]
    fn an_acknowledgement_admits_only_the_commits_it_covered() {
        let commit = |byte: u8| cgka_traits::MessageId::new(vec![byte; 32]);
        let (owed, refused, later) = (commit(1), commit(2), commit(3));
        let acknowledged = std::collections::HashSet::from([owed.clone(), refused.clone()]);
        assert!(acknowledgement_covers(&acknowledged, &[&owed, &refused]));
        assert!(acknowledgement_covers(&acknowledged, &[&owed]));
        assert!(!acknowledgement_covers(&acknowledged, &[&owed, &later]));
        assert!(!acknowledgement_covers(&acknowledged, &[&later]));
        assert!(!acknowledgement_covers(&acknowledged, &[]));
    }

    /// mdk#2255: a relay cut off at quorum and retried 30 s later does not
    /// refuse a quick follow-up change; one still owed after the grace does.
    #[test]
    fn an_owed_commit_gates_changes_only_after_the_grace() {
        let since = 1_000_000;
        let grace = COMMIT_DELIVERY_GATE_GRACE_SECS;
        assert!(!commit_delivery_gates_change(since, since, grace));
        assert!(!commit_delivery_gates_change(
            since,
            since + grace - 1,
            grace
        ));
        assert!(commit_delivery_gates_change(since, since + grace, grace));
        assert!(commit_delivery_gates_change(since, since + 1, 0));
    }
}

#[cfg(test)]
mod epoch_gap_hold_tests {
    use super::{EPOCH_GAP_SELF_UPDATE_HOLD_MS, self_update_waits_for_epoch_gap};

    /// mdk#2258: forged gap evidence can delay automatic rotation by at most
    /// the bound, never suppress it.
    #[test]
    fn self_update_waits_for_an_epoch_gap_only_within_the_bound() {
        let since = 1_000_000;
        assert!(self_update_waits_for_epoch_gap(since, since));
        assert!(self_update_waits_for_epoch_gap(
            since,
            since + EPOCH_GAP_SELF_UPDATE_HOLD_MS - 1
        ));
        assert!(!self_update_waits_for_epoch_gap(
            since,
            since + EPOCH_GAP_SELF_UPDATE_HOLD_MS
        ));
    }
}
pub(crate) enum UnpublishedWelcomeKind {
    Founding {
        effects: SessionEffects,
        welcome_intents: Vec<String>,
    },
    /// The invite's Welcomes by id. The engine holds their bytes; the drive
    /// asks the runtime to publish those still owed.
    Invite { welcome_ids: Vec<MessageId> },
}

pub(crate) struct UnpublishedWelcomeDelivery {
    group_id: GroupId,
    audit_context: AuditEventContext,
    kind: UnpublishedWelcomeKind,
}

struct PendingFoundingInvitePlan {
    legacy_accounts: Vec<String>,
    deferred_admins: Vec<cgka_traits::MemberId>,
    legacy_kps: HashMap<String, Vec<cgka_traits::engine::KeyPackage>>,
}

struct FoundingCreateSpec {
    request: cgka_traits::engine::CreateGroupRequest,
    /// Without siblings; [`Self::options_with_preview_siblings`] adds them.
    options: cgka_traits::engine::CreateGroupOptions,
    preview_siblings: Vec<(
        cgka_traits::engine::SiblingKeyPackage,
        storage_sqlite::ReceivedPrivateKeyPackage,
    )>,
}

impl FoundingCreateSpec {
    /// The options with the siblings that are chosen but not yet taken from
    /// the stock.
    fn options_with_preview_siblings(&self) -> cgka_traits::engine::CreateGroupOptions {
        let mut options = self.options.clone();
        options.siblings = self
            .preview_siblings
            .iter()
            .map(|(sibling, _)| sibling.clone())
            .collect();
        options
    }
}

enum FoundingCreateTreeMode {
    Inline,
    Reference {
        endpoints: Vec<String>,
        inline_explicitly_admitted: bool,
    },
}

/// Cancels a transfer's control when an upload is dropped before it finished
/// (worker teardown), so its blocking passes over a staged body stop early.
/// Disarmed once the upload returns, whether it succeeded or failed.
struct CancelTransferOnDrop(Option<Arc<crate::MediaFileTransferControl>>);

impl Drop for CancelTransferOnDrop {
    fn drop(&mut self) {
        if let Some(control) = self.0.take() {
            control.cancel();
        }
    }
}

pub(crate) struct EncryptedMediaUploadHttp {
    app: MarmotApp,
    account_label: String,
    request: crate::media::file_transfer::MediaUploadPayload,
    source_epoch: u64,
    source_epoch_identity: String,
    media_secret: SecretBytes,
    version: EncryptedMediaVersion,
    default_endpoints: Vec<AppBlobEndpoint>,
    mirror_trusted_endpoints: Vec<AppBlobEndpoint>,
    allowed_locator_kinds: Vec<String>,
    allow_loopback_http: bool,
    transport: BlossomHttpTransport,
    storage: storage_sqlite::SqliteAccountStorage,
    media: crate::AccountMediaStore,
    account_dir: std::path::PathBuf,
    fallback_policy: storage_sqlite::AttachmentDownloadPolicy,
    tasks: crate::runtime::account_worker::WorkerTaskScope,
    retention_group: GroupId,
    audit: crate::media::audit::MediaAuditSink,
}

impl EncryptedMediaUploadHttp {
    pub(crate) fn with_tasks(
        mut self,
        tasks: crate::runtime::account_worker::WorkerTaskScope,
    ) -> Self {
        self.tasks = tasks;
        self
    }

    pub(crate) fn with_audit(mut self, audit: crate::media::audit::MediaAuditSink) -> Self {
        self.audit = audit;
        self
    }

    /// Stages every body in the media store, uploads, then binds the uploads
    /// to their descriptors. A body the disk cannot hold refuses the send
    /// with the storage-full error; any failure releases what was staged.
    /// The returned guard still owns the uploads: the finish phase hands them
    /// on, or dropping it unfinished releases them. The host's transfer
    /// control is armed to cancel when the future is created, so a run
    /// dropped before its first poll, as when the worker stops first, still
    /// cancels the transfer.
    pub(crate) fn run(
        self,
    ) -> impl std::future::Future<
        Output = Result<(MediaUploadResult, crate::media::outgoing::OutgoingUploads), AppError>,
    > + Send
    + 'static {
        let control = match &self.request {
            crate::media::file_transfer::MediaUploadPayload::Files(_, control) => {
                Some(control.clone())
            }
            crate::media::file_transfer::MediaUploadPayload::Bytes(_) => None,
        };
        self.run_armed(CancelTransferOnDrop(control))
    }

    /// [`Self::run`] once its cancel guard is armed.
    async fn run_armed(
        self,
        mut cancel_on_drop: CancelTransferOnDrop,
    ) -> Result<(MediaUploadResult, crate::media::outgoing::OutgoingUploads), AppError> {
        let tasks = self.tasks.clone();
        let cancel = tasks.token();
        let mut uploads = crate::media::outgoing::OutgoingUploads::with_handles(
            self.storage.clone(),
            self.media.clone(),
            tasks.clone(),
        );
        let app = self.app.clone();
        let account_label = self.account_label.clone();
        let storage = self.storage.clone();
        let media = self.media.clone();
        let account_dir = self.account_dir.clone();
        let fallback_policy = self.fallback_policy.clone();
        let group = self.retention_group.clone();
        let source_epoch = self.source_epoch;
        let control = cancel_on_drop.0.clone();
        let staging_cancel = cancel.clone();
        let audit = crate::media::audit::AttachmentAuditRecorder::new(
            self.audit.clone(),
            hex::encode(group.as_slice()),
        );
        let started = std::time::Instant::now();
        let outcome = async move {
            let staging = tasks
                .spawn_blocking(move || {
                    if staging_cancel.is_cancelled() {
                        return Err(AppError::TransportClosed);
                    }
                    crate::media::outgoing::SendStaging::open_with_handles(
                        app,
                        account_label,
                        storage,
                        media,
                        account_dir,
                        &fallback_policy,
                        &group,
                        source_epoch,
                    )
                })
                .await
                .map_err(|_| AppError::BlockingTask("media staging failed".into()));
            let result = match staging {
                Ok(Ok(staging)) => {
                    self.upload(Arc::new(staging), &mut uploads, audit.as_ref())
                        .await
                }
                Ok(Err(error)) | Err(error) => {
                    if let Some(audit) = audit.as_ref() {
                        audit.record_upload_error(
                            None,
                            Some(marmot_forensics::AttachmentUploadStage::Encrypt),
                            &error,
                            None,
                            started,
                        );
                    }
                    Err(error)
                }
            };
            match result.and_then(|result| {
                if let Some(control) = control.as_ref()
                    && let Err(error) = control.check()
                {
                    if let Some(audit) = audit.as_ref() {
                        audit.record_upload_error(
                            None,
                            Some(marmot_forensics::AttachmentUploadStage::Verify),
                            &error,
                            result.attachments.first().map(|a| a.encrypted_size_bytes),
                            started,
                        );
                    }
                    return Err(error);
                }
                Ok(result)
            }) {
                Ok(result) => Ok((result, uploads)),
                Err(error) => {
                    uploads.release().await;
                    Err(error)
                }
            }
        }
        .await;
        // Finished either way: only a drop mid-upload stops the host's
        // transfer, so a failed upload never reads as a requested cancellation.
        cancel_on_drop.0 = None;
        outcome
    }

    async fn upload(
        self,
        staging: Arc<crate::media::outgoing::SendStaging>,
        uploads: &mut crate::media::outgoing::OutgoingUploads,
        audit: Option<&crate::media::audit::AttachmentAuditRecorder>,
    ) -> Result<MediaUploadResult, AppError> {
        let tasks = self.tasks.clone();
        let cancel = tasks.token();
        let policy = MediaOperationPolicy {
            version: self.version,
            default_endpoints: &self.default_endpoints,
            mirror_trusted_endpoints: &self.mirror_trusted_endpoints,
            allowed_locator_kinds: &self.allowed_locator_kinds,
            allow_loopback_http: self.allow_loopback_http,
        };
        let mut result = match self.request {
            crate::media::file_transfer::MediaUploadPayload::Files(sources, control) => {
                let stage_started = std::time::Instant::now();
                let targets = match crate::media::upload_targets(sources.server().clone(), policy) {
                    Ok(targets) => targets,
                    Err(err) => {
                        if let Some(audit) = audit {
                            audit.record_upload_error(
                                None,
                                Some(marmot_forensics::AttachmentUploadStage::Auth),
                                &err,
                                None,
                                stage_started,
                            );
                        }
                        return Err(err);
                    }
                };
                let (stage, stage_control, version, stage_cancel) = (
                    staging.clone(),
                    control.clone(),
                    self.version,
                    cancel.clone(),
                );
                // The blocking task owns the reservations it makes until the
                // oneshot hands them back; if this future is dropped first, the
                // failed send releases them synchronously inside the tracked
                // closure BEFORE TaskTracker drops its token (mdk#3801).
                let (result_tx, result_rx) = tokio::sync::oneshot::channel();
                let mut staged = uploads.handoff();
                let _ = tasks
                    .spawn_blocking(move || {
                        if stage_cancel.is_cancelled() {
                            staged.release_blocking();
                            let _ = result_tx.send((staged, Err(AppError::TransportClosed)));
                            return;
                        }
                        let sources = match sources {
                            crate::media::file_transfer::FileUploadSources::Host(request) => {
                                stage_file_sources(
                                    &stage,
                                    staged.tokens_mut(),
                                    request.attachments,
                                    version,
                                    stage_control,
                                )
                            }
                            crate::media::file_transfer::FileUploadSources::Draft(request) => {
                                crate::media::outgoing::stage_draft_sources(
                                    &stage,
                                    staged.tokens_mut(),
                                    request,
                                    version,
                                    &stage_control,
                                )
                            }
                        };
                        if let Err((mut rejected, _)) = result_tx.send((staged, sources)) {
                            rejected.release_blocking();
                        }
                    })
                    .await;
                let (staged, sources) = result_rx
                    .await
                    .map_err(|_| AppError::BlockingTask("media staging failed".into()))?;
                uploads.absorb(staged);
                let sources = match sources {
                    Ok(sources) => sources,
                    Err(err) => {
                        if let Some(audit) = audit {
                            audit.record_upload_error(
                                None,
                                Some(marmot_forensics::AttachmentUploadStage::Encrypt),
                                &err,
                                None,
                                stage_started,
                            );
                        }
                        return Err(err);
                    }
                };
                let mut upload_fut =
                    std::pin::pin!(crate::media::outgoing::upload_staged_with_audit(
                        staging.media(),
                        sources,
                        &targets,
                        self.source_epoch,
                        self.media_secret.as_ref(),
                        policy,
                        &self.transport,
                        control.clone(),
                        crate::media::UploadRules::File,
                        &tasks,
                        audit,
                    ));
                let (result, mirrors) = tokio::select! {
                    outcome = &mut upload_fut => outcome?,
                    () = cancel.cancelled() => {
                        control.cancel();
                        upload_fut.await?
                    }
                };
                uploads.set_mirror(mirrors.settle(control.clone(), &tasks).await?);
                control.begin(crate::MediaFileTransferPhase::Finishing, 0, 0);
                result
            }
            crate::media::file_transfer::MediaUploadPayload::Bytes(mut request) => {
                let stage_started = std::time::Instant::now();
                if let Err(err) = crate::media::validate_media_upload_batch(&request.attachments) {
                    if let Some(audit) = audit {
                        audit.record_upload_error(
                            None,
                            Some(marmot_forensics::AttachmentUploadStage::Encrypt),
                            &err,
                            None,
                            stage_started,
                        );
                    }
                    return Err(err);
                }
                let (stage, stage_cancel) = (staging.clone(), cancel.clone());
                let (result_tx, result_rx) = tokio::sync::oneshot::channel();
                let mut reserved = uploads.handoff();
                let _ = tasks
                    .spawn_blocking(move || {
                        if stage_cancel.is_cancelled() {
                            reserved.release_blocking();
                            let _ =
                                result_tx.send((request, reserved, Err(AppError::TransportClosed)));
                            return;
                        }
                        let staged = (|| -> Result<(), AppError> {
                            for attachment in &mut request.attachments {
                                if stage_cancel.is_cancelled() {
                                    return Err(AppError::TransportClosed);
                                }
                                crate::media::sanitize_attachment_plaintext_in_place(
                                    &mut attachment.plaintext,
                                )?;
                            }
                            crate::media::validate_media_upload_batch(&request.attachments)?;
                            request.attachments.iter().try_for_each(|attachment| {
                                let len = attachment.plaintext.len() as u64;
                                stage
                                    .stage(reserved.tokens_mut(), len, |media, target| {
                                        crate::media::outgoing::stage_body(
                                            media,
                                            target,
                                            &mut std::io::Cursor::new(&attachment.plaintext),
                                            len,
                                            &|| stage_cancel.is_cancelled(),
                                        )
                                    })
                                    .map(|_| ())
                            })
                        })();
                        if let Err((_, mut rejected, _)) =
                            result_tx.send((request, reserved, staged))
                        {
                            rejected.release_blocking();
                        }
                    })
                    .await;
                let (request, reserved, staged) = result_rx
                    .await
                    .map_err(|_| AppError::BlockingTask("media staging failed".into()))?;
                uploads.absorb(reserved);
                if let Err(err) = staged {
                    if let Some(audit) = audit {
                        audit.record_upload_error(
                            None,
                            Some(marmot_forensics::AttachmentUploadStage::Encrypt),
                            &err,
                            None,
                            stage_started,
                        );
                    }
                    return Err(err);
                }
                let bytes_control = Arc::new(crate::MediaFileTransferControl::default());
                let cancel_control = Arc::clone(&bytes_control);
                let cancel_token = cancel.clone();
                let cancel_guard = tokio::spawn(async move {
                    cancel_token.cancelled().await;
                    cancel_control.cancel();
                });
                let upload_outcome = crate::media::upload_encrypted_media_with_audit_and_control(
                    request,
                    self.source_epoch,
                    self.media_secret.as_ref(),
                    policy,
                    &self.transport,
                    audit,
                    Arc::clone(&bytes_control),
                )
                .await;
                cancel_guard.abort();
                let (result, mirrors) = match upload_outcome {
                    Ok(ok) => ok,
                    Err(_) if cancel.is_cancelled() => return Err(AppError::TransportClosed),
                    Err(err) => return Err(err),
                };
                let mirror_control = Arc::new(crate::MediaFileTransferControl::default());
                let mirror_cancel_control = Arc::clone(&mirror_control);
                let mirror_cancel_token = cancel.clone();
                let mirror_cancel_guard = tokio::spawn(async move {
                    mirror_cancel_token.cancelled().await;
                    mirror_cancel_control.cancel();
                });
                let settled = mirrors.settle(mirror_control, &tasks).await;
                mirror_cancel_guard.abort();
                uploads.set_mirror(match settled {
                    Ok(mirror) => mirror,
                    Err(_) if cancel.is_cancelled() => return Err(AppError::TransportClosed),
                    Err(err) => return Err(err),
                });
                result
            }
        };
        // Capture happened on the account worker with the exporter secret,
        // before HTTP. Never substitute the branch current at completion.
        for attachment in &mut result.attachments {
            attachment.reference.source_epoch_identity = Some(self.source_epoch_identity.clone());
        }
        // Binding is mandatory: an unbound upload would sit staged until it
        // expired. The message itself has not been sent yet.
        let tokens = uploads.tokens().to_vec();
        let descriptors = result.clone();
        let bind_started = std::time::Instant::now();
        let bind_res = tasks
            .spawn_blocking(move || {
                if cancel.is_cancelled() {
                    return Err(AppError::TransportClosed);
                }
                staging.bind(&tokens, &descriptors)
            })
            .await
            .map_err(|_| AppError::BlockingTask("media staging failed".into()));
        match bind_res {
            Ok(Ok(())) => Ok(result),
            Ok(Err(err)) | Err(err) => {
                if let Some(audit) = audit {
                    audit.record_upload_error(
                        None,
                        Some(marmot_forensics::AttachmentUploadStage::Verify),
                        &err,
                        result.attachments.first().map(|a| a.encrypted_size_bytes),
                        bind_started,
                    );
                }
                Err(err)
            }
        }
    }
}

/// Stages each host file in turn, within the aggregate wire bound. Blocking.
fn stage_file_sources(
    staging: &crate::media::outgoing::SendStaging,
    tokens: &mut Vec<Vec<u8>>,
    attachments: Vec<crate::MediaFileUploadAttachmentRequest>,
    version: EncryptedMediaVersion,
    control: Arc<crate::MediaFileTransferControl>,
) -> Result<Vec<crate::media::outgoing::StagedSource>, AppError> {
    use crate::media::file_transfer::{MAX_FILE_MEDIA_CIPHERTEXT_BYTES, MEDIA_AEAD_TAG_BYTES};
    let descriptors = attachments
        .iter()
        .map(|attachment| {
            crate::media::outgoing::OutgoingDescriptor::new(
                attachment.file_name.clone(),
                &attachment.media_type,
                attachment.dim.clone(),
                attachment.thumbhash.clone(),
                version,
            )
        })
        .collect::<Result<Vec<_>, AppError>>()?;
    let mut total = 0u64;
    let mut sources = Vec::with_capacity(attachments.len());
    for (attachment, descriptor) in attachments.into_iter().zip(descriptors) {
        control.check()?;
        let mut source = crate::media::outgoing::HostSource::open(
            std::path::Path::new(&attachment.source_path),
            attachment.expected_size,
            control.clone(),
        )?;
        let (plan, len) = source.plan_sanitization()?;
        total = total
            .checked_add(len + MEDIA_AEAD_TAG_BYTES)
            .filter(|total| *total <= MAX_FILE_MEDIA_CIPHERTEXT_BYTES)
            .ok_or_else(|| {
                AppError::InvalidEncryptedMedia("file attachments exceed transfer bound".into())
            })?;
        let (file, digest) = staging.stage(tokens, len, |media, target| {
            crate::media::outgoing::stage_host_source_with_plan(media, target, source, plan)
        })?;
        sources.push(descriptor.staged(file, len, digest));
    }
    Ok(sources)
}

pub(crate) struct EncryptedMediaUploadFinish {
    group_id: GroupId,
    source_epoch: u64,
    media_secret: SecretBytes,
    should_send: bool,
    caption: Option<String>,
    message_tags: Vec<Vec<String>>,
    /// File-backed uploads only: a cancellation observed before message
    /// admission prevents publication. Admission itself is not interruptible.
    control: Option<Arc<crate::MediaFileTransferControl>>,
    /// The request's own Blossom server, which a re-upload uses again.
    server: Option<String>,
    /// Re-uploads after an epoch change so far (mdk#2158).
    reuploads: u8,
    /// The server rules of the payload the host handed over, which a
    /// re-upload keeps so a server that took the first upload takes it too.
    rules: crate::media::UploadRules,
    /// Keeps this device from overtaking the upload with its own maintenance
    /// commits (mdk#4161).
    hold: upload_holds::UploadHold,
}

impl EncryptedMediaUploadFinish {
    pub(crate) fn group_id(&self) -> &GroupId {
        &self.group_id
    }
}

/// How many times an upload whose group moved to a new epoch while it was on
/// the network is encrypted and uploaded again before the stale epoch is
/// reported. Each is a full transfer, so a group that keeps committing faster
/// than an upload completes still gets an answer.
pub(crate) const MAX_EPOCH_REUPLOADS: u8 = 2;

/// Completed uploads encrypted again at a newer epoch (mdk#2158): the same
/// staged bodies with that epoch's media secret and fresh nonces, uploaded
/// again and rebound. Runs off the account worker.
pub(crate) struct StagedReupload {
    /// The group the bodies are encrypted for again: a `ReInit` successor
    /// when one replaced the upload's group (mdk#4194).
    group_id_hex: String,
    source_epoch: u64,
    source_epoch_identity: String,
    media_secret: SecretBytes,
    version: EncryptedMediaVersion,
    default_endpoints: Vec<AppBlobEndpoint>,
    mirror_trusted_endpoints: Vec<AppBlobEndpoint>,
    allowed_locator_kinds: Vec<String>,
    allow_loopback_http: bool,
    server: Option<String>,
    transport: BlossomHttpTransport,
    storage: storage_sqlite::SqliteAccountStorage,
    media: crate::AccountMediaStore,
    control: Option<Arc<crate::MediaFileTransferControl>>,
    /// The first upload's server rules, so a server that took it takes this.
    rules: crate::media::UploadRules,
    audit: crate::media::audit::MediaAuditSink,
}

impl StagedReupload {
    /// Upload `previous`'s staged bodies again and rebind `uploads` to the new
    /// descriptors. Any failure releases the uploads, and a host cancellation
    /// that lands before the end fails the re-upload. As in
    /// [`EncryptedMediaUploadHttp::run`], the transfer control is armed to
    /// cancel when the future is created.
    pub(crate) fn run(
        self,
        previous: MediaUploadResult,
        uploads: crate::media::outgoing::OutgoingUploads,
        tasks: crate::runtime::account_worker::WorkerTaskScope,
    ) -> impl std::future::Future<
        Output = Result<(MediaUploadResult, crate::media::outgoing::OutgoingUploads), AppError>,
    > + Send
    + 'static {
        let control = self
            .control
            .clone()
            .unwrap_or_else(|| Arc::new(crate::MediaFileTransferControl::default()));
        let cancel_on_drop = CancelTransferOnDrop(Some(control.clone()));
        self.run_armed(previous, uploads, tasks, control, cancel_on_drop)
    }

    /// [`Self::run`] once its cancel guard is armed.
    async fn run_armed(
        self,
        previous: MediaUploadResult,
        mut uploads: crate::media::outgoing::OutgoingUploads,
        tasks: crate::runtime::account_worker::WorkerTaskScope,
        control: Arc<crate::MediaFileTransferControl>,
        mut cancel_on_drop: CancelTransferOnDrop,
    ) -> Result<(MediaUploadResult, crate::media::outgoing::OutgoingUploads), AppError> {
        // The first ciphertext is not sent, so its copy is no use.
        uploads.set_mirror(None);
        let audit = crate::media::audit::AttachmentAuditRecorder::new(
            self.audit.clone(),
            self.group_id_hex.clone(),
        );
        let started = std::time::Instant::now();
        let result = self
            .upload(
                previous,
                &mut uploads,
                control.clone(),
                &tasks,
                audit.as_ref(),
            )
            .await
            .and_then(|result| {
                if let Err(error) = control.check() {
                    if let Some(audit) = audit.as_ref() {
                        audit.record_upload_error(
                            None,
                            Some(marmot_forensics::AttachmentUploadStage::Verify),
                            &error,
                            result.attachments.first().map(|a| a.encrypted_size_bytes),
                            started,
                        );
                    }
                    return Err(error);
                }
                Ok(result)
            });
        // Finished either way: only a drop mid-upload stops the transfer, so a
        // failed re-upload never reads as the host's requested cancellation.
        cancel_on_drop.0 = None;
        match result {
            Ok(result) => Ok((result, uploads)),
            Err(error) => {
                uploads.release().await;
                Err(error)
            }
        }
    }

    async fn upload(
        self,
        previous: MediaUploadResult,
        uploads: &mut crate::media::outgoing::OutgoingUploads,
        control: Arc<crate::MediaFileTransferControl>,
        tasks: &crate::runtime::account_worker::WorkerTaskScope,
        audit: Option<&crate::media::audit::AttachmentAuditRecorder>,
    ) -> Result<MediaUploadResult, AppError> {
        use crate::media::file_transfer::MEDIA_AEAD_TAG_BYTES;
        let stage_started = std::time::Instant::now();
        let payload_bytes = previous.attachments.first().map(|a| a.encrypted_size_bytes);
        let tokens = uploads.tokens().to_vec();
        if tokens.len() != previous.attachments.len() {
            let err = AppError::InvalidEncryptedMedia(
                "staged uploads do not match their descriptors".into(),
            );
            if let Some(audit) = audit {
                audit.record_upload_error(
                    None,
                    Some(marmot_forensics::AttachmentUploadStage::Encrypt),
                    &err,
                    payload_bytes,
                    stage_started,
                );
            }
            return Err(err);
        }
        let policy = MediaOperationPolicy {
            version: self.version,
            default_endpoints: &self.default_endpoints,
            mirror_trusted_endpoints: &self.mirror_trusted_endpoints,
            allowed_locator_kinds: &self.allowed_locator_kinds,
            allow_loopback_http: self.allow_loopback_http,
        };
        let targets = match crate::media::upload_targets(self.server.clone(), policy) {
            Ok(targets) => targets,
            Err(err) => {
                if let Some(audit) = audit {
                    audit.record_upload_error(
                        None,
                        Some(marmot_forensics::AttachmentUploadStage::Auth),
                        &err,
                        payload_bytes,
                        stage_started,
                    );
                }
                return Err(err);
            }
        };
        let (storage, version, staged_tokens, read_cancel) = (
            self.storage.clone(),
            self.version,
            tokens.clone(),
            tasks.token(),
        );
        let sources = match tasks
            .spawn_blocking(move || {
                if read_cancel.is_cancelled() {
                    return Err(AppError::TransportClosed);
                }
                staged_tokens
                    .iter()
                    .zip(previous.attachments)
                    .map(|(token, attachment)| {
                        let reference = attachment.reference;
                        let file = storage
                            .app_storage()
                            .attachment_upload_file(token)?
                            .ok_or_else(|| {
                                AppError::InvalidEncryptedMedia("staged upload body is gone".into())
                            })?;
                        let len = attachment
                            .encrypted_size_bytes
                            .checked_sub(MEDIA_AEAD_TAG_BYTES)
                            .ok_or_else(|| {
                                AppError::InvalidEncryptedMedia("invalid upload length".into())
                            })?;
                        let digest = crate::media::media_hash_from_reference(&reference)?;
                        Ok(crate::media::outgoing::OutgoingDescriptor::new(
                            reference.file_name,
                            &reference.media_type,
                            reference.dim,
                            reference.thumbhash,
                            version,
                        )?
                        .staged(file, len, digest))
                    })
                    .collect::<Result<Vec<_>, AppError>>()
            })
            .await
            .map_err(|_| AppError::BlockingTask("media staging failed".into()))
        {
            Ok(Ok(sources)) => sources,
            Ok(Err(err)) | Err(err) => {
                if let Some(audit) = audit {
                    audit.record_upload_error(
                        None,
                        Some(marmot_forensics::AttachmentUploadStage::Encrypt),
                        &err,
                        payload_bytes,
                        stage_started,
                    );
                }
                return Err(err);
            }
        };
        let cancel = tasks.token();
        let (mut result, mirrors) = {
            let upload_fut = crate::media::outgoing::upload_staged_with_audit(
                &self.media,
                sources,
                &targets,
                self.source_epoch,
                self.media_secret.as_ref(),
                policy,
                &self.transport,
                control.clone(),
                self.rules,
                tasks,
                audit,
            );
            tokio::pin!(upload_fut);
            tokio::select! {
                outcome = &mut upload_fut => outcome?,
                () = cancel.cancelled() => {
                    control.cancel();
                    upload_fut.await?
                }
            }
        };
        uploads.set_mirror(mirrors.settle(control.clone(), tasks).await?);
        control.begin(crate::MediaFileTransferPhase::Finishing, 0, 0);
        for attachment in &mut result.attachments {
            attachment.reference.source_epoch_identity = Some(self.source_epoch_identity.clone());
        }
        let (storage, group_id_hex, source_epoch, descriptors, rebind_cancel) = (
            self.storage.clone(),
            self.group_id_hex,
            self.source_epoch,
            result.clone(),
            tasks.token(),
        );
        let rebind_started = std::time::Instant::now();
        let rebind_res = tasks
            .spawn_blocking(move || {
                if rebind_cancel.is_cancelled() {
                    return Err(AppError::TransportClosed);
                }
                let slots = crate::media::outgoing::upload_slots(&descriptors)?;
                storage.app_storage().rebind_attachment_uploads(
                    &tokens,
                    &group_id_hex,
                    source_epoch,
                    &slots,
                )?;
                Ok::<_, AppError>(())
            })
            .await
            .map_err(|_| AppError::BlockingTask("media rebind failed".into()));
        match rebind_res {
            Ok(Ok(())) => Ok(result),
            Ok(Err(err)) | Err(err) => {
                if let Some(audit) = audit {
                    audit.record_upload_error(
                        None,
                        Some(marmot_forensics::AttachmentUploadStage::Verify),
                        &err,
                        result.attachments.first().map(|a| a.encrypted_size_bytes),
                        rebind_started,
                    );
                }
                Err(err)
            }
        }
    }
}

/// Preserve the primary upload/admission failure when orphan cleanup also fails.
/// Cleanup diagnostics contain no error text, identities or attachment data;
/// the bounded orphan sweep can retry cleanup after storage becomes available.
pub(crate) fn preserve_encrypted_media_upload_error(
    error: AppError,
    cleanup: Result<(), AppError>,
) -> AppError {
    if cleanup.is_err() {
        tracing::warn!(
            target: "marmot_app::media",
            method = "outgoing_attachment_cleanup",
            "failed upload staging cleanup deferred"
        );
    }
    error
}

/// Whether this device holds an epoch's media secret.
enum EpochMediaSecret {
    Available(SecretBytes),
    /// Retired or never held here; the error says which.
    Unavailable(AppError),
}

/// What opens a prepared download: the source epoch's media secret, or the
/// file's own key, imported with a sibling's history (mdk#2628 4.2a).
#[derive(Clone)]
pub(crate) enum MediaDownloadKey {
    EpochSecret(SecretBytes),
    File(zeroize::Zeroizing<[u8; 32]>),
}

impl MediaDownloadKey {
    fn as_key(&self) -> crate::media::MediaKey<'_> {
        match self {
            Self::EpochSecret(secret) => crate::media::MediaKey::EpochSecret(secret.as_ref()),
            Self::File(key) => crate::media::MediaKey::File(key),
        }
    }
}

pub(crate) struct EncryptedMediaDownloadHttp {
    reference: MediaAttachmentReference,
    key: MediaDownloadKey,
    trusted_blob_endpoints: Vec<AppBlobEndpoint>,
    default_blob_endpoints: Vec<AppBlobEndpoint>,
    allow_untrusted_locators: bool,
    allowed_locator_kinds: Vec<String>,
    transport: BlossomHttpTransport,
    audit_observation: Option<crate::media::audit::DownloadObservationHandle>,
}

pub(crate) enum AcquiredMediaBody {
    Memory(MediaDownloadResult),
    /// An authenticated ciphertext that publication decrypts into the store.
    File(crate::media::file_transfer::DownloadedFileBody),
    /// Completed without a body: identical content was already retained in
    /// the media store.
    Retained,
    /// The acquisition attempt was superseded (cancelled, removed, completed,
    /// or reclaimed by another owner) and needs no publication or audit row.
    Superseded,
}

impl EncryptedMediaDownloadHttp {
    #[cfg(all(test, feature = "test-policy-overrides"))]
    pub(crate) fn opens_with_imported_key(&self) -> bool {
        matches!(self.key, MediaDownloadKey::File(_))
    }

    pub(crate) fn audit_observation(
        &self,
    ) -> Option<crate::media::audit::DownloadObservationHandle> {
        self.audit_observation.clone()
    }

    pub(crate) async fn run_acquisition(
        self,
        resume: crate::media::attachment_resume::AttachmentResume,
    ) -> Result<AcquiredMediaBody, crate::media::AttachmentDownloadFailure> {
        let reference = self.reference.clone();
        let key = self.key.clone();
        let trusted_endpoints = self.trusted_blob_endpoints.clone();
        let endpoints = self.default_blob_endpoints.clone();
        let allow_untrusted = self.allow_untrusted_locators;
        let kinds = self.allowed_locator_kinds.clone();
        let transport = self.transport.clone();
        let audit_observation = self.audit_observation.clone();
        let directory = resume.directory.join("media-staging");
        let result = self.run_classified(resume.clone()).await;
        match result {
            Ok(result) => Ok(AcquiredMediaBody::Memory(result)),
            Err(crate::media::AttachmentDownloadFailure::FileRequired) => {
                crate::media::audit::replace_download_observation(
                    audit_observation.as_ref(),
                    Default::default(),
                );
                let control = Arc::new(crate::MediaFileTransferControl::default());
                struct CancelOnDrop(Arc<crate::MediaFileTransferControl>);
                impl Drop for CancelOnDrop {
                    fn drop(&mut self) {
                        self.0.cancel();
                    }
                }
                let _cancel = CancelOnDrop(control.clone());
                resume.phase(0).await?;
                let file = crate::media::file_transfer::download_file_with_observation(
                    reference,
                    key.as_key(),
                    &trusted_endpoints,
                    &endpoints,
                    allow_untrusted,
                    &kinds,
                    &transport,
                    directory,
                    crate::MAX_FILE_MEDIA_CIPHERTEXT_BYTES,
                    control,
                    Arc::new(resume.clone()),
                    audit_observation.as_ref(),
                )
                .await?;
                resume
                    .completed_file_body(file.plaintext_len, file.ciphertext.staged_bytes())
                    .await?;
                Ok(AcquiredMediaBody::File(file))
            }
            Err(error) => Err(error),
        }
    }
    pub(crate) async fn run_classified(
        self,
        resume: crate::media::attachment_resume::AttachmentResume,
    ) -> Result<MediaDownloadResult, crate::media::AttachmentDownloadFailure> {
        let resume = Arc::new(resume);
        let transport = self.transport.with_resume(resume.clone());
        let result = crate::media::download_encrypted_media_classified_with_policy_and_observation(
            self.reference,
            self.key.as_key(),
            &self.trusted_blob_endpoints,
            &self.default_blob_endpoints,
            self.allow_untrusted_locators,
            &self.allowed_locator_kinds,
            &transport,
            None,
            self.audit_observation.as_ref(),
        )
        .await;
        if matches!(
            result,
            Err(crate::media::AttachmentDownloadFailure::Stop(_)
                | crate::media::AttachmentDownloadFailure::MissingBlob(_))
        ) {
            let _ = resume.clear(None).await;
        }
        result
    }

    /// Run the prepared fetch and crypto work, preserving the downloader's
    /// typed retry/policy/terminal failure classification for forensic audit
    /// recording.
    pub(crate) async fn run_with_classification(
        self,
        telemetry: Option<PerformanceRecorder>,
    ) -> Result<MediaDownloadResult, crate::media::AttachmentDownloadFailure> {
        crate::media::download_encrypted_media_classified_with_policy_and_observation(
            self.reference,
            self.key.as_key(),
            &self.trusted_blob_endpoints,
            &self.default_blob_endpoints,
            self.allow_untrusted_locators,
            &self.allowed_locator_kinds,
            &self.transport,
            telemetry.as_ref(),
            self.audit_observation.as_ref(),
        )
        .await
    }

    /// Run the prepared fetch and crypto work, optionally recording only the
    /// reviewed aggregate phase histograms.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) async fn run(
        self,
        telemetry: Option<PerformanceRecorder>,
    ) -> Result<MediaDownloadResult, AppError> {
        self.run_with_classification(telemetry)
            .await
            .map_err(crate::media::AttachmentDownloadFailure::into_error)
    }
}

pub(crate) struct GroupImageDownloadHttp {
    image_hash_hex: String,
    image_key_hex: Zeroizing<String>,
    image_nonce_hex: String,
    media_type: String,
    server: String,
    transport: BlossomHttpTransport,
}

impl std::fmt::Debug for GroupImageDownloadHttp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupImageDownloadHttp")
            .field("image_hash_hex", &self.image_hash_hex)
            .field("image_key_hex", &"<redacted>")
            .field("image_nonce_hex", &self.image_nonce_hex)
            .field("media_type", &self.media_type)
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

impl zeroize::ZeroizeOnDrop for GroupImageDownloadHttp {}

pub(crate) struct PreparedGroupImageUploadHttp {
    encrypted_blob: Vec<u8>,
    image_hash_hex: String,
    upload_secret: Zeroizing<Vec<u8>>,
    server: String,
    allow_loopback_http: bool,
    transport: BlossomHttpTransport,
}

impl zeroize::ZeroizeOnDrop for PreparedGroupImageUploadHttp {}

impl PreparedGroupImageUploadHttp {
    pub(crate) async fn run(self) -> Result<(), AppError> {
        upload_prepared_group_image(
            self.encrypted_blob,
            &self.image_hash_hex,
            self.upload_secret,
            &self.server,
            self.allow_loopback_http,
            &self.transport,
        )
        .await
    }
}

pub(crate) enum PreparedGroupImageUploadStart {
    Complete(AppPreparedGroupImageUpload),
    Http(PreparedGroupImageUploadHttp),
}

pub(crate) enum InitialGroupImageSource {
    Inline(AppInitialGroupImage),
    Prepared {
        upload_id: String,
        component_data: Vec<u8>,
    },
}

impl GroupImageDownloadHttp {
    fn try_from_input(
        input: &mut AppGroupImageInput,
        resolve_server: impl FnOnce() -> Result<String, AppError>,
        transport: BlossomHttpTransport,
    ) -> Result<Self, AppError> {
        if !input.is_present() {
            return Err(AppError::InvalidEncryptedMedia(
                "group has no image set".into(),
            ));
        }
        // Resolve the server before taking fields out of `input` so a lookup
        // failure leaves the key material inside the zeroizing input holder.
        let server = resolve_server()?;
        Ok(Self {
            image_hash_hex: std::mem::take(&mut input.image_hash_hex),
            image_key_hex: Zeroizing::new(std::mem::take(&mut input.image_key_hex)),
            image_nonce_hex: std::mem::take(&mut input.image_nonce_hex),
            media_type: input.media_type.take().unwrap_or_default(),
            server,
            transport,
        })
    }

    pub(crate) async fn run(self) -> Result<Vec<u8>, AppError> {
        fetch_group_image_with_transport(
            &self.image_hash_hex,
            &self.image_key_hex,
            &self.image_nonce_hex,
            &self.media_type,
            &self.server,
            &self.transport,
        )
        .await
    }
}

fn prepared_group_image_status(
    status: &PreparedGroupImageUploadStatus,
) -> AppPreparedGroupImageUpload {
    AppPreparedGroupImageUpload {
        upload_id: status.upload_id.clone(),
        state: match status.state {
            PreparedGroupImageUploadState::Staged => AppPreparedGroupImageUploadState::Staged,
            PreparedGroupImageUploadState::Uploaded => AppPreparedGroupImageUploadState::Uploaded,
            PreparedGroupImageUploadState::Failed => AppPreparedGroupImageUploadState::Failed,
            PreparedGroupImageUploadState::Consumed => AppPreparedGroupImageUploadState::Consumed,
        },
        attempt_count: status.attempt_count,
        last_error_kind: status.last_error_kind.clone(),
        group_id_hex: status.group_id_hex.clone(),
    }
}

/// Optional inventory writes are separate from per-frame durability and ACKs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum InventoryWrite {
    Immediate,
    NativeTurn,
}

/// Outcome of one [`AppClient::refresh_group_routes`] pass, separating the
/// in-memory routing-table delta from durable-state mutation: only the latter
/// obligates a state save, only the former obligates a relay-subscription
/// refresh.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct GroupRouteRefresh {
    /// The in-memory routing table changed; relay subscriptions need a
    /// `sync_runtime_groups` refresh.
    pub(crate) routing_changed: bool,
    /// `prune_prior_nostr_routes` removed retired prior routes from persisted
    /// group state; a save is required for the retirement to stick.
    pub(crate) state_pruned: bool,
}

/// Where [`AppClient::cursor_seal_probe`] runs relative to a seal.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CursorSeal {
    Before,
    After,
}

#[cfg(test)]
pub(crate) type CursorSealProbe = Box<dyn FnMut(CursorSeal) + Send>;

/// Each of a group's routes with the relays the recovery runner carries on it.
pub(crate) type CarriedRoutes = Vec<(storage_sqlite::TransportReconciliationRoute, Vec<String>)>;

#[derive(Clone, Debug)]
pub(crate) struct PendingStitchedReInitDivider {
    pub(crate) predecessor_group_id_hex: String,
    pub(crate) successor_group_id_hex: String,
    pub(crate) old_group_epoch: u64,
    pub(crate) new_ciphersuite: u16,
    pub(crate) stitched_at: Option<i64>,
}

pub struct AppClient {
    /// Runs once right after the next projection checkpoint's save, before
    /// anything else reads storage.
    #[cfg(test)]
    pub(crate) test_after_checkpoint_save: Option<Box<dyn FnOnce() + Send + Sync>>,
    /// Pauses the next full native replay pass after its generation snapshot:
    /// signals the first sender, then waits for the second.
    #[cfg(test)]
    pub(crate) test_replay_sync_gate: Option<(
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
    )>,
    pub(crate) audit_v5_probe: Option<audit_v5_probe::WelcomeProbe>,
    pub(crate) peel_slot: std::sync::Arc<std::sync::Mutex<inbox_sealer::PeelSlot>>,
    /// This client's own clone of the account-device's audit recorder. App
    /// rows, rotation and the log's end go through it, not the runtime.
    pub(crate) audit: marmot_forensics::SharedRecorder,
    /// Fail the device-roster read that tells an unlink from a failed link.
    #[cfg(test)]
    pub(crate) test_fail_roster_read: bool,
    /// Fail the epoch-gap read, so a maintenance run returns before session
    /// maintenance.
    #[cfg(test)]
    pub(crate) test_fail_epoch_gap_read: bool,
    pub(crate) recovery_owner: Box<recovery::AccountRecoveryOwner>,
    /// Recovery's ledger side (mdk#2782): the runner's host state, the
    /// coverage recorder, epoch-gap evidence, and history notices and status.
    pub(crate) history_recovery: Box<history_recovery::HistoryRecovery>,
    pub(crate) conversation_captures: Vec<std::sync::Weak<crate::runtime::SendCapture>>,
    pub(crate) runtime_telemetry: Option<PerformanceRecorder>,
    pub(crate) send_telemetry: Option<PerformanceRecorder>,
    /// Publishes A, the account's read state (mdk#3273), on the account
    /// worker; `None` on a directly owned client.
    pub(crate) read_state: Option<Box<read_state::ReadStateSlot>>,
    pub(crate) app: MarmotApp,
    pub(crate) runtime: Box<AppRuntime>,
    /// This client's own clone of the engine's connection, for storage-only
    /// work the app schedules: the draft-commit observer and legacy message
    /// promotion. It shares the engine's close state.
    pub(crate) engine_storage: storage_sqlite::SqliteAccountStorage,
    pub(crate) maintenance_observation_generation: Option<crate::DiagnosticsPermit>,
    /// Changes only after a hand-off commits genuinely new received stock, or
    /// a refused sibling Add hands its KeyPackage back. Pass-local selectors
    /// observe native projection retries through it.
    pub(crate) received_private_key_package_generation: u64,
    /// A sibling-Add scan recorded an acceptance, or this device's user
    /// answered an invitation, and it has not been sent yet
    /// ([`Self::send_recorded_acceptances`]).
    pub(crate) acceptances_recorded: bool,
    /// An invitation decision was recorded here, or a sibling's won here,
    /// since the worker last sent and applied them: it does so on its next
    /// turn, not at the next maintenance pass (mdk#3566).
    pub(crate) invitation_decisions_changed: bool,
    /// A send of invitation answers was refused while the device group's
    /// epoch settled ([`Self::answers_await_epoch`]); the worker's next turn
    /// sends them again ([`Self::invitation_turn_owed`]), whatever ran in
    /// between.
    pub(crate) invitation_answers_await_epoch: bool,
    /// The last invitation pass left work it retries once the reason passes
    /// on its own: a chat's projection still saving, a chat not quiet or a
    /// failure. Work that waits for an event, such as a blocked inviter, is
    /// not counted.
    pub(crate) invitation_work_held: bool,
    /// Chats whose invitation a decision settled here outside a host
    /// command, which the worker announces as a host accept is (mdk#3566).
    pub(crate) invitations_settled: Vec<GroupId>,
    /// Device-group work may be owed with no time of its own: set at open,
    /// by every device-group event, and by a device-group pass that left
    /// work for a retry. Each maintenance run takes it before its passes
    /// (mdk#3265).
    pub(crate) device_group_work_changed: bool,
    /// Open-time automatic KeyPackage preparation was deferred because
    /// maintenance was paused; re-run `finish_client_open_network_maintenance`
    /// once maintenance resumes.
    pub(crate) open_network_maintenance_deferred: bool,
    /// This device's user changed small state (a read position, pin, mute
    /// or archive) since the last maintenance run, which records and sends
    /// it once the account is linked.
    pub(crate) small_state_edited: bool,
    /// The earliest second a device-group pass asked to look again at work
    /// it left, such as a chat held by an epoch gap until its hold ends.
    /// Each maintenance run takes it before its passes (mdk#3265).
    pub(crate) device_group_retry_at: Option<u64>,
    // Struct fields drop in declaration order. Keep the engine-owning runtime
    // and the engine connection before this guard so ownership is released
    // only after engine teardown.
    pub(crate) _session_guard: crate::AppAccountSessionGuard,
    pub(crate) adapter: MarmotRelayPlaneAccountAdapter,
    pub(crate) routing: AppTransportRouting,
    pub(crate) relay_plane: MarmotRelayPlane,
    pub(crate) transport_signer: Arc<dyn transport_nostr_peeler::MarmotNostrSigner>,
    pub(crate) blossom_http_transport: BlossomHttpTransport,
    /// The chats whose maintenance commits wait for an upload (mdk#4161).
    pub(crate) upload_holds: upload_holds::UploadHolds,
    /// Each chat's latest key rotation its user asked for, which waits for no
    /// upload. It may be one that was open already and kept its own trigger;
    /// only such a one waits for uploads again after a restart. Boxed to keep
    /// `AppClient` within its stack-headroom budget (mdk#3294).
    #[expect(
        clippy::box_collection,
        reason = "keep AppClient within its 4608-byte stack-headroom budget (mdk#3294)"
    )]
    pub(crate) requested_rotations: Box<HashMap<GroupId, MessageId>>,
    pub(crate) state: AccountState,
    /// O(1) membership index over `state.seen_events`, kept in lockstep by
    /// `remember_seen_event` (which removes pruned ring entries from it).
    /// Receipt decisions use `transport_receipts`; the index exposes no raw
    /// production membership lookup.
    /// The persisted `state.seen_events` ring remains accessible for checkpoint
    /// bookkeeping; reading it for receipt decisions would bypass synchronization.
    /// Derived state: rebuilt from the ordered ring at construction and never
    /// persisted. Before this index existed, every inbound delivery and every
    /// publish-report batch rebuilt a `HashSet` from the full 16k-entry ring.
    pub(crate) seen_events_index: receipts::SeenEventIndex,
    /// What this client's relay checks established, by `(canonical_url, probe_kind)`,
    /// mirrored with persisted observations in `app-cache.sqlite3`.
    pub(crate) inbox_relay_checks: std::collections::BTreeMap<
        (String, crate::relay_health::ProbeKind),
        crate::relay_health::RelayObservation,
    >,
    /// Number of ids at the tail of `state.seen_events` observed since the last
    /// successful account-projection checkpoint. The count saturates at the
    /// bounded ring length, so even a catch-up batch larger than the window
    /// persists only the final retained ids. It is cleared only after commit.
    pub(crate) pending_seen_event_count: usize,
    /// Exact group projections changed since the last successful checkpoint.
    /// Live saves replace only these groups; full snapshot replacement is
    /// reserved for import/rebuild paths outside the account worker.
    pub(crate) pending_group_projection_updates: HashSet<String>,
    /// Mirrored groups whose last component projection failed (a best-effort
    /// projection found it unavailable): their messages take the full
    /// projection until one succeeds, so the record heals (mdk#3805).
    pub(crate) stale_projection_groups: HashSet<GroupId>,
    /// Groups whose convergence pass hosts were last told is parked (mdk#2684).
    /// A park or an un-park against this set owes the host a group-state notice.
    pub(crate) announced_convergence_parks: HashSet<GroupId>,
    /// Groups owed that notice; the account worker publishes them each turn.
    pub(crate) pending_convergence_park_notices: HashSet<GroupId>,
    /// The linked devices may have changed since hosts last heard: a hidden
    /// device-group event, a change of trust, or an open, which cannot know
    /// what hosts last read. The worker's account-level and applied-summary
    /// seams drain it into one `LinkedDevicesChanged`.
    pub(crate) linked_devices_changed: bool,
    /// The connection's imported-history device labels need a successful
    /// refresh. Kept independently of the roster-change event's drain.
    pub(crate) device_labels_refresh_due: bool,
    /// The siblings the last maintenance pass judged inactive, by slot, so a
    /// pass that judges differently owes hosts a `LinkedDevicesChanged`.
    /// `None` until a pass has judged.
    pub(crate) inactive_siblings: Option<std::collections::BTreeSet<String>>,
    /// The siblings this client found `leaving`, by slot, and when it
    /// decides to remove each: after its own random delay (mdk#2628 D67).
    pub(crate) leaving_siblings: HashMap<cgka_traits::app_components::DeviceSlotId, u64>,
    /// Advisory claims and only the chats whose sibling membership needs a
    /// check (mdk#2628 3.5e). Transient: a restart checks known chats anew.
    pub(crate) sibling_chat_gaps: Box<sibling_chat_gaps::SiblingChatGaps>,
    pub(crate) backups: backups::Backups,
    pub(crate) backup_restore: Box<backup_restore::BackupRestore>,
    /// The last overdue-refresh answer a maintenance pass computed, and
    /// whether hosts owe a `KeyPackageRefreshOverdueChanged`. The flag starts
    /// set, since a fresh client cannot know what hosts last read.
    pub(crate) key_package_refresh_overdue: Option<bool>,
    pub(crate) key_package_refresh_overdue_changed: bool,
    /// When this device next checks its account's KeyPackages for new
    /// sign-ins (mdk#2628 3.2).
    pub(crate) sign_in_schedule: sign_ins::SignInSchedule,
    /// Sampled jitter `(group_id_hex, sent_at, jitter_secs)` added past the
    /// 1-hour floor for the current device heartbeat cycle.
    pub(crate) device_heartbeat_jitter: std::sync::Mutex<Option<(String, u64, u64)>>,
    /// The unrecognized sign-ins may have changed since hosts last heard: a
    /// check that found something new, an answer, a roster change, or an
    /// open. The same seams as `linked_devices_changed` drain it into one
    /// `UnrecognizedSignInsChanged`.
    pub(crate) unrecognized_sign_ins_changed: bool,
    /// The compromise warning may have changed since hosts last heard: a
    /// gather that added or dropped an unseen item, a dismissal, or an open.
    /// The same seams drain it into one `CompromiseWarningChanged`
    /// (mdk#2628 3.7a).
    pub(crate) compromise_warning_changed: bool,
    /// The peer post-quantum key alerts may have changed since hosts last
    /// heard: a scan or KeyPackage check that raised or dropped one, a
    /// confirmation or a dismissal. The same seams drain it into one
    /// `PeerPqKeyAlertsChanged` (mdk#4157).
    pub(crate) peer_pq_key_alerts_changed: bool,
    /// Consent-pending external ratchet-tree invites may have changed since
    /// hosts last heard: a Welcome arrived with external-only locators, was
    /// promoted, accepted, declined, or expired. Drained into one
    /// `PendingExternalTreeInvitesChanged` (mdk#4312).
    pub(crate) pending_external_tree_invites_changed: bool,
    /// Whether this client forgot the post-quantum keys of the scanned
    /// groups that ended before it opened (marmot#562).
    pub(crate) ended_pq_key_groups_swept: bool,
    /// The roster changed, or this device rejected a sign-in, since the
    /// warning last gathered; set at open. The next seam or host read
    /// gathers.
    pub(crate) compromise_warning_gather_due: bool,
    /// Linking a new device may have changed as hosts would read it, or the
    /// client just opened, ending any link in progress. The same seams drain
    /// it into one `DeviceLinkChanged`.
    pub(crate) device_link_changed: bool,
    /// The incoming link activity hosts read with `device_link_activity`
    /// changed, or the client just opened. Drained into one
    /// `DeviceLinkActivityChanged`, before a pairing drive waits on its
    /// outbox when that drive can publish early.
    pub(crate) device_link_activity_changed: bool,
    pub(crate) link_chat_progress: Box<link_chat_progress::LinkChatProgressState>,
    /// Earliest Unix second this device may attempt its next linked-device
    /// chat Add while more chats remain owed, spreading onboarding Adds over
    /// time instead of bursting them on one pass.
    pub(crate) link_chat_add_due_at: Option<u64>,
    /// How long each chat whose last Add of a sibling failed waits for the
    /// next one, so it neither takes the one Add a pass makes from other
    /// chats nor uses up the sibling's private KeyPackages.
    pub(crate) sibling_add_retries: sibling_add_retries::SiblingAddRetries,
    /// Kind `478` repeats owed to devices this device linked, and a hold on
    /// its private KeyPackages while it waits for its linker's seed
    /// (mdk#4174).
    pub(crate) account_pq_seed: Box<account_pq_seed::AccountPqSeedState>,
    /// The client just opened, so the device-group seams announce
    /// `ChatHistoryImportsChanged` once whatever the answer (mdk#2628 4.2d).
    pub(crate) chat_history_imports_changed: bool,
    /// Storage's count of changes chat history imports read, and a hash of
    /// the held chats, when the answer was last read; none before the first
    /// read on this client.
    pub(crate) history_imports_inputs: Option<(u64, u64)>,
    /// The chat history imports last announced.
    pub(crate) listed_history_imports: Vec<history_imports::ChatHistoryImport>,
    /// The device group removed this device after its link was made, and the
    /// account is marked unlinked (mdk#2628 D67). The account worker stops at
    /// its next turn and asks the runtime to deactivate the account.
    pub(crate) device_unlinked: bool,
    /// Account-queue placement counts at this client's previous
    /// `transport_cursor_advanced` row (or its open), so each row reports
    /// what changed since.
    pub(crate) cursor_audit_placements: transport_nostr::AccountDeliveryPlacementCounts,
    /// Group-system timeline rows synthesized during the most recent publish
    /// path. The runtime account worker drains this after each command and
    /// broadcasts `ProjectionUpdated` so live timeline subscriptions refresh.
    pub(crate) pending_projection_updates: Vec<crate::AppProjectionUpdate>,
    /// Unflushed projection updates from `stitch_reinit_continuity_and_sync`,
    /// retained across errors so a partial post-stitch failure never loses
    /// predecessor removal or successor refresh updates on retry.
    pub(crate) pending_stitch_projection_updates: Vec<crate::AppProjectionUpdate>,
    /// Predecessor/intermediate hops whose push retirement remains to be run
    /// after `stitch_all_pending_reinit_continuity` committed in SQLite.
    pub(crate) pending_stitch_retire_hops: Vec<String>,
    /// Stitched continuity edges whose `group_reinitialized` system divider
    /// still needs to be projected after `stitch_all_pending_reinit_continuity`
    /// committed in SQLite.
    pub(crate) pending_stitch_reinit_system_rows: Vec<PendingStitchedReInitDivider>,
    /// Head hops whose push share / chat-list refresh remains to be run after
    /// `stitch_all_pending_reinit_continuity` committed in SQLite.
    pub(crate) pending_stitch_head_syncs: Vec<String>,
    /// Bumped whenever `stitch_reinit_continuity_and_sync` stitches a continuity
    /// edge (or wipes a chain) so `ReadStatePublisher` republishes legacy head mappings.
    pub(crate) reinit_lineage_revision: u64,
    /// Sync summary for group events the engine applied as a side effect of an
    /// outbound send: a send that lands while inbound convergence input is
    /// retained folds those commits before publishing, so its effects can carry
    /// peer `GroupStateChanged` / `EpochChanged` events. The runtime account
    /// worker drains this after each command and broadcasts it like an inbound
    /// sync summary so live chat-list/group-state subscriptions observe the
    /// applied commits.
    pub(crate) pending_applied_sync_summary: crate::SyncSummary,
    /// Committed batches retained until every app projection write succeeds.
    pub(super) pending_applied_effects: std::collections::VecDeque<sync::PendingAppliedEffects>,
    /// Groups awaiting a deferred settled deleted `app_events` scrub once no
    /// retained batch holds unprojected events for them (SC-083).
    pub(super) pending_settled_scrub_groups: Vec<GroupId>,
    /// Groups awaiting a post-commit plaintext retention prune (which toggles
    /// `PRAGMA secure_delete = ON` and checkpoints the WAL outside any
    /// enclosing SQLite transaction). Failed prunes remain queued for retry.
    pub(super) pending_retention_prune_groups: Vec<GroupId>,
    /// Set when `save_state` runs inside an enclosing `with_app_storage_tx`
    /// with dirty group updates so `stitch_reinit_continuity_after_commit()`
    /// runs after the outer SQLite transaction releases its lock (preserving
    /// `prune_commit` → SQLite lock order).
    pub(super) pending_reinit_stitch_after_commit: bool,
    /// Consecutive failures of the head retained batch. The worker stops
    /// reading deliveries while any batch is retained, so this is how long
    /// the account's receives have been held.
    pub(super) retained_projection_failures: u32,
    /// Publication wake ownership through source finalization and durable fanout cleanup.
    pub(super) pending_resumed_message_notifications:
        HashMap<(GroupId, String), sync::PendingMessageNotification>,
    /// Hydrated groups whose full canonical push cleanup needs a bounded retry.
    pub(super) pending_push_leaf_reconciliations: std::collections::HashSet<GroupId>,
    /// Hydrated groups whose `marmot-push-v2` canonical push cleanup needs a bounded retry.
    pub(super) pending_push_v2_leaf_reconciliations: std::collections::HashSet<GroupId>,
    /// Set when an observed member add queued a push-token share, or an
    /// accepted invitation released one, so the account worker arms its push
    /// retry timer.
    pub(super) push_registration_share_queued: bool,
    /// Groups grown by an own command whose push-token share failed to queue;
    /// the account worker retries them.
    pub(super) pending_member_add_push_shares: std::collections::HashSet<GroupId>,
    /// Groups where a merged Commit by this account added a member, with the
    /// epoch that Commit started from, whose owed push snapshot failed to
    /// record; the account worker retries them.
    pub(super) pending_own_add_push_snapshots: HashMap<GroupId, u64>,
    /// How long this device's push join windows last, and how often it
    /// announces in a group it sends to.
    pub(super) push_announce_timing: push::PushAnnounceTiming,
    /// The time during which this device could fetch, as this client has
    /// seen it; only that time counts toward a push join window.
    pub(super) push_fetch_clock: Box<push::PushFetchClock>,
    /// Tells a push pass that a durable send waits for the account worker,
    /// which sets it; `None` on a directly owned client.
    pub(crate) waiting_send: Option<push::WaitingSend>,
    /// Groups where the runtime accepted a push announce into the outbox
    /// without publishing it. This client sends no other there until the
    /// outbox publishes or drops it, or a Welcome opens a new window.
    pub(super) accepted_push_announces: HashMap<GroupId, push::AcceptedPushAnnounce>,
    /// Announces and requests this device has yet to decide or answer with a
    /// repair reply, and when it last replied to each announcer's leaf.
    pub(super) push_repairs: Box<push::PushRepairs>,
    /// Sampled random draw per `(group_id, joining_since_ms)` for push
    /// join-window jitter, ensuring small and large groups alike spread
    /// post-join kind:447 announces past the base window.
    pub(super) push_join_window_jitter: std::sync::Mutex<HashMap<(GroupId, i64), u64>>,
    /// Sampled jittered send deadline (Unix ms) per `(group_id_hex, after_epoch)`
    /// for owed inviter push snapshots once their adding Commit merges.
    pub(super) push_snapshot_due_at_ms: std::sync::Mutex<HashMap<(String, u64), i64>>,
    /// App-visible outputs ingested during a sync whose account-projection
    /// checkpoint failed. A retained client keeps the matching projected state
    /// and outbox acknowledgements, then returns this summary after its next
    /// successful checkpoint. A reopened client recovers the same outputs from
    /// the durable engine outbox instead.
    pub(crate) pending_failed_sync_summary: crate::SyncSummary,
    /// Output about a chat whose record had changes no save had committed
    /// when the worker went to announce it, one entry per announcement, in
    /// order. Only announcing touches it, so a cancelled receive or sync
    /// cannot lose it (mdk#3359).
    pub(crate) unannounced_summaries: Vec<crate::SyncSummary>,
    /// Native output the running drain has already saved. The drain returns it
    /// at its end, or hands it over when its time limit cuts it off
    /// ([`AppClient::sync_automatically_within`]), so none is left between drains.
    pub(super) pending_native_sync_summary: crate::SyncSummary,
    /// The rest of the running drain's output, parked here while the drain
    /// waits for native replay. It is handed over in the same way.
    pub(super) pending_ordinary_sync_summary: crate::SyncSummary,
    pub(super) native_sync_deliveries: u64,
    /// Fences native live-tail cursor promotion while an ordinary bounded drain
    /// slice is yielded with an unsettled `state.last_transport_timestamp`
    /// candidate (mdk#2356). Cleared only when a non-yielded ordinary
    /// checkpoint persists.
    pub(super) ordinary_drain_yielded_cursor_fence: bool,
    pub(crate) pending_convergence_groups: HashSet<GroupId>,
    /// Groups whose epoch-gap hold the user explicitly accepted, with the
    /// local epoch they accepted it at (mdk#2258). An acknowledgement admits
    /// one group change attempt at that epoch only. Process-local: a rebuilt
    /// client asks again.
    pub(crate) stale_commit_acknowledgements: HashMap<GroupId, cgka_traits::EpochId>,
    /// Groups whose undelivered commits the user explicitly accepted, with the
    /// commits owed or refused when they did (mdk#2255, mdk#2333). An
    /// acknowledgement admits one group change attempt while only those
    /// commits gate. Process-local; the refusals it dismissed stay dismissed.
    pub(crate) undelivered_commit_acknowledgements:
        HashMap<GroupId, HashSet<cgka_traits::MessageId>>,
    /// [`COMMIT_DELIVERY_GATE_GRACE_SECS`]; tests shorten it.
    pub(crate) commit_delivery_gate_grace_secs: u64,
    /// Batch-start local-deletion frontiers crossed by authenticated fresh
    /// activity. They remain pending until the crossing projection and marker
    /// clears commit in the same account-state transaction.
    pub(crate) pending_local_group_deletion_frontier_clears: HashMap<String, u64>,
    /// Authenticated application deliveries observed by this client but not yet
    /// acknowledged on the durable engine-to-app outbox. The acknowledgement is
    /// committed with the account projection and any frontier clear.
    pub(crate) pending_application_event_acks: HashSet<MessageId>,
    /// One-shot test-policy fault at the projection/fanout cleanup boundary.
    /// Kept on the client rather than re-reading config so the first failure
    /// leaves the autonomous retry free to succeed.
    pub(crate) fail_next_published_app_message_acknowledgement: bool,
    /// A live ingest changed the in-memory transport routing table after its
    /// durable projection was committed. The account worker publishes the
    /// resulting app summary before it asks the relay plane to rebuild its
    /// ordinary group subscriptions; failures remain armed here for bounded
    /// background retry instead of turning the already-applied ingest into an
    /// apparent receive failure.
    pub(crate) pending_runtime_group_subscription_refresh: bool,
    /// A live receive failed while this client held output or writes its
    /// state checkpoint had not saved ([`Self::arm_failed_receive_projection_retry`]).
    /// Kept apart from the subscription-refresh flag, which a route sync
    /// clears: only the retry's state save ends it.
    pub(crate) pending_failed_receive_projection: bool,
    /// One-shot failure of the recovery runner's ownership preparation.
    #[cfg(test)]
    pub(crate) fail_next_runner_preparation: bool,
    /// The transport cursor every save persists. `state` holds the ingested
    /// maximum; this moves only through a seal under the router's placement
    /// lock: at a drain checkpoint or settled loss, or with a live ingest's
    /// own save once every subscription finished replaying stored history
    /// and the account has a settled cursor floor.
    /// The seal never passes a delivery that is queued, or taken and not yet
    /// durably ingested, when a restart would then no longer fetch it, and
    /// the router spills an arrival that falls below the floor it raised:
    /// during the commit's save, and after a live one.
    pub(crate) checkpointed_transport_timestamp: Option<u64>,
    /// The transport cursor this client last saved, or the one it opened
    /// with. A checkpoint with nothing else pending and this cursor unchanged
    /// has nothing to persist and is skipped (mdk#2923).
    pub(crate) saved_transport_timestamp: Option<u64>,
    /// The durable foreign app-table write epoch (`app_chat_list_write_epoch`
    /// minus this connection's own bumps) at the last checkpoint, saved or
    /// skipped. Moves on app-projection / chat-list writes by any other
    /// connection or external process while ignoring both this connection's
    /// own writes and protocol-only engine commits (mdk#2923, mdk#4517).
    pub(crate) observed_commit_version: Option<u64>,
    /// The opened database (its [`storage_sqlite::SqliteAppStorage::connection_serial`])
    /// whose content-report backfill this client saw complete. Nothing
    /// reopens it, so maintenance stops asking (mdk#2923 §4).
    pub(crate) content_report_backfill_done: Option<u64>,
    /// Runs at every transport-cursor seal, before and after, so a test can
    /// land a delivery on either side of the decision.
    #[cfg(test)]
    pub(crate) cursor_seal_probe: std::sync::Mutex<Option<CursorSealProbe>>,
    /// Fail the next ingest of this event before the engine sees it, as a
    /// storage or engine error would.
    #[cfg(test)]
    pub(crate) fail_ingest_of: Option<cgka_traits::MessageId>,
    /// Durable account-wide marker set when the bounded relay-plane queue
    /// omits a delivery. While true, the comparison job must settle that loss
    /// before the cursor is trusted.
    pub(crate) delivery_overflow_recovery_pending: bool,
    pub(crate) delivery_overflow_recovery_marker_token: Option<u64>,
    /// Durable overflow rows awaiting admission through the live ingest path.
    pub(crate) delivery_spill: delivery_spill::DeliverySpillReader,
    /// Unit-test fault injection for the account-open replay path. This keeps
    /// the live protocol group intact while exercising a missing best-effort
    /// app projection.
    #[cfg(test)]
    pub(crate) force_event_group_projection_unavailable: bool,
    /// Unit-test fault injection that reads a quarantined group's components
    /// strictly, standing in for a path that misses `skips_quarantined_group_reads`.
    #[cfg(test)]
    pub(crate) strict_quarantined_group_reads: bool,
    /// Unit-test fault injection that fails every drained-batch checkpoint.
    #[cfg(test)]
    pub(crate) fail_drained_effect_checkpoints: bool,
    /// Push gossip events this client sent and the runtime accepted, in order.
    #[cfg(test)]
    pub(crate) test_sent_push_gossip: Vec<(GroupId, MarmotInnerEvent)>,
    /// Whether this device can fetch, for tests whose scripted relay sends no
    /// EOSE. `None` reads the relays.
    #[cfg(test)]
    pub(crate) test_push_device_can_fetch: Option<bool>,
    /// The time the push fetch clock reads, for tests that step it instead
    /// of waiting real time. `None` reads the wall clock.
    #[cfg(test)]
    pub(crate) test_push_now_ms: Option<i64>,
    /// Tests fail every write of an owed push announce.
    #[cfg(test)]
    pub(crate) test_fail_push_announce_owed_write: bool,
    /// Welcomes a publish could not deliver, from any path. The runtime
    /// account worker drains this with the projection updates and broadcasts
    /// a `WelcomeDeliveryPending` event so callers learn delivery is still
    /// owed without polling; it does not prove non-delivery (mdk#352).
    pub(crate) pending_welcome_delivery_events: Vec<PendingWelcomeDelivery>,
    /// Welcomes already announced as pending by this process, so a Welcome
    /// that keeps failing on each maintenance pass is announced once.
    pub(crate) announced_welcome_failures: HashSet<MessageId>,
    /// The invite delivery answer last announced for each group and invited
    /// account this process announced one for (mdk#1706), so an answer is
    /// announced only when it differs.
    pub(crate) announced_invite_deliveries:
        HashMap<(GroupId, cgka_traits::MemberId), crate::InviteDelivery>,
    /// The 461s this process sent to carry sibling Welcomes, until each
    /// settles. A carrier the engine holds that is not here was in flight
    /// when the app last stopped, so its Welcome is owed again.
    pub(crate) sibling_welcome_carriers: HashSet<Vec<u8>>,
    /// Per-Welcome `(attempts, retry_at_secs)` backoff when a `kind:461`
    /// publish returns `Ok(false)` (all relays refused), preventing a 15 s
    /// resend loop for up to 30 days (mdk#5231).
    pub(crate) sibling_welcome_retry_at: HashMap<cgka_traits::MessageId, (u32, u64)>,
    /// Cached `(cgka_message_write_generation, PRAGMA data_version)` observed
    /// when zero `OutboundSiblingWelcome` rows exist in `MessageState::Sent`,
    /// keeping `device_group_due()` O(1) and strictly read-only when idle.
    pub(crate) sibling_welcomes_empty_token: std::sync::Mutex<Option<(u64, i64)>>,
    pub(crate) sibling_welcome_retirement_cursor: Option<Vec<u8>>,
    /// The `kind 479` device-group events this process sent to carry sibling
    /// recovery Welcomes, until each settles.
    pub(crate) sibling_recovery_welcome_carriers: HashSet<Vec<u8>>,
    /// Queued outbound `kind 479` `ProbeResponse` messages prepared during
    /// synchronous event observation and flushed by `drive_sibling_recovery`.
    pub(crate) pending_sibling_recovery_offers: Vec<sibling_recovery::PendingSiblingRecoveryOffer>,
    /// Durable failure level from the last successful maintenance summary read.
    pub(crate) maintenance_failed_backlog: u32,
    /// Superseded own commits awaiting a `GroupChangeSuperseded` runtime event
    /// (mdk#1734). Deduplicated by commit id across effect batches.
    pub(crate) pending_superseded_change_events: Vec<cgka_traits::engine::SupersededIntentReport>,
    /// Canonical create/invite work whose Welcome fanout has not run yet.
    /// The managed account worker replies first, then drives this delivery.
    pub(crate) unpublished_welcome_delivery: Option<Box<UnpublishedWelcomeDelivery>>,
    pub(crate) detached_welcome_waves: bool,
    /// Detached `kind 446` trigger retries and opportunistic server
    /// `kind 10050` lookups buffered for the managed account worker (#4668).
    pub(crate) push_triggers: Box<push::PushTriggerState>,
    pub(crate) invite_plan_wake_due: bool,
    /// Welcome waves started beside the writer that the account worker has
    /// not taken yet (`welcome_waves`).
    pub(crate) started_welcome_waves: Vec<welcome_waves::StartedWelcomeWave>,
    /// L3 shutdown hold acquired before a command replies whenever the command
    /// prepared detached secondary outbound-fanout tails, released once
    /// `FanoutTailRuns::adopt` spawns them with their own holds.
    pub(crate) pending_fanout_tail_hold: std::sync::Mutex<Option<welcome_waves::WelcomeWaveHold>>,
    /// One-shot storage-read failure after durable release consumption.
    #[cfg(test)]
    pub(crate) fail_next_released_backfill_reload: bool,
    /// One-shot durable-clear failure inside the terminal-group recovery
    /// retirement, for the retry path its callers depend on.
    #[cfg(test)]
    pub(crate) fail_next_terminal_recovery_retire: bool,
    /// One-shot failure of an explicit convergence retry's advance, after the
    /// retry re-armed the pass and before any attempt could park it again.
    #[cfg(test)]
    pub(crate) fail_next_convergence_retry_advance: bool,
    /// One-shot failure of pre-commit `FoundingCreate` invite plan persistence.
    #[cfg(test)]
    pub(crate) fail_next_founding_invite_plan_persist: bool,
    /// One-shot failure of pre-commit external founding sibling stock claim.
    #[cfg(test)]
    pub(crate) fail_next_founding_sibling_claim: bool,
    /// One-shot transient storage lookup failure inside
    /// `settle_sibling_welcome_carriers`, before clearing stored carriers.
    #[cfg(test)]
    pub(crate) fail_next_sibling_welcome_carrier_lookup: bool,
    /// One-shot pre-batch failure hook triggered when `outcome.confirmed_batches`
    /// equals the target count, for testing pre-batch error handling inside
    /// durable batched invite plans.
    #[cfg(test)]
    pub(crate) test_fail_invite_plan_pre_batch_at_confirmed: Option<usize>,
    /// Repeating non-typed stage failure hook keyed by lowercase account hex
    /// for testing bounded transient retries in durable invite plans.
    #[cfg(test)]
    pub(crate) test_fail_invite_plan_stage_for_account_hex: Option<String>,
    /// The full recovery seam ran, from any path, since the account worker
    /// last looked, and whether it left work; the worker's schedule re-arms
    /// from it (mdk#2923). The seam answers from the reads it already made.
    pub(crate) recovery_seam_owed: Option<bool>,
    /// Post-join collection advanced, from any path, since the account
    /// worker last looked (mdk#2923).
    pub(crate) post_join_advanced: bool,
    /// A Welcome join committed without running an inline post-join advance
    /// (for example via `applied_summary` or before a post-commit failure), so
    /// the account worker must wake `Job::PostJoin` on its next turn
    /// (mdk#2923, mdk#3265).
    pub(crate) post_join_wake_owed: bool,
    /// Something that can make the KeyPackage catch-up due without time
    /// passing changed since the worker last looked: a maintenance pass (a
    /// capability or device-tag change), a sign-in check that found the
    /// slot superseded or emptied, or the slot's withdrawal (mdk#2923).
    pub(crate) key_package_lifecycle_changed: bool,
    /// Set on device-group roster/announcement updates and coalesced once per
    /// worker turn in `adopt_schedule_signals` so event bursts do not reload
    /// OpenMLS state per projected event or bypass 15 s retry pacing (mdk#3265).
    pub(crate) device_roster_changed_for_key_package: bool,
    /// Last `key_package_catch_up_state()` observed by the worker's
    /// `Job::KeyPackageCatchUp` arming pass, so coalesced roster-change
    /// notifications only re-wake catch-up when the schedule state actually
    /// changes (mdk#3265).
    pub(crate) last_key_package_catch_up_state: Option<marmot_session::KeyPackageCatchUpPlan>,
    /// A client path that bypassed the worker's write-command dirty flag
    /// (for example retained-projection retry, seeded device-group hydration,
    /// announcement-group synchronization, or deferred epoch-gap handoff
    /// settlement) changed an input that `maintenance_due` reads
    /// (mdk#3265, mdk#5328).
    pub(crate) maintenance_due_dirty_from_client: bool,
    /// A history delivery was owed or parked since the worker last looked
    /// (mdk#2923).
    pub(crate) history_dispatch_changed: std::sync::atomic::AtomicBool,
    /// An external ratchet-tree delivery was held or changed since the worker
    /// last looked (`marmot-protocol/mdk#3516` PR 3).
    pub(crate) ratchet_tree_fetch_changed: std::sync::atomic::AtomicBool,
    pub(crate) ratchet_tree_receive: Box<ratchet_tree_receive::RatchetTreeReceiveState>,
    /// An outbound ratchet-tree custody blob or deadline changed (`#3516` PR 5).
    pub(crate) ratchet_tree_custody_changed: Arc<std::sync::atomic::AtomicBool>,
    pub(crate) ratchet_tree_custody_in_flight: HashSet<[u8; 32]>,
    /// Failed locators (plus the unix timestamp recorded) from the most recent
    /// `VerifyAndRepair` attempt on a blob during its bounded quick-retry
    /// burst, so quick retries only re-probe failing servers while stale
    /// entries after a long suspend fall back to full verification (`mdk#4432`).
    pub(crate) ratchet_tree_repair_failed_locators: HashMap<
        [u8; 32],
        (
            u64,
            Vec<cgka_traits::ratchet_tree_reference::RatchetTreeLocator>,
        ),
    >,
    /// Per-group (in-memory) epoch at which the warm pass last confirmed the
    /// authoritative encrypted-media component is NOT required. A group's
    /// signed component can only change with a commit, and a commit always
    /// advances the epoch, so an unchanged epoch means the negative answer is
    /// still authoritative — the per-sync warm pass skips the expensive
    /// `MlsGroup::load` re-check for those groups (mdk#1380). Derived state
    /// only: never persisted, rebuilt by the first pass after open, and
    /// entries are recorded only on successful lookups so transient failures
    /// keep re-checking on the next pass.
    pub(crate) encrypted_media_not_required_epochs: HashMap<String, u64>,
    /// What each group's engine record said while the group is unchanged, so
    /// one group's message reads no other group's record (mdk#4833).
    pub(crate) group_facts: group_facts::GroupFactsCache,
    /// Count of checkpoint route recomputations actually executed (mdk#1380
    /// harness observability: an idle catch-up pass must skip the second
    /// per-sync `refresh_group_routes` because no delivery or drained effect
    /// could have changed routing since the sync-start pass).
    pub(crate) checkpoint_route_refresh_recomputes: u64,
    /// Linking a new device of this account (mdk#2628 item 3.3b). In memory
    /// only: a restart ends every pairing session. Boxed: the client is held
    /// by value in deep async call chains, whose debug-build frames copy it,
    /// and linking is rarely in progress.
    pub(crate) device_pairing: Box<device_pairing::DevicePairing>,
    /// Observed non-primary ciphersuites per KeyPackage slot id hex from relay
    /// sign-in reads, for derived secondary-slot withdrawal across removal.
    pub(crate) observed_account_slot_ciphersuites:
        std::collections::BTreeMap<String, std::collections::BTreeSet<u16>>,
}

/// Whether the Welcomes a create or invite stashed reached the relays. One
/// that did not stays an engine obligation, recorded as a pending Welcome
/// delivery, that the startup retry and `redeliver_welcome` publish again.
#[must_use = "a Welcome may not have reached the relays"]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WelcomeDelivery {
    /// Nothing waited, or every Welcome reached the relays.
    Delivered,
    /// The publish failed, or a Welcome did not reach the relays.
    Undelivered,
}

impl WelcomeDelivery {
    fn of(published: bool, effects: &marmot_session::AccountDeviceEffects) -> Self {
        if published && effects.welcome_failures.is_empty() {
            Self::Delivered
        } else {
            Self::Undelivered
        }
    }
}

/// Cross the point-of-no-return for a current-profile group mutation without
/// allowing repairable follow-up work to turn a canonical change into an
/// apparent failure. Returning `Err` after that boundary encourages a caller
/// to retry an already-applied create or invite. The engine's retained outbound
/// Welcome index and account-open reconciliation repair any missed projection
/// work.
fn recover_post_canonical_result<T: Default>(
    method: &'static str,
    result: Result<T, AppError>,
) -> T {
    match result {
        Ok(value) => value,
        Err(error) => {
            tracing::warn!(
                target: "marmot_app::client",
                method = method,
                error_kind = error.privacy_safe_kind(),
                "canonical group mutation outpaced repairable follow-up work"
            );
            T::default()
        }
    }
}

struct ObservedHumanActionAudit {
    action: &'static str,
    fields: Vec<&'static str>,
    component_ids: Vec<u16>,
    target_count: Option<u64>,
    message_ids: Vec<String>,
    from_epoch: Option<u64>,
    to_epoch: Option<u64>,
}

impl ObservedHumanActionAudit {
    fn source(
        action: &'static str,
        fields: Vec<&'static str>,
        component_ids: Vec<u16>,
        source_message_id_hex: &str,
    ) -> Self {
        Self {
            action,
            fields,
            component_ids,
            target_count: None,
            message_ids: vec![source_message_id_hex.to_string()],
            from_epoch: None,
            to_epoch: None,
        }
    }

    fn messages(
        action: &'static str,
        fields: Vec<&'static str>,
        component_ids: Vec<u16>,
        message_ids: Vec<String>,
    ) -> Self {
        Self {
            action,
            fields,
            component_ids,
            target_count: None,
            message_ids,
            from_epoch: None,
            to_epoch: None,
        }
    }

    fn with_target_count(mut self, target_count: u64) -> Self {
        self.target_count = Some(target_count);
        self
    }

    fn with_epoch_range(mut self, from_epoch: Option<u64>, to_epoch: Option<u64>) -> Self {
        self.from_epoch = from_epoch;
        self.to_epoch = to_epoch;
        self
    }
}

/// Whether the engine record marks this device terminal in the group (removed
/// or disbanded), so no route for it may stay installed.
///
/// Only readable after hydration: at a deferred open (mdk#1161) every engine
/// record answers `GroupNotHydrated`, which is why `routing_for` filters on the
/// app-owned disband tombstone instead. Takes the runtime rather than the whole
/// client so callers can hold a mutable borrow of the projection alongside it.
pub(crate) fn group_is_terminal(runtime: &AppRuntime, group_id: &GroupId) -> bool {
    runtime
        .group_record(group_id)
        .is_ok_and(|group| group.is_terminal())
}

/// A hydration-quarantined group has no live MLS state, so its routing and
/// display components cannot be read until it rehydrates (mdk#2318).
pub(crate) fn group_is_quarantined(runtime: &AppRuntime, group_id: &GroupId) -> bool {
    runtime.quarantined_group_count() > 0
        && runtime
            .quarantined_groups()
            .iter()
            .any(|(quarantined, _)| quarantined == group_id)
}

/// Translate the engine's refusal of an epoch-pinned application message
/// into the media-boundary error the caller expects. Only media sends pin an
/// epoch, so the engine variants never reach a host for any other intent.
fn pinned_media_send_error(
    expected_epoch: Option<cgka_traits::EpochPin>,
    error: AppError,
) -> AppError {
    use cgka_traits::error::EngineError;
    if expected_epoch.is_none() {
        return error;
    }
    match error.as_engine_error() {
        Some(EngineError::AppMessageEpochMismatch { expected, current }) => {
            AppError::MediaReferenceStaleEpoch {
                source_epoch: expected.0,
                current_epoch: current.0,
            }
        }
        Some(EngineError::AppMessageEpochUnsettled { expected }) => {
            AppError::MediaReferenceEpochUnsettled {
                source_epoch: expected.0,
            }
        }
        _ => error,
    }
}

/// The span of one network step the account worker awaits inline today, of
/// a kind a later step-3 PR moves to a lane, so its wait stays visible once
/// it moves (`docs/marmot-architecture/runtime-latency-telemetry.md`).
/// Dropping it unfinished records the step as cancelled.
pub(crate) struct LaneStep(Option<marmot_observability::Observation>);

impl LaneStep {
    pub(crate) fn finish<T, E>(self, result: &Result<T, E>) {
        if let Some(step) = self.0 {
            step.finish(if result.is_ok() {
                marmot_observability::Outcome::Success
            } else {
                marmot_observability::Outcome::Failure
            });
        }
    }
}

/// Whether maintenance runs its passes ([`AppClient::maintenance_passes`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MaintenancePasses {
    Run,
    /// The device group removed this device: it does no more work.
    Unlinked,
    /// A removal holds this device's sign-out: it sends only what the
    /// sign-out has left.
    SignOutHeld,
    /// A wake-collection runtime (`CursorPersistence::Frozen`) leaves the
    /// passes to an advancing one.
    Frozen,
    /// Interactive onboarding has not completed yet: setup owns the first
    /// KeyPackage publication and background maintenance waits for it.
    Onboarding,
}

impl AppClient {
    fn account_storage(&self) -> Result<storage_sqlite::SqliteAccountStorage, AppError> {
        self.app.account_storage(&self.state.label)
    }

    fn app_storage(&self) -> Result<storage_sqlite::SqliteAppStorage, AppError> {
        Ok(self.account_storage()?.app_storage())
    }

    fn group_action(&self, action: &'static str) -> marmot_observability::ObservedOperation {
        self.app.inner.product_analytics.observed(
            crate::ProductFamily::Group,
            action,
            crate::ProductUnit::Action,
        )
    }

    pub(crate) fn lane_step(&self, operation: crate::RuntimePerformanceOperation) -> LaneStep {
        LaneStep(
            self.runtime_telemetry
                .as_ref()
                .map(|telemetry| telemetry.observe(operation)),
        )
    }

    /// Count how completely relays answered the KeyPackage read behind each
    /// member selection a lookup returned, before the create or invite that
    /// asked for it is known to succeed.
    fn record_key_package_read_coverage(
        &self,
        reads: nostr_directory::MemberKeyPackageReadCoverage,
    ) {
        use crate::RuntimePerformanceOperation as Op;
        use marmot_observability::Outcome;
        let Some(telemetry) = self.runtime_telemetry.as_ref() else {
            return;
        };
        let unanswered = reads.relays_asked - reads.relays_answered;
        for (operation, outcome, count) in [
            (
                Op::MemberKeyPackageRead,
                Outcome::Success,
                reads.complete_reads,
            ),
            (
                Op::MemberKeyPackageRead,
                Outcome::Failure,
                reads.incomplete_reads,
            ),
            (
                Op::MemberKeyPackageRelayRead,
                Outcome::Success,
                reads.relays_answered,
            ),
            (Op::MemberKeyPackageRelayRead, Outcome::Failure, unanswered),
        ] {
            for _ in 0..count {
                telemetry.record_runtime(operation, Duration::ZERO, outcome);
            }
        }
    }
}

fn record_app_performance(
    telemetry: Option<&PerformanceRecorder>,
    operation: AppPerformanceOperation,
    duration: Duration,
    success: bool,
) {
    if let Some(telemetry) = telemetry {
        telemetry.record(operation, duration, success);
    }
}

/// Admit only ids in the application range, and only payloads small enough
/// to ride in every later commit and Welcome.
///
/// The range test is deliberately not "any private-use id the registry has
/// not taken yet": the registry allocates upward from 0x8001, so such an id
/// can be assigned later, which would both break the app's own writes and
/// start applying protocol format validation to bytes already committed in
/// live groups.
pub(crate) fn validate_app_component(component_id: u16, data: &[u8]) -> Result<(), AppError> {
    use cgka_traits::app_components::{
        APP_COMPONENT_DATA_MAX_LEN, APP_OWNED_APP_COMPONENT_ID_START,
    };
    if component_id < APP_OWNED_APP_COMPONENT_ID_START {
        return Err(AppError::InvalidAppComponent(format!(
            "component id {component_id:#06x} is protocol space; applications allocate at or above {APP_OWNED_APP_COMPONENT_ID_START:#06x}"
        )));
    }
    if data.len() > APP_COMPONENT_DATA_MAX_LEN {
        return Err(AppError::InvalidAppComponent(format!(
            "component data is {} bytes, over the {APP_COMPONENT_DATA_MAX_LEN}-byte maximum",
            data.len()
        )));
    }
    Ok(())
}

pub(crate) fn unique_key_package_recipients(
    key_packages: &[KeyPackage],
) -> Result<(Vec<String>, Vec<cgka_traits::MemberId>), AppError> {
    let mut account_hexes = Vec::with_capacity(key_packages.len());
    let mut member_ids = Vec::with_capacity(key_packages.len());
    let mut seen = HashSet::new();
    for kp in key_packages {
        let meta = marmot_session::key_package_metadata(kp)
            .map_err(|error| AppError::InvalidKeyPackageEvent(error.to_string()))?;
        let acct = meta.credential_identity_hex.to_ascii_lowercase();
        if seen.insert(acct.clone())
            && let Ok(bytes) = hex::decode(&acct)
        {
            account_hexes.push(acct);
            member_ids.push(cgka_traits::MemberId::new(bytes));
        }
    }
    Ok((account_hexes, member_ids))
}

impl AppClient {
    pub(crate) fn wall_now_seconds(&self) -> u64 {
        self.app.wall_now_seconds()
    }

    pub(crate) fn wall_now_ms(&self) -> i64 {
        self.app.wall_now_ms()
    }

    /// Persist the exact first KeyPackage and signed publication artifact
    /// without activating transport or contacting a relay.
    pub(crate) async fn prepare_initial_key_package(
        &mut self,
        endpoints: Vec<TransportEndpoint>,
    ) -> Result<KeyPackage, AppError> {
        Ok(self.runtime.prepare_fresh_key_package(endpoints).await?)
    }

    pub async fn publish_key_package(&mut self) -> Result<KeyPackage, AppError> {
        let observed = self.app.inner.product_analytics.observed(
            crate::ProductFamily::KeyPackage,
            "publish",
            crate::ProductUnit::Action,
        );
        observed
            .run_async(
                boxed(move || async move {
                    self.app
                        .ensure_local_account_relay_lists(&self.state.label)
                        .await?;
                    self.refresh_routing()?;
                    // Floored at the rebuild cursor like every other activation, and reused
                    // when it matches the live one. An unfloored activation would replay
                    // every held event on every route and leave a lag's loss unbounded.
                    self.prepare_transport().await?;
                    self.publish_key_package_from_lifecycle().await
                }),
                marmot_observability::success_or_failure,
            )
            .await
    }

    /// Publish the exact lifecycle-owned KeyPackage authorized by the durable
    /// setup journal without installing receive subscriptions first. The
    /// managed worker runs this only for `KeyPackagePublicationStarted`; all
    /// general publication continues through [`Self::publish_key_package`].
    pub(crate) async fn publish_setup_key_package(&mut self) -> Result<KeyPackage, AppError> {
        self.app
            .ensure_local_account_relay_lists(&self.state.label)
            .await?;
        self.refresh_routing()?;
        self.publish_key_package_from_lifecycle().await
    }

    async fn publish_key_package_from_lifecycle(&mut self) -> Result<KeyPackage, AppError> {
        let primary = self.publish_primary_key_package_from_lifecycle().await;
        // Primary publication promotes or mutates lifecycle state even when
        // relay fanout partially fails; re-arm `KeyPackageCatchUp` (mdk#3265).
        self.key_package_lifecycle_changed = true;
        let primary = primary?;
        // Like the primary, a secondary KeyPackage already out is sent again,
        // to the current relays: after a relay change an inviter reading only
        // those finds every suite (#3973).
        let _ = self.publish_secondary_key_packages(true, false).await;
        Ok(primary)
    }

    /// Publish a usable KeyPackage in each configured secondary suite (the
    /// post-quantum `0x0020`, #3973) that has none once the primary is out.
    /// Maintenance publishes them in a pass after the primary; a caller that
    /// publishes on purpose, or links this device, wants them out now. A suite
    /// that cannot go out yet, for example while its announcement is pending,
    /// is left to maintenance.
    pub(crate) async fn publish_missing_secondary_key_packages(&mut self) {
        let _ = self.publish_secondary_key_packages(false, false).await;
    }

    /// Open-time variant of [`Self::publish_missing_secondary_key_packages`]:
    /// while maintenance is paused, retries only already-prepared secondary
    /// replacements and defers fresh preparation until resume, returning
    /// whether any secondary suite was deferred. Leaves a consumed secondary
    /// KeyPackage to session maintenance's 5–25 second consumption-replacement
    /// jitter unless a replacement is already due (mdk#4462).
    pub(crate) async fn publish_missing_secondary_key_packages_for_open(&mut self) -> bool {
        self.publish_secondary_key_packages(false, true).await
    }

    /// [`Self::publish_missing_secondary_key_packages`], and with
    /// `republish_published` also send each secondary KeyPackage already out
    /// again, unchanged, to the current publication targets. When
    /// `open_maintenance` is true, fresh secondary preparation waits for
    /// resume while paused (retrying already-prepared publications) and a
    /// consumed secondary KeyPackage waits for its session jitter deadline
    /// unless an urgent or due replacement is owed.
    async fn publish_secondary_key_packages(
        &mut self,
        republish_published: bool,
        open_maintenance: bool,
    ) -> bool {
        use cgka_traits::storage::MaintenanceStorage as _;
        let mut deferred = false;
        // A pending replacement is resumed as the primary's is, by a fresh
        // publish, which sends its exact bytes.
        let has_published_current = |lifecycle: &cgka_traits::KeyPackageLifecycleState| {
            lifecycle.pending_replacement.is_none()
                && lifecycle.authored_event_id.is_some()
                && lifecycle.current_key_package_ref.is_some()
        };
        let published = |lifecycle: &cgka_traits::KeyPackageLifecycleState| {
            has_published_current(lifecycle)
                && lifecycle.current_key_package_ref != lifecycle.last_consumed_key_package_ref
        };
        let consumed_current = |lifecycle: &cgka_traits::KeyPackageLifecycleState| {
            has_published_current(lifecycle)
                && lifecycle.current_key_package_ref == lifecycle.last_consumed_key_package_ref
        };
        for suite in self.runtime.supported_ciphersuite_ids() {
            if suite == cgka_traits::DEFAULT_CIPHERSUITE_ID {
                continue;
            }
            // `None` while the primary is not out, or while a consumed
            // secondary KeyPackage is still waiting on its post-Welcome
            // replacement jitter during open-time maintenance; otherwise
            // whether this suite's KeyPackage is currently published.
            let state = self.account_storage().and_then(|storage| {
                if !storage
                    .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)?
                    .is_some_and(|primary| primary.authored_event_id.is_some())
                {
                    return Ok(None);
                }
                let lifecycle = storage.key_package_lifecycle(suite)?;
                if open_maintenance
                    && lifecycle.as_ref().is_some_and(consumed_current)
                    && !self
                        .runtime
                        .key_package_network_maintenance_due_for(suite)?
                {
                    return Ok(None);
                }
                Ok(Some(lifecycle.as_ref().is_some_and(published)))
            });
            let result = match state {
                Ok(Some(false)) => {
                    // Open-time automatic maintenance retries only an
                    // already-prepared, non-obsolete replacement while paused
                    // and defers fresh preparation until resume. Explicit
                    // callers such as device linking pass
                    // `open_maintenance = false`.
                    if open_maintenance && self.runtime.maintenance_is_paused() {
                        match self.runtime.publish_prepared_key_package_for(suite).await {
                            Ok(Some(_)) => {
                                self.key_package_lifecycle_changed = true;
                                Ok(())
                            }
                            Ok(None) => {
                                deferred = true;
                                continue;
                            }
                            Err(error) => {
                                self.key_package_lifecycle_changed = true;
                                deferred = true;
                                Err(AppError::from(error))
                            }
                        }
                    } else {
                        let published = self
                            .runtime
                            .publish_fresh_key_package_for(suite)
                            .await
                            .map(drop)
                            .map_err(AppError::from);
                        self.key_package_lifecycle_changed = true;
                        published
                    }
                }
                Ok(Some(true)) if republish_published => {
                    let republished = self
                        .runtime
                        .republish_key_package_for(suite)
                        .await
                        .map(drop)
                        .map_err(AppError::from);
                    self.key_package_lifecycle_changed = true;
                    republished
                }
                Ok(_) => continue,
                Err(error) => Err(error),
            };
            if let Err(error) = result {
                tracing::debug!(
                    target: "marmot_app::client",
                    method = "publish_missing_secondary_key_packages",
                    ciphersuite = suite,
                    error_kind = error.privacy_safe_kind(),
                    "secondary key package publication left to maintenance"
                );
            }
        }
        deferred
    }

    /// Replace the KeyPackage of each secondary suite that has one out with a
    /// fresh one. A suite with none waits for
    /// [`Self::publish_missing_secondary_key_packages`], and a failure is left
    /// to maintenance, which replaces what it must.
    async fn rotate_published_secondary_key_packages(&mut self) {
        use cgka_traits::storage::MaintenanceStorage as _;
        for suite in self.runtime.supported_ciphersuite_ids() {
            if suite == cgka_traits::DEFAULT_CIPHERSUITE_ID {
                continue;
            }
            let published = self
                .account_storage()
                .and_then(|storage| Ok(storage.key_package_lifecycle(suite)?))
                .map(|lifecycle| {
                    lifecycle.is_some_and(|lifecycle| lifecycle.authored_event_id.is_some())
                });
            let result = match published {
                Ok(true) => self
                    .runtime
                    .publish_fresh_key_package_for(suite)
                    .await
                    .map(drop)
                    .map_err(AppError::from),
                Ok(false) => continue,
                Err(error) => Err(error),
            };
            if let Err(error) = result {
                tracing::debug!(
                    target: "marmot_app::client",
                    method = "rotate_published_secondary_key_packages",
                    ciphersuite = suite,
                    error_kind = error.privacy_safe_kind(),
                    "secondary key package rotation left to maintenance"
                );
            }
        }
    }

    async fn publish_primary_key_package_from_lifecycle(&mut self) -> Result<KeyPackage, AppError> {
        let lifecycle = self.runtime.key_package_maintenance_status()?;
        if lifecycle.as_ref().is_some_and(|lifecycle| {
            lifecycle.pending_replacement.is_some() || lifecycle.current_key_package.is_none()
        }) {
            // A prior ambiguous or rejected setup attempt already owns exact
            // signed bytes and private material, or a journaled setup owns a
            // stable slot that has not promoted a current package yet. Resume
            // or prepare that replacement; republish_key_package deliberately
            // rejects pending rotations and requires a current package.
            self.publish_fresh_key_package_announced().await
        } else {
            self.republish_key_package_announced().await
        }
    }

    pub fn maintenance_status(
        &self,
        group_id: &GroupId,
    ) -> Result<cgka_traits::GroupMaintenanceStatus, AppError> {
        let group_id = &self.resolve_existing_group(group_id)?;
        Ok(self.runtime.maintenance_status(group_id)?)
    }

    pub fn key_package_maintenance_status(
        &self,
    ) -> Result<Option<cgka_traits::KeyPackageLifecycleState>, AppError> {
        Ok(self.runtime.key_package_maintenance_status()?)
    }

    pub fn durably_owned_key_packages(&self) -> Result<Vec<KeyPackage>, AppError> {
        Ok(self.runtime.durably_owned_key_packages()?)
    }

    /// [`Self::durably_owned_key_packages`] with how long the list holds while
    /// nothing writes (mdk#3273).
    pub(crate) fn durably_owned_key_packages_with_validity(
        &self,
    ) -> Result<marmot_session::OwnedKeyPackages, AppError> {
        Ok(self.runtime.durably_owned_key_packages_with_validity()?)
    }

    pub fn schedule_manual_self_update(&mut self, group_id: &GroupId) -> Result<String, AppError> {
        let group_id = &self.resolve_existing_group(group_id)?;
        let id = self.runtime.schedule_manual_self_update(group_id)?;
        self.requested_rotations
            .insert(group_id.clone(), id.clone());
        Ok(hex::encode(id.as_slice()))
    }

    pub fn periodic_maintenance_policy(
        &self,
    ) -> Result<cgka_traits::PeriodicMaintenancePolicy, AppError> {
        Ok(self.runtime.periodic_maintenance_policy()?)
    }

    pub fn set_periodic_maintenance_policy(
        &self,
        policy: cgka_traits::PeriodicMaintenancePolicy,
    ) -> Result<(), AppError> {
        Ok(self.runtime.set_periodic_maintenance_policy(policy)?)
    }

    /// Time one maintenance phase as its own runtime operation (mdk#2923), when
    /// this client records runtime telemetry.
    fn maintenance_step(
        &self,
        operation: crate::RuntimePerformanceOperation,
    ) -> Option<marmot_observability::Observation> {
        self.runtime_telemetry
            .as_ref()
            .map(|telemetry| telemetry.observe(operation))
    }

    pub fn pause_maintenance(&mut self) {
        self.runtime.pause_maintenance();
    }

    pub fn resume_maintenance(&mut self) {
        self.runtime.resume_maintenance();
    }

    /// Whether maintenance runs its passes here, or why not. The one place
    /// that decides it: `run_due_maintenance` and the worker's invitation step
    /// read it fail-closed (mdk#3265).
    pub(crate) fn maintenance_passes(&self) -> Result<MaintenancePasses, AppError> {
        Ok(if self.device_unlinked {
            MaintenancePasses::Unlinked
        } else if self.hold_removed_sign_out_publishing()? {
            MaintenancePasses::SignOutHeld
        } else if self.app.cursor_persistence() == crate::CursorPersistence::Frozen {
            MaintenancePasses::Frozen
        } else if crate::runtime::onboarding_defers_key_package_maintenance(
            &self.app,
            &self.state.label,
        ) {
            MaintenancePasses::Onboarding
        } else {
            MaintenancePasses::Run
        })
    }

    /// Same gate as [`Self::maintenance_passes`], but propagates transient
    /// onboarding-state storage/I/O errors instead of collapsing them to
    /// [`MaintenancePasses::Onboarding`] (permanent onboarding and recovery
    /// holds still return [`MaintenancePasses::Onboarding`]). Scheduling reads
    /// (`try_maintenance_due`, `device_group_due`, `key_package_catch_up_plan`)
    /// use this so a transient storage failure falls into the worker's
    /// deadline-preservation / retry path instead of looking like an active
    /// onboarding hold (mdk#3265).
    pub(crate) fn try_maintenance_passes(&self) -> Result<MaintenancePasses, AppError> {
        Ok(if self.device_unlinked {
            MaintenancePasses::Unlinked
        } else if self.hold_removed_sign_out_publishing()? {
            MaintenancePasses::SignOutHeld
        } else if self.app.cursor_persistence() == crate::CursorPersistence::Frozen {
            MaintenancePasses::Frozen
        } else if crate::runtime::try_onboarding_defers_key_package_maintenance(
            &self.app,
            &self.state.label,
        )? {
            MaintenancePasses::Onboarding
        } else {
            MaintenancePasses::Run
        })
    }

    pub async fn run_due_maintenance(&mut self) -> Result<crate::MaintenanceRunSummary, AppError> {
        match self.maintenance_passes()? {
            MaintenancePasses::Run => {}
            // An unlinked account does no more work here (mdk#2628 D67).
            MaintenancePasses::Unlinked => {
                return Err(AppError::AccountHome(
                    marmot_account::AccountHomeError::AccountUnlinked(self.state.label.clone()),
                ));
            }
            // A device its device group removed while it signs out sends
            // only what its sign-out has left (mdk#2628 D67).
            MaintenancePasses::SignOutHeld => {
                let summary = self
                    .runtime
                    .maintenance_run_summary(&marmot_session::AccountDeviceEffects::default())?;
                return Ok(maintenance_run_summary_from_account(summary));
            }
            MaintenancePasses::Frozen | MaintenancePasses::Onboarding => {
                self.runtime.sweep_expired_key_package_private_material()?;
                self.discard_expired_sibling_key_packages();
                let summary = self
                    .runtime
                    .maintenance_run_summary(&marmot_session::AccountDeviceEffects::default())?;
                return Ok(maintenance_run_summary_from_account(summary));
            }
        }
        let key_package_before = self.key_package_catch_up_state();
        // Drain edges between ticks too. A new consent generation establishes a
        // baseline so earlier local work cannot become a post-consent backlog.
        let mut previous = self.runtime.take_maintenance_activity();
        if !self
            .maintenance_observation_generation
            .as_ref()
            .is_some_and(marmot_observability::permit_valid)
        {
            previous = Default::default();
        }
        self.maintenance_observation_generation = self.app.inner.product_analytics.permit();
        let product_observation = self
            .app
            .inner
            .product_analytics
            .operation(
                crate::ProductFamily::Maintenance,
                "self_update",
                crate::ProductUnit::Attempt,
            )
            .map(marmot_observability::ProductOperation::counts_only);
        let key_package_observation = self
            .app
            .inner
            .product_analytics
            .operation(
                crate::ProductFamily::Maintenance,
                "key_package",
                crate::ProductUnit::Attempt,
            )
            .map(marmot_observability::ProductOperation::counts_only);
        let sweep = self.app.inner.product_analytics.begin(
            crate::ProductFamily::Maintenance,
            "sweep",
            crate::ProductUnit::Attempt,
        );
        // This run's passes find again what device-group work is owed with
        // no time of its own; events and failures during them set it again
        // (mdk#3265).
        self.device_group_work_changed = false;
        self.device_group_retry_at = None;
        self.small_state_edited = false;
        self.invitation_decisions_changed = false;
        let app_passes =
            self.maintenance_step(crate::RuntimePerformanceOperation::WorkerMaintenanceAppPasses);
        self.forget_ended_pq_key_groups();
        boxed(|| self.drive_sign_ins()).await;
        boxed(|| self.drive_small_state()).await;
        boxed(|| self.drive_invitation_decisions()).await;
        // The other passes read the pause themselves. A user's own removal of
        // a device takes the same path as the pass and is not held back.
        if !self.runtime.maintenance_is_paused() {
            boxed(|| self.drive_backup_takeover()).await;
            boxed(|| self.drive_device_removals()).await;
            boxed(|| self.device_rename_upkeep()).await;
        }
        boxed(|| self.drive_history_deliveries()).await;
        boxed(|| self.drive_relay_list_replication()).await;
        let prepared = self.epoch_gap_held_groups().and_then(|held| {
            // Safety net for direct AppClient callers and any missed worker
            // relay-config signals; no-op when endpoints are unchanged.
            self.refresh_key_package_routing()?;
            self.sync_key_package_announcement_group()?;
            self.sync_device_tag_group()?;
            Ok(held)
        });
        // An early return would drop the span and the sweep observation,
        // recording them as cancelled rather than failed.
        let mut held = match prepared {
            Ok(held) => held,
            Err(error) => {
                // The device-group passes after this did not run: what they
                // owe is retried 15 s on.
                self.device_group_work_changed = true;
                finish_maintenance_step(app_passes, marmot_observability::Outcome::Failure);
                if let Some(sweep) = sweep {
                    sweep.finish("failure");
                }
                return Err(error);
            }
        };
        boxed(|| self.join_stashed_sibling_welcomes()).await;
        boxed(|| self.send_owed_sibling_welcomes(&held)).await;
        boxed(|| self.drive_sibling_recovery(&held)).await;
        // Before chat adds, so a linked device takes the account's key ahead
        // of its first Add.
        boxed(|| self.account_pq_seed_upkeep(&held)).await;
        let mut private_stock = private_key_packages::PrivateKeyPackageSelection::default();
        let sibling_add_attempts =
            boxed(|| self.add_linked_devices_to_chats(&held, &mut private_stock)).await;
        boxed(|| {
            self.fill_sibling_chat_gaps(
                &held,
                linked_device_chats::LINK_CHAT_ADDS_PER_PASS.saturating_sub(sibling_add_attempts),
                &mut private_stock,
            )
        })
        .await;
        boxed(|| self.sibling_key_package_upkeep(&held)).await;
        // One second for both, so a heartbeat sent on the pass that restarts
        // the inactivity clock counts as sent since the restart.
        let device_pass_at = self.wall_now_seconds();
        boxed(|| self.device_heartbeat_upkeep(&held, device_pass_at)).await;
        boxed(|| self.device_inactivity_upkeep(&held, device_pass_at)).await;
        finish_maintenance_step(app_passes, marmot_observability::Outcome::Success);
        let session =
            self.maintenance_step(crate::RuntimePerformanceOperation::WorkerMaintenanceSession);
        let pq_hold = self.post_quantum_push_hold();
        self.runtime.set_post_quantum_upgrade_hold(pq_hold);
        held.extend(
            self.upload_held_groups()
                .into_iter()
                .map(|(group, _)| group),
        );
        let effects = boxed(|| self.runtime.run_due_maintenance_holding(&held)).await;
        finish_maintenance_step(
            session,
            if effects.is_ok() {
                marmot_observability::Outcome::Success
            } else {
                marmot_observability::Outcome::Failure
            },
        );
        self.note_key_package_refresh_overdue();
        // The passes above join and add chats, which hosts read as link
        // progress. A finished link runs no pairing drive that would notice.
        self.note_device_link_progress();
        let mut activity = self.runtime.take_maintenance_activity();
        activity.absorb(previous);
        // Timed executions replace their matching count-only sample, never add
        // another attempt. Overflow retains complete counts without durations.
        let mut timed = [[0u64; 2]; 2];
        for sample in &activity.attempt_durations {
            let observation = if sample.key_package {
                key_package_observation.as_ref()
            } else {
                product_observation.as_ref()
            };
            if let Some(observation) = observation {
                observation.duration_sample(
                    if sample.failed {
                        "failure"
                    } else {
                        "performed"
                    },
                    sample.duration,
                );
                timed[usize::from(sample.key_package)][usize::from(sample.failed)] += 1;
            }
        }
        if let Some(observation) = product_observation {
            for (outcome, unit, count) in [
                (
                    "performed",
                    crate::ProductUnit::Attempt,
                    activity
                        .self_update_attempts
                        .saturating_sub(activity.failed_attempts)
                        .saturating_sub(timed[0][0]),
                ),
                (
                    "failure",
                    crate::ProductUnit::Attempt,
                    activity.failed_attempts.saturating_sub(timed[0][1]),
                ),
                (
                    "success",
                    crate::ProductUnit::Transition,
                    activity.completed_transitions,
                ),
                (
                    "deferred",
                    crate::ProductUnit::Transition,
                    activity.deferred_transitions,
                ),
                (
                    "failure",
                    crate::ProductUnit::Transition,
                    activity.failed_transitions,
                ),
            ] {
                observation.count(outcome, unit, count);
            }
        }
        if let Some(observation) = key_package_observation {
            observation.count(
                "performed",
                crate::ProductUnit::Attempt,
                activity
                    .key_package_attempts
                    .saturating_sub(activity.key_package_failed_attempts)
                    .saturating_sub(timed[1][0]),
            );
            observation.count(
                "failure",
                crate::ProductUnit::Attempt,
                activity
                    .key_package_failed_attempts
                    .saturating_sub(timed[1][1]),
            );
        }
        if let Some(observation) = self
            .app
            .inner
            .product_analytics
            .operation(
                crate::ProductFamily::KeyPackage,
                "retire",
                crate::ProductUnit::Transition,
            )
            .map(marmot_observability::ProductOperation::counts_only)
        {
            // Use the sweep's generation, not a grant made while it was awaiting I/O.
            if self
                .maintenance_observation_generation
                .as_ref()
                .is_some_and(marmot_observability::permit_valid)
            {
                observation.count(
                    "success",
                    crate::ProductUnit::Transition,
                    activity.retired_key_packages,
                );
            }
        }
        if let Some(sweep) = sweep {
            sweep.finish(
                if effects.is_err()
                    || activity.failed_attempts + activity.key_package_failed_attempts > 0
                {
                    "failure"
                } else if activity.self_update_attempts + activity.key_package_attempts > 0 {
                    "performed"
                } else if activity.deferred_transitions > 0 {
                    "deferred"
                } else {
                    "no_work_due"
                },
            );
        }
        // Maintenance may change what the KeyPackage catch-up owes: a
        // publication, a device tag or capability change, a dwell start/expiry,
        // or a sign-in check. Wake it when that answer changed (or could not
        // be read) without re-waking unchanged owed work on every 15 s retry
        // while relays are unreachable (mdk#2923, mdk#3265).
        let key_package_after = self.key_package_catch_up_state();
        if key_package_before.is_none() || key_package_after != key_package_before {
            self.key_package_lifecycle_changed = true;
        }
        let effects = effects?;
        boxed(|| self.finish_maintenance_effects(&effects)).await
    }

    /// Preserve committed maintenance effects before best-effort invite recovery.
    pub(crate) async fn finish_maintenance_effects(
        &mut self,
        effects: &marmot_session::AccountDeviceEffects,
    ) -> Result<crate::MaintenanceRunSummary, AppError> {
        // Retention observes recovery evidence once, before any fallible reads.
        // Keep committed activity even if native projection or summary reads fail.
        let step =
            self.maintenance_step(crate::RuntimePerformanceOperation::WorkerMaintenanceEffects);
        let observed = self.observe_native_membership_effects(effects).await;
        let result = observed.and_then(|()| self.summarize_maintenance(effects));
        self.recover_superseded_invites_best_effort().await;
        // The span covers the whole tail, invite recovery's network work too.
        finish_maintenance_step(
            step,
            if result.is_ok() {
                marmot_observability::Outcome::Success
            } else {
                marmot_observability::Outcome::Failure
            },
        );
        result
    }

    /// Build maintenance counters after retaining the tick's committed effects.
    fn summarize_maintenance(
        &mut self,
        effects: &marmot_session::AccountDeviceEffects,
    ) -> Result<crate::MaintenanceRunSummary, AppError> {
        let summary = self.runtime.maintenance_run_summary(effects)?;
        // The summary includes this pass's failed executions. Backlog counts only
        // durable failed obligations; reuse this read instead of rescanning state.
        self.maintenance_failed_backlog = if summary.failures == u32::MAX {
            u32::MAX
        } else {
            summary
                .failures
                .saturating_sub(u32::try_from(effects.failures.len()).unwrap_or(u32::MAX))
        };
        Ok(maintenance_run_summary_from_account(summary))
    }

    pub(crate) fn key_package_maintenance_requires_catch_up(&self) -> bool {
        matches!(self.maintenance_passes(), Ok(MaintenancePasses::Run))
            && self
                .runtime
                .key_package_maintenance_requires_catch_up()
                .unwrap_or(false)
    }

    /// Advance the runner's post-join history collection
    /// (`history_recovery/recovery_runner/post_join.rs`). While cursors are frozen or
    /// maintenance is paused it holds nothing and fetches nothing.
    pub(crate) async fn advance_post_join_maintenance_subscriptions(
        &mut self,
    ) -> Result<(), AppError> {
        self.post_join_advanced = true;
        self.post_join_wake_owed = false;
        if self.app.cursor_persistence() == crate::CursorPersistence::Frozen
            || self.runtime.maintenance_is_paused()
        {
            self.history_recovery.clear_post_join_collections();
            return Ok(());
        }
        self.advance_runner_post_join().await
    }

    pub async fn rotate_key_package(&mut self) -> Result<KeyPackage, AppError> {
        let observed = self.app.inner.product_analytics.observed(
            crate::ProductFamily::KeyPackage,
            "rotate",
            crate::ProductUnit::Action,
        );
        observed
            .run_async(
                boxed(move || async move {
                    self.app
                        .ensure_local_account_relay_lists(&self.state.label)
                        .await?;
                    self.refresh_routing()?;
                    // Floored like publish_key_package's activation; never a full replay.
                    self.prepare_transport().await?;
                    // SQLCipher lifecycle state is authoritative. On first rollout the
                    // publisher imports only the legacy JSON `d` slot, then performs the
                    // recorded upgrade replacement under that same slot.
                    let primary = self.publish_fresh_key_package_announced().await?;
                    // Inviters consume the strongest suite's KeyPackage, so a
                    // rotation replaces each secondary one already out too.
                    self.rotate_published_secondary_key_packages().await;
                    Ok(primary)
                }),
                marmot_observability::success_or_failure,
            )
            .await
    }

    /// Ask the relays to stop serving this device's KeyPackage slot before it
    /// signs out; other devices' slots are never named. Returns how many
    /// relays accepted, or 0 when this device never published into the slot.
    /// Afterwards this client publishes no KeyPackage.
    pub async fn withdraw_key_package_slot(&mut self) -> Result<usize, AppError> {
        // Current kind 10002 write relays; the runtime adds every relay the
        // slot was published to.
        self.refresh_routing()?;
        // The slot's deletion is a step of a sign-out, which may go out
        // after a removal held the rest back (mdk#2628 D67).
        let sign_out_step = self.sign_out_step_permit()?;
        let withdrawn = sign_out_step
            .run(|| self.runtime.withdraw_key_package_slot())
            .await;
        // A withdrawn slot (including partial multi-suite withdrawal before an
        // error) changes KeyPackage catch-up eligibility (mdk#2923, mdk#3265).
        self.key_package_lifecycle_changed = true;
        Ok(withdrawn?)
    }

    /// Validate and encrypt a founding image, then durably stage its exact
    /// ciphertext and upload authorization in the account SQLCipher database.
    /// This performs no network I/O. The returned opaque id can be resumed
    /// after cancellation or process restart.
    pub(crate) fn stage_prepared_initial_group_image(
        &self,
        plaintext: &[u8],
        media_type: &str,
    ) -> Result<AppPreparedGroupImageUpload, AppError> {
        let prepared = prepare_group_image_upload(plaintext, media_type)?;
        let component = AppGroupImageComponent::new(prepared.input);
        let component_data = hex::decode(&component.data_hex)?;
        let mut id_bytes = [0_u8; 16];
        UnwrapErr(SysRng).fill_bytes(&mut id_bytes);
        let upload_id = hex::encode(id_bytes);
        let now = self.wall_now_seconds();
        let record = PreparedGroupImageUploadRecord {
            upload_id: upload_id.clone(),
            state: PreparedGroupImageUploadState::Staged,
            component_data,
            encrypted_blob: Some(prepared.encrypted_blob),
            upload_secret: Some(prepared.upload_secret.to_vec()),
            group_id_hex: None,
            member_outcomes_json: None,
            attempt_count: 0,
            last_error_kind: None,
            recorded_at: now,
            updated_at: now,
        };
        self.app_storage()?
            .stage_prepared_group_image_upload(&record)?;
        Ok(prepared_group_image_status(&record.status()))
    }

    pub(crate) fn prepared_initial_group_image_status(
        &self,
        upload_id: &str,
    ) -> Result<AppPreparedGroupImageUpload, AppError> {
        let record = self
            .app_storage()?
            .prepared_group_image_upload(upload_id)?
            .ok_or_else(|| {
                AppError::InvalidEncryptedMedia("prepared group image upload was not found".into())
            })?;
        Ok(prepared_group_image_status(&record.status()))
    }

    pub(crate) fn prepared_initial_group_images(
        &self,
    ) -> Result<Vec<AppPreparedGroupImageUpload>, AppError> {
        Ok(self
            .app_storage()?
            .list_prepared_group_image_upload_statuses()?
            .iter()
            .map(prepared_group_image_status)
            .collect())
    }

    /// [`Self::prepared_initial_group_images`] from one statement with the
    /// uploads whose record [`Self::prepared_initial_group_image_status`]
    /// fails to read (a column only that read decodes holds another type):
    /// A cannot answer their status from the list (mdk#3273 PR 5).
    pub(crate) fn prepared_initial_group_images_with_record_check(
        &self,
    ) -> Result<(Vec<AppPreparedGroupImageUpload>, HashSet<String>), AppError> {
        let checked = self
            .app_storage()?
            .list_prepared_group_image_upload_statuses_with_record_check()?;
        let unread = checked
            .iter()
            .filter(|(_, reads)| !reads)
            .map(|(status, _)| status.upload_id.clone())
            .collect();
        let statuses = checked
            .iter()
            .map(|(status, _)| prepared_group_image_status(status))
            .collect();
        Ok((statuses, unread))
    }

    pub(crate) fn prepare_initial_group_image_upload(
        &self,
        upload_id: &str,
        server: Option<String>,
        allow_loopback_http: bool,
    ) -> Result<PreparedGroupImageUploadStart, AppError> {
        let storage = self.app_storage()?;
        let record = storage
            .prepared_group_image_upload(upload_id)?
            .ok_or_else(|| {
                AppError::InvalidEncryptedMedia("prepared group image upload was not found".into())
            })?;
        if matches!(
            record.state,
            PreparedGroupImageUploadState::Uploaded | PreparedGroupImageUploadState::Consumed
        ) {
            return Ok(PreparedGroupImageUploadStart::Complete(
                prepared_group_image_status(&record.status()),
            ));
        }
        let input =
            AppGroupImageInput::from_component_bytes(&record.component_data).ok_or_else(|| {
                AppError::InvalidEncryptedMedia("prepared group image component is invalid".into())
            })?;
        let mut encrypted_blob = record.encrypted_blob.ok_or_else(|| {
            AppError::InvalidEncryptedMedia("prepared group image ciphertext is missing".into())
        })?;
        let mut upload_secret = Zeroizing::new(record.upload_secret.ok_or_else(|| {
            AppError::InvalidEncryptedMedia("prepared group image upload key is missing".into())
        })?);
        let mut image_hash_hex = input.image_hash_hex.clone();
        // Pre-upgrade staged rows may hold ciphertext produced before outbound
        // image metadata stripping existed. Decrypt and verify before uploading:
        // already-clean rows take the zero-write fast path, while unstripped
        // rows are re-encrypted with fresh key material and atomically replaced.
        let (plaintext, media_type) =
            crate::media::decrypt_group_image_blob(&encrypted_blob, &input)?;
        match crate::media::image_sanitize::sanitize_image_bytes(&plaintext)
            .map_err(|err| AppError::InvalidEncryptedMedia(err.message().into()))?
        {
            std::borrow::Cow::Borrowed(_) => {}
            std::borrow::Cow::Owned(cleaned) => {
                let prepared = prepare_group_image_upload(&cleaned, &media_type)?;
                let new_hash_hex = prepared.input.image_hash_hex.clone();
                let component = AppGroupImageComponent::new(prepared.input);
                let component_data = hex::decode(&component.data_hex)?;
                let replaced = storage.replace_pending_prepared_group_image_payload(
                    upload_id,
                    &component_data,
                    &prepared.encrypted_blob,
                    &prepared.upload_secret,
                    self.wall_now_seconds(),
                )?;
                if !replaced {
                    let current =
                        storage
                            .prepared_group_image_upload(upload_id)?
                            .ok_or_else(|| {
                                AppError::InvalidEncryptedMedia(
                                    "prepared group image upload was not found".into(),
                                )
                            })?;
                    if matches!(
                        current.state,
                        PreparedGroupImageUploadState::Uploaded
                            | PreparedGroupImageUploadState::Consumed
                    ) {
                        return Ok(PreparedGroupImageUploadStart::Complete(
                            prepared_group_image_status(&current.status()),
                        ));
                    }
                    return Err(AppError::InvalidEncryptedMedia(
                        "prepared group image upload changed during sanitization".into(),
                    ));
                }
                image_hash_hex = new_hash_hex;
                encrypted_blob = prepared.encrypted_blob;
                upload_secret = prepared.upload_secret;
            }
        }
        let server = self
            .app
            .deployment()
            .group_image_endpoint_for(server.as_deref())?;
        Ok(PreparedGroupImageUploadStart::Http(
            PreparedGroupImageUploadHttp {
                encrypted_blob,
                image_hash_hex,
                upload_secret,
                server,
                allow_loopback_http,
                transport: self.blossom_http_transport.clone(),
            },
        ))
    }

    pub(crate) fn finish_initial_group_image_upload(
        &self,
        upload_id: &str,
        result: &Result<(), AppError>,
    ) -> Result<AppPreparedGroupImageUpload, AppError> {
        let storage = self.app_storage()?;
        let now = self.wall_now_seconds();
        match result {
            Ok(()) => storage.mark_prepared_group_image_upload_uploaded(upload_id, now)?,
            Err(error) => storage.mark_prepared_group_image_upload_failed(
                upload_id,
                error.privacy_safe_kind(),
                now,
            )?,
        }
        let record = storage
            .prepared_group_image_upload(upload_id)?
            .ok_or_else(|| {
                AppError::InvalidEncryptedMedia("prepared group image upload was not found".into())
            })?;
        Ok(prepared_group_image_status(&record.status()))
    }

    pub(crate) fn reusable_direct_group(
        &mut self,
        peer_account_id_hex: &str,
    ) -> Result<Option<CanonicalCreatedGroup>, AppError> {
        if let Some(group_id) = self.find_direct_group(peer_account_id_hex)? {
            return Ok(Some(CanonicalCreatedGroup {
                group_id,
                chat_list_row: None,
            }));
        }
        // A canonical create can outlive its response and projection. Repair
        // only a missing direct with this peer. Hidden and unrelated groups
        // remain untouched, even when their projection cannot be repaired.
        let mut missing = self.runtime.live_group_ids()?;
        missing.extend(
            self.runtime
                .quarantined_groups()
                .into_iter()
                .map(|(id, _)| id),
        );
        {
            let projected = self
                .state
                .groups
                .iter()
                .map(|group| group.group_id_hex.as_str())
                .collect::<HashSet<_>>();
            missing
                .retain(|group_id| !projected.contains(hex::encode(group_id.as_slice()).as_str()));
        }
        let storage = self.app_storage()?;
        let local = self.app.member_id(&self.state.label)?;
        let peer = self.app.member_id(peer_account_id_hex)?;
        for group_id in missing {
            let group_id_hex = hex::encode(group_id.as_slice());
            if storage
                .local_group_deletion_frontier(&group_id_hex)?
                .is_some()
                || storage.device_group(&group_id_hex)?.is_some()
            {
                continue;
            }
            let group = self
                .stored_group(&group_id)?
                .ok_or_else(|| AppError::UnknownGroup(group_id_hex))?;
            if group.removed
                || group.disbanded.is_some()
                || group.reinitialized.is_some()
                || group
                    .required_capabilities
                    .app_components
                    .contains(cgka_traits::app_components::DEVICE_ROSTER_COMPONENT_ID)
                || !group.name.trim().is_empty()
            {
                continue;
            }
            let (mut has_local, mut has_peer, mut has_other) = (false, false, false);
            for member in &group.members {
                if member.id == local {
                    has_local = true;
                } else if member.id == peer {
                    has_peer = true;
                } else {
                    has_other = true;
                    break;
                }
            }
            if !has_local || !has_peer || has_other {
                continue;
            }
            if !self.runtime.ensure_group_hydrated(&group_id)? {
                return Err(AppError::UnknownGroup(hex::encode(group_id.as_slice())));
            }
            self.add_group(&group_id)?;
        }
        self.save_state_with_pending_local_group_deletion_frontier_clears()?;
        let Some(group_id) = self.find_direct_group(peer_account_id_hex)? else {
            return Ok(None);
        };
        let chat_list_row = self
            .app
            .chat_list_row(&self.state.label, &hex::encode(group_id.as_slice()))?;
        Ok(Some(CanonicalCreatedGroup {
            group_id,
            chat_list_row,
        }))
    }

    fn find_direct_group(
        &mut self,
        peer_account_id_hex: &str,
    ) -> Result<Option<GroupId>, AppError> {
        if !self.app.account_import_marker(
            &self.state.label,
            crate::DIRECT_CONVERSATION_MEMBERS_BACKFILL_MARKER,
        )? {
            return Err(AppError::DirectConversationIndexNotReady);
        }
        let candidates = self
            .app
            .direct_conversation_candidates(&self.state.label, peer_account_id_hex)?;
        let mut memberships = HashMap::with_capacity(candidates.len());
        for row in &candidates {
            if row.conversation_kind != crate::ChatConversationKind::Direct
                || row.self_membership != crate::SelfMembership::Member
                || matches!(
                    row.lifecycle_state,
                    cgka_traits::GroupLifecycleState::Disbanded
                        | cgka_traits::GroupLifecycleState::Reinitialized
                )
                || row.disbanding
                || row.leave_requested_at_ms.is_some()
            {
                continue;
            }
            let bytes = hex::decode(&row.group_id_hex)?;
            if bytes.is_empty() {
                return Err(AppError::InvalidGroupMembershipPage(
                    "direct conversation group id is empty".to_owned(),
                ));
            }
            let group_id = GroupId::new(bytes);
            self.runtime.ensure_group_hydrated(&group_id)?;
            let members = crate::groups::member_accounts(&self.runtime.members(&group_id)?)
                .into_iter()
                .map(|(member_id, _)| hex::encode(member_id.as_slice()))
                .collect();
            memberships.insert(row.group_id_hex.clone(), members);
        }
        let account = self.app.account_home().account(&self.state.label)?;
        storage_sqlite::select_reusable_direct_conversation(
            &candidates,
            &account.account_id_hex,
            peer_account_id_hex,
            &memberships,
        )
        .map(|conversation| hex::decode(conversation.group_id_hex).map(GroupId::new))
        .transpose()
        .map_err(AppError::from)
    }

    /// Create a locally canonical group and attempt each founding Welcome.
    ///
    /// `operation` reports group creation; `member_outcomes` reports selection.
    /// Any Welcome that misses its acknowledgement policy is reported through
    /// `WelcomeDeliveryPending` and remains listed by
    /// [`Self::pending_welcome_deliveries`] for explicit re-delivery.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn create_group(
        &mut self,
        name: &str,
        member_refs: &[&str],
    ) -> Result<crate::GroupMemberResult<GroupId>, AppError> {
        self.create_group_with_options(name, member_refs, AppCreateGroupOptions::default())
            .await
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn create_group_with_initial_image(
        &mut self,
        name: &str,
        member_refs: &[&str],
        initial_image: Option<AppInitialGroupImage>,
    ) -> Result<crate::GroupMemberResult<GroupId>, AppError> {
        self.create_group_with_options(
            name,
            member_refs,
            AppCreateGroupOptions {
                initial_image,
                ..Default::default()
            },
        )
        .await
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn create_group_with_options(
        &mut self,
        name: &str,
        member_refs: &[&str],
        options: AppCreateGroupOptions,
    ) -> Result<crate::GroupMemberResult<GroupId>, AppError> {
        let created = self
            .create_group_with_options_and_optional_telemetry(name, member_refs, options, None)
            .await?;
        // The chat stands either way: an undelivered Welcome stays owed.
        if created.operation.is_some() {
            let _ = self.drive_unpublished_welcome_delivery(None).await;
            self.note_ratchet_tree_custody_changed();
            if self.take_invite_plan_wake_due() {
                let _ = self.advance_durable_invite_plans().await;
            }
        }
        Ok(crate::GroupMemberResult {
            operation: created.operation.map(|created| created.group_id),
            member_outcomes: created.member_outcomes,
        })
    }

    pub(crate) async fn create_group_with_options_and_telemetry(
        &mut self,
        name: &str,
        member_refs: &[&str],
        options: AppCreateGroupOptions,
        telemetry: &PerformanceRecorder,
    ) -> Result<crate::GroupMemberResult<CanonicalCreatedGroup>, AppError> {
        self.create_group_with_options_and_optional_telemetry(
            name,
            member_refs,
            options,
            Some(telemetry),
        )
        .await
    }

    pub(crate) async fn create_group_with_prepared_initial_image_and_telemetry(
        &mut self,
        name: &str,
        member_refs: &[&str],
        options: AppCreateGroupOptions,
        upload_id: &str,
        telemetry: &PerformanceRecorder,
    ) -> Result<crate::GroupMemberResult<CanonicalCreatedGroup>, AppError> {
        let storage = self.app_storage()?;
        let record = storage
            .prepared_group_image_upload(upload_id)?
            .ok_or_else(|| {
                AppError::InvalidEncryptedMedia("prepared group image upload was not found".into())
            })?;
        if record.state == PreparedGroupImageUploadState::Consumed {
            let group_id_hex = record.group_id_hex.as_ref().ok_or_else(|| {
                AppError::InvalidEncryptedMedia("consumed group image artifact has no group".into())
            })?;
            let group_id = GroupId::new(hex::decode(group_id_hex)?);
            let member_outcomes = Self::prepared_member_outcomes(&record, &group_id)?;
            return Ok(crate::GroupMemberResult {
                operation: Some(CanonicalCreatedGroup {
                    group_id,
                    chat_list_row: None,
                }),
                member_outcomes,
            });
        }
        if record.state != PreparedGroupImageUploadState::Uploaded {
            return Err(AppError::InvalidEncryptedMedia(
                "prepared group image must be uploaded before group creation".into(),
            ));
        }

        // Recover a crash after canonical creation but before the artifact's
        // consumed marker. The app projection is explicitly best-effort after
        // canonical creation, so inspect authoritative live engine components
        // rather than relying on `state.groups`. The exact randomized
        // component bytes uniquely bind the artifact to the already-created
        // group, so retry returns that group rather than creating a duplicate.
        let mut matching_group_id = None;
        for group_id in self.runtime.live_group_ids()? {
            if self
                .runtime
                .app_component(&group_id, GROUP_BLOSSOM_IMAGE_COMPONENT_ID)?
                .as_deref()
                == Some(record.component_data.as_slice())
            {
                matching_group_id = Some(group_id);
                break;
            }
        }
        if let Some(group_id) = matching_group_id {
            let group_id_hex = hex::encode(group_id.as_slice());
            storage.consume_prepared_group_image_upload(
                upload_id,
                &group_id_hex,
                self.wall_now_seconds(),
            )?;
            let member_outcomes = Self::prepared_member_outcomes(&record, &group_id)?;
            return Ok(crate::GroupMemberResult {
                operation: Some(CanonicalCreatedGroup {
                    group_id,
                    chat_list_row: None,
                }),
                member_outcomes,
            });
        }

        if options.initial_image.is_some() {
            return Err(AppError::InvalidEncryptedMedia(
                "group creation accepts either inline or prepared image input".into(),
            ));
        }

        self.create_group_with_initial_source_and_optional_telemetry(
            name,
            member_refs,
            options,
            Some(InitialGroupImageSource::Prepared {
                upload_id: upload_id.to_owned(),
                component_data: record.component_data,
            }),
            Some(telemetry),
        )
        .await
    }

    fn prepared_member_outcomes(
        record: &PreparedGroupImageUploadRecord,
        group_id: &GroupId,
    ) -> Result<Vec<crate::MemberResolutionOutcome>, AppError> {
        let unavailable =
            || AppError::CreatedGroupMemberReportUnavailable(hex::encode(group_id.as_slice()));
        let report = record
            .member_outcomes_json
            .as_deref()
            .ok_or_else(unavailable)?;
        match serde_json::from_str::<(u8, Vec<crate::MemberResolutionOutcome>)>(report) {
            Ok((PREPARED_MEMBER_REPORT_VERSION, outcomes)) => Ok(outcomes),
            _ => Err(unavailable()),
        }
    }

    pub(crate) async fn create_group_with_options_and_optional_telemetry(
        &mut self,
        name: &str,
        member_refs: &[&str],
        options: AppCreateGroupOptions,
        telemetry: Option<&PerformanceRecorder>,
    ) -> Result<crate::GroupMemberResult<CanonicalCreatedGroup>, AppError> {
        let mut options = options;
        let initial_image = options.initial_image.take();
        self.create_group_with_initial_source_and_optional_telemetry(
            name,
            member_refs,
            options,
            initial_image.map(InitialGroupImageSource::Inline),
            telemetry,
        )
        .await
    }

    /// Create a group with founding policy, optional image source, and telemetry.
    ///
    /// Explicit admins must resolve to founding members, including the implicit
    /// creator. Validate this before member lookup, image upload, or MLS creation,
    /// and include explicit admin grants in the creation audit context.
    pub(crate) async fn create_group_with_initial_source_and_optional_telemetry(
        &mut self,
        name: &str,
        member_refs: &[&str],
        options: AppCreateGroupOptions,
        initial_image: Option<InitialGroupImageSource>,
        telemetry: Option<&PerformanceRecorder>,
    ) -> Result<crate::GroupMemberResult<CanonicalCreatedGroup>, AppError> {
        let AppCreateGroupOptions {
            member_resolution,
            description,
            initial_admins,
            disappearing_message_secs,
            relays,
            ..
        } = options;
        validate_group_profile(name, &description)?;
        let creator = self.app.account_home().account(&self.state.label)?;
        let requested_members = member_refs
            .iter()
            .map(|member| self.app.member_id(member))
            .collect::<Result<HashSet<_>, _>>()?;
        let creator_id = self.app.member_id(&self.state.label)?;
        if requested_members.contains(&creator_id) {
            return Err(AppError::GroupCreateIncludesCreator);
        }
        if name.trim().is_empty()
            && member_refs.len() == 1
            && let Ok(member) = crate::ids::account_id_hex_from_ref(member_refs[0])
            && self.app_storage()?.is_user_blocked(&member)?
        {
            return Err(AppError::UserBlocked);
        }
        let nostr_routing = self.app.new_nostr_routing(relays)?;
        let nostr_routing_bytes =
            encode_nostr_routing_v1(&nostr_routing).map_err(AppError::InvalidNostrRouting)?;
        let mut app_components = vec![AppComponentData {
            component_id: NOSTR_ROUTING_COMPONENT_ID,
            data: nostr_routing_bytes,
        }];
        if let Some(encrypted_media) = self.encrypted_media_component_for_new_group()? {
            app_components.push(encrypted_media);
        }
        if disappearing_message_secs != 0 {
            app_components.push(
                AppGroupMessageRetentionComponent::new(disappearing_message_secs)
                    .to_app_component_data()?,
            );
        }
        let mut request = CreateGroupRequest {
            name: name.to_owned(),
            description,
            members: Vec::new(),
            required_features: Vec::new(),
            app_components,
            initial_admins: initial_admins
                .iter()
                .map(|admin| self.app.member_id(admin))
                .collect::<Result<Vec<_>, _>>()?,
        };
        if request
            .initial_admins
            .iter()
            .any(|admin| admin != &creator_id && !requested_members.contains(admin))
        {
            return Err(AppError::GroupCreateAdminNotMember);
        }
        let candidate_ciphersuites = self.founding_candidate_ciphersuites(&nostr_routing.relays);
        let requirements = self
            .runtime
            .create_key_package_requirements_for_ciphersuite(&request, candidate_ciphersuites[0])
            .map_err(marmot_session::SessionError::from)?;
        let key_package_started_at = PerformanceTimer::start();
        let resolution = self.lane_step(crate::RuntimePerformanceOperation::KeyPackageResolution);
        let key_packages = self
            .app
            .directory()
            .resolve_founding_member_key_packages(
                member_refs
                    .iter()
                    .map(|member_ref| (*member_ref).to_owned())
                    .collect(),
                &requirements,
                &candidate_ciphersuites,
                nostr_directory::MemberResolutionPurpose::Commit,
                member_resolution,
            )
            .await;
        resolution.finish(&key_packages);
        let key_package_elapsed = key_package_started_at.elapsed();
        record_app_performance(
            telemetry,
            AppPerformanceOperation::GroupCreateKeyPackageLookup,
            key_package_elapsed,
            key_packages.is_ok(),
        );
        let mut resolved = key_packages?;
        let selected_ciphersuite = resolved.ciphersuite;
        self.record_key_package_read_coverage(resolved.stats.key_package_reads);
        if self.check_selected_pq_keys(&mut resolved.key_packages, &mut resolved.member_outcomes)?
            && member_resolution == nostr_directory::MemberResolutionPolicy::Atomic
        {
            return Err(AppError::PeerPqKeyUnconfirmed);
        }
        if resolved.stats.unique_members > 0 {
            record_app_performance(
                telemetry,
                AppPerformanceOperation::GroupCreateKeyPackageNetworkResolution,
                key_package_elapsed,
                true,
            );
        }
        let member_outcomes = resolved.member_outcomes;
        let members = resolved.key_packages;
        if !member_refs.is_empty() && members.is_empty() {
            return Ok(crate::GroupMemberResult {
                operation: None,
                member_outcomes,
            });
        }
        if !request.initial_admins.is_empty() {
            let selected_accounts = member_outcomes
                .iter()
                .filter(|outcome| outcome.status == crate::MemberResolutionStatus::Selected)
                .map(|outcome| outcome.account_id_hex.as_str())
                .collect::<HashSet<_>>();
            request.initial_admins.retain(|admin| {
                admin == &creator_id
                    || selected_accounts.contains(hex::encode(admin.as_slice()).as_str())
            });
        }
        let mut recipients = Vec::with_capacity(members.len());
        for member in &members {
            let metadata = marmot_session::key_package_metadata(member)
                .map_err(|error| AppError::InvalidKeyPackageEvent(error.to_string()))?;
            if metadata.credential_identity_hex == creator.account_id_hex {
                return Err(AppError::GroupCreateIncludesCreator);
            }
            recipients.push(metadata.credential_identity_hex);
        }
        self.refresh_member_inbox_routes(recipients.iter().map(String::as_str))?;
        let constructable = self.runtime.constructable_capabilities(&members)?;
        require_initial_group_component_support(&constructable, &request.app_components)?;
        let uploads_inline_image =
            matches!(&initial_image, Some(InitialGroupImageSource::Inline(_)));
        let prepared_upload_id = match &initial_image {
            Some(InitialGroupImageSource::Prepared { upload_id, .. }) => Some(upload_id.clone()),
            _ => None,
        };
        let image_started_at = Instant::now();
        let optional_app_components = async {
            let mut optional_app_components = Vec::new();
            if let Some(image) = initial_image {
                match preferred_initial_group_image_component(
                    &constructable,
                    matches!(
                        &image,
                        InitialGroupImageSource::Inline(image) if image.source_url.is_some()
                    ),
                ) {
                    Some(GROUP_BLOSSOM_IMAGE_COMPONENT_ID) => {
                        let data = match image {
                            InitialGroupImageSource::Inline(image) => {
                                let endpoint =
                                    self.app.deployment().group_image_endpoint_for(None)?;
                                let step = self.lane_step(
                                    crate::RuntimePerformanceOperation::GroupImageUpload,
                                );
                                let upload = upload_group_image(
                                    &image.plaintext,
                                    &image.media_type,
                                    &endpoint,
                                    &self.blossom_http_transport,
                                )
                                .await;
                                step.finish(&upload);
                                let upload = upload?;
                                let input = AppGroupImageInput::from(upload);
                                let component = AppGroupImageComponent::new(input);
                                hex::decode(&component.data_hex)?
                            }
                            InitialGroupImageSource::Prepared { component_data, .. } => {
                                component_data
                            }
                        };
                        optional_app_components.push(AppComponentData {
                            component_id: GROUP_BLOSSOM_IMAGE_COMPONENT_ID,
                            data,
                        });
                    }
                    Some(GROUP_AVATAR_URL_COMPONENT_ID) => match image {
                        InitialGroupImageSource::Inline(image) => {
                            if let Some(url) = image.source_url {
                                optional_app_components.push(
                                    AppGroupAvatarUrlComponent::new(
                                        url,
                                        image.dim,
                                        image.thumbhash,
                                    )?
                                    .to_app_component_data()?,
                                );
                            }
                        }
                        InitialGroupImageSource::Prepared { .. } => {
                            return Err(AppError::InvalidEncryptedMedia(
                                "prepared group images require encrypted Blossom support".into(),
                            ));
                        }
                    },
                    _ => {
                        if matches!(image, InitialGroupImageSource::Prepared { .. }) {
                            return Err(AppError::InvalidEncryptedMedia(
                                "founding members do not support prepared group images".into(),
                            ));
                        }
                    }
                }
            }
            Ok::<_, AppError>(optional_app_components)
        }
        .await;
        if uploads_inline_image {
            record_app_performance(
                telemetry,
                AppPerformanceOperation::GroupCreateImageUpload,
                image_started_at.elapsed(),
                optional_app_components.is_ok(),
            );
        }
        let optional_app_components = optional_app_components?;
        let mut touched_components = request
            .app_components
            .iter()
            .map(|component| component.component_id)
            .collect::<Vec<_>>();
        touched_components.extend(
            optional_app_components
                .iter()
                .map(|component| component.component_id),
        );
        let mut changed_fields = vec!["name", "members"];
        if !request.initial_admins.is_empty() {
            changed_fields.push("admins");
            touched_components.push(GROUP_ADMIN_POLICY_COMPONENT_ID);
        }
        if !request.description.is_empty() {
            changed_fields.push("description");
        }
        if disappearing_message_secs != 0 {
            changed_fields.push("message_retention");
        }
        if !optional_app_components.is_empty() {
            changed_fields.push("image");
        }
        // The people added, not their devices' KeyPackages.
        let audit_context = Self::local_human_action_context(
            "create_group",
            changed_fields,
            touched_components,
            Some(
                member_outcomes
                    .iter()
                    .filter(|outcome| outcome.status == crate::MemberResolutionStatus::Selected)
                    .count() as u64,
            ),
        );

        request.members = members;
        if let Some(upload_id) = prepared_upload_id.as_deref() {
            self.app_storage()?.save_prepared_image_members(
                upload_id,
                &serde_json::to_string(&(PREPARED_MEMBER_REPORT_VERSION, &member_outcomes))?,
            )?;
        }
        let preview_siblings = self.preview_founding_sibling_key_packages(
            &request,
            Some(selected_ciphersuite),
            &optional_app_components,
            &constructable,
            &nostr_routing.relays,
        );
        let mut founding_members =
            Vec::with_capacity(request.members.len() + preview_siblings.len());
        for member in &request.members {
            founding_members.push(
                marmot_session::key_package_metadata(member)
                    .map_err(|error| AppError::InvalidKeyPackageEvent(error.to_string()))?,
            );
        }
        for (sibling, _) in &preview_siblings {
            founding_members.push(
                marmot_session::private_key_package_metadata(&sibling.key_package)
                    .map_err(|error| AppError::InvalidKeyPackageEvent(error.to_string()))?,
            );
        }
        self.apply_push_v2_readiness(&mut request, selected_ciphersuite, &founding_members)?;
        let mls_started_at = PerformanceTimer::start();
        let created = self
            .execute_founding_create_with_mode(
                FoundingCreateSpec {
                    request,
                    options: cgka_traits::engine::CreateGroupOptions {
                        ciphersuite: Some(selected_ciphersuite),
                        optional_app_components,
                        ..Default::default()
                    },
                    preview_siblings,
                },
                creator_id,
                audit_context.clone(),
            )
            .await;
        record_app_performance(
            telemetry,
            AppPerformanceOperation::GroupCreateMlsPreparePersist,
            mls_started_at.elapsed(),
            created.is_ok(),
        );
        let (prepared, has_founding_siblings, has_deferred_founding_plan) = created?;
        let group_id = prepared.group_id;
        // Bind the idempotency key at the first post-canonical instruction.
        // Projection and Welcome bookkeeping below are repairable and must not
        // widen the crash window in which a retry could create a second group.
        // If this best-effort write fails, retry scans the authoritative engine
        // component state above before attempting another create.
        if let Some(upload_id) = prepared_upload_id.as_deref()
            && let Err(error) = self.account_storage().and_then(|storage| {
                storage
                    .app_storage()
                    .consume_prepared_group_image_upload(
                        upload_id,
                        &hex::encode(group_id.as_slice()),
                        self.wall_now_seconds(),
                    )
                    .map_err(AppError::from)
            })
        {
            tracing::warn!(
                target: "marmot_app::client",
                method = "create_group",
                error_kind = error.privacy_safe_kind(),
                "confirmed group creation outpaced prepared-image consumption; retry will reconcile the engine component"
            );
        }
        // The runtime recorded the founding Welcomes' rows from their stored
        // rows; the probe records the new group's baseline.
        if self.runtime.new_protocol_profile() == ProtocolProfile::Current
            && self.audit.records_v5()
            && let Ok(group) = self.runtime.group_record(&group_id)
        {
            let admins = self.runtime.admin_pubkeys(&group_id).ok();
            let add_leaf_not_afters = self.runtime.member_add_leaf_not_afters(&group_id).ok();
            if let Some(probe) = &mut self.audit_v5_probe {
                probe.baseline(
                    &group,
                    admins.as_deref(),
                    add_leaf_not_afters.as_ref(),
                    marmot_forensics::v5::BaselineReason::Created,
                    None,
                );
            }
        }
        self.flush_live_v5_events();
        // Current-profile founding creation is already canonical before
        // transport delivery: the engine transaction retained the exact
        // Welcome bytes and destinations. Derive only the in-memory ids used
        // by the post-response fanout driver here. The app convenience index
        // is populated later by delivery failure or reconciliation.
        let welcome_index_started_at = PerformanceTimer::start();
        let founding_welcome_intents =
            Self::founding_welcome_delivery_intent_ids(&prepared.effects);
        let welcome_index_prepared = founding_welcome_intents.is_ok();
        let founding_welcome_intents = recover_post_canonical_result(
            "prepare_founding_welcome_delivery_index",
            founding_welcome_intents,
        );
        record_app_performance(
            telemetry,
            AppPerformanceOperation::GroupCreatePendingWelcomeIndex,
            welcome_index_started_at.elapsed(),
            welcome_index_prepared,
        );
        self.unpublished_welcome_delivery = Some(Box::new(UnpublishedWelcomeDelivery {
            group_id: group_id.clone(),
            audit_context: audit_context.clone(),
            kind: UnpublishedWelcomeKind::Founding {
                effects: prepared.effects,
                welcome_intents: founding_welcome_intents,
            },
        }));
        // The engine group is already canonical. If this sole remaining app
        // transaction fails, account-open reconciliation recovers the derived
        // projection. Preserve that post-canonical outcome internally so the
        // compatibility API can still return the group id and the worker can
        // drive the engine-retained Welcome. The detailed API converts the
        // missing row into a typed, non-retryable creation result.
        let local_projection_started_at = PerformanceTimer::start();
        let local_projection = if cfg!(feature = "test-policy-overrides")
            && self.app.inner.config.dev_fail_create_local_projection
        {
            Err(AppError::Publish(
                "injected create local projection failure".into(),
            ))
        } else {
            self.add_group(&group_id)
                .and_then(|()| self.save_state_with_created_chat_list_row(&group_id))
        };
        record_app_performance(
            telemetry,
            AppPerformanceOperation::GroupCreateLocalProjectionSave,
            local_projection_started_at.elapsed(),
            local_projection.is_ok(),
        );
        if let Err(error) = &local_projection {
            tracing::warn!(
                target: "marmot_app::client",
                method = "create_group",
                error_kind = error.privacy_safe_kind(),
                "canonical group creation needs local projection reconciliation"
            );
        }
        if has_deferred_founding_plan {
            self.invite_plan_wake_due = true;
        }
        self.note_ratchet_tree_custody_changed();
        // Creation is canonical and its Welcomes are durable. Drive initial
        // sibling delivery now, as for a later Add; any optional device-group
        // read or delivery failure leaves it owed for maintenance.
        if has_founding_siblings {
            // The shared sender checks its device group's hold directly;
            // unrelated chats may still be awaiting deferred hydration.
            self.send_owed_sibling_welcomes(&[]).await;
        }
        Ok(crate::GroupMemberResult {
            operation: Some(CanonicalCreatedGroup {
                group_id,
                chat_list_row: local_projection.ok(),
            }),
            member_outcomes,
        })
    }

    async fn measure_founding_inline_needs_reference(
        &self,
        request: &cgka_traits::engine::CreateGroupRequest,
        options: &cgka_traits::engine::CreateGroupOptions,
    ) -> Result<marmot_session::InlineWelcomeDecision, AppError> {
        let measurement = self
            .runtime
            .measure_founding_inline_welcomes(request, options)?;
        let (_, recipients) = unique_key_package_recipients(&request.members)?;
        self.runtime
            .warm_size_check_limits_for_group_and_recipients(None, &recipients)
            .await;
        Ok(self
            .runtime
            .evaluate_inline_welcomes(&recipients, &measurement.welcomes)
            .await)
    }

    fn persist_pre_commit_founding_invite_plan(
        &mut self,
        group_id: &GroupId,
        pending_plan: &PendingFoundingInvitePlan,
    ) -> Result<storage_sqlite::StoredInvitePlan, AppError> {
        #[cfg(test)]
        if std::mem::take(&mut self.fail_next_founding_invite_plan_persist) {
            return Err(AppError::Storage(cgka_traits::StorageError::Backend(
                "injected founding invite plan persistence failure".into(),
            )));
        }
        let legacy_outcomes: Vec<crate::MemberResolutionOutcome> = pending_plan
            .legacy_accounts
            .iter()
            .map(|acct| crate::MemberResolutionOutcome {
                account_id_hex: acct.clone(),
                status: crate::MemberResolutionStatus::Selected,
                selected_device_count: u32::try_from(
                    pending_plan.legacy_kps.get(acct).map_or(0, Vec::len),
                )
                .unwrap_or(u32::MAX),
            })
            .collect();
        let batches = vec![storage_sqlite::StoredInvitePlanBatch {
            members: pending_plan.legacy_accounts.clone(),
            tree_mode: storage_sqlite::StoredInviteTreeMode::Inline,
        }];
        self.persist_invite_plan(
            group_id,
            storage_sqlite::StoredInvitePlanSource::FoundingCreate,
            &pending_plan.deferred_admins,
            &legacy_outcomes,
            batches,
        )
    }

    fn delete_pre_commit_founding_invite_plan(&self, plan_id: &str) {
        if let Err(error) = self.account_storage().and_then(|storage| {
            storage
                .app_storage()
                .delete_invite_plan(plan_id)
                .map_err(AppError::from)
        }) {
            tracing::warn!(
                target: "marmot_app::client",
                method = "delete_pre_commit_founding_invite_plan",
                error_kind = error.privacy_safe_kind(),
                "failed to roll back pre-commit FoundingCreate invite plan"
            );
        }
    }

    async fn execute_founding_inline_create_commit(
        &mut self,
        spec: FoundingCreateSpec,
        deferred_founding_plan: Option<&PendingFoundingInvitePlan>,
        audit_context: AuditEventContext,
    ) -> Result<(marmot_session::CreateGroupEffects, bool), AppError> {
        let (chosen_group_id, pre_persisted_plan_id) = match deferred_founding_plan {
            Some(plan) => {
                let mut group_bytes = [0u8; 16];
                UnwrapErr(SysRng).fill_bytes(&mut group_bytes);
                let group_id = GroupId::new(group_bytes.to_vec());
                let saved = self.persist_pre_commit_founding_invite_plan(&group_id, plan)?;
                (Some(group_id), Some(saved.plan_id))
            }
            None => (None, None),
        };
        let siblings = self.consume_founding_sibling_key_packages(spec.preview_siblings);
        let has_siblings = !siblings.is_empty();
        let options = cgka_traits::engine::CreateGroupOptions {
            siblings,
            chosen: chosen_group_id.map(|group_id| cgka_traits::engine::ChosenGroup {
                group_id,
                link: None,
            }),
            ..spec.options
        };
        match self
            .runtime
            .prepare_create_group(spec.request, options, audit_context)
            .await
        {
            Ok(effects) => Ok((effects, has_siblings)),
            Err(error) => {
                if let Some(plan_id) = pre_persisted_plan_id.as_deref() {
                    self.delete_pre_commit_founding_invite_plan(plan_id);
                }
                Err(error.into())
            }
        }
    }

    async fn execute_founding_create_commit(
        &mut self,
        spec: FoundingCreateSpec,
        tree_mode: FoundingCreateTreeMode,
        deferred_founding_plan: Option<&PendingFoundingInvitePlan>,
        audit_context: AuditEventContext,
    ) -> Result<(marmot_session::CreateGroupEffects, bool), AppError> {
        let (endpoints, inline_explicitly_admitted) = match tree_mode {
            FoundingCreateTreeMode::Inline => {
                return self
                    .execute_founding_inline_create_commit(
                        spec,
                        deferred_founding_plan,
                        audit_context,
                    )
                    .await;
            }
            FoundingCreateTreeMode::Reference {
                endpoints,
                inline_explicitly_admitted,
            } => (endpoints, inline_explicitly_admitted),
        };

        let (_, recipients) = unique_key_package_recipients(&spec.request.members)?;
        let prepared = match self
            .runtime
            .prepare_and_upload_founding_create_reference(
                spec.request.clone(),
                spec.options_with_preview_siblings(),
                &recipients,
                &endpoints,
            )
            .await
            .map_err(AppError::from)
        {
            Ok(prepared) => prepared,
            Err(AppError::RatchetTreeBlobUploadFailed) => {
                if inline_explicitly_admitted {
                    return self
                        .execute_founding_inline_create_commit(
                            spec,
                            deferred_founding_plan,
                            audit_context,
                        )
                        .await
                        .map_err(|error| {
                            if matches!(error, AppError::EventTooLarge { .. }) {
                                AppError::RatchetTreeBlobUploadFailed
                            } else {
                                error
                            }
                        });
                }
                return Err(AppError::RatchetTreeBlobUploadFailed);
            }
            Err(error) => return Err(error),
        };

        let pre_persisted_plan_id = match deferred_founding_plan {
            Some(plan) => {
                match self.persist_pre_commit_founding_invite_plan(prepared.group_id(), plan) {
                    Ok(saved) => Some(saved.plan_id),
                    Err(err) => {
                        let _ = self.runtime.abort_prepared_founding_create(
                            prepared,
                            "founding_invite_plan_persist_failed",
                        );
                        self.note_ratchet_tree_custody_changed();
                        return Err(err);
                    }
                }
            }
            None => None,
        };
        if let Err(err) = self.claim_founding_sibling_key_packages_strict(&spec.preview_siblings) {
            if let Some(plan_id) = pre_persisted_plan_id.as_deref() {
                self.delete_pre_commit_founding_invite_plan(plan_id);
            }
            let _ = self
                .runtime
                .abort_prepared_founding_create(prepared, "sibling_stock_claim_failed");
            self.note_ratchet_tree_custody_changed();
            return Err(err);
        }
        let has_siblings = !spec.preview_siblings.is_empty();
        let committed = self
            .runtime
            .commit_prepared_founding_create_with_audit_context(
                prepared,
                &recipients,
                audit_context,
            )
            .await;
        let effects = match committed {
            Ok(effects) => effects,
            Err(error) => {
                if let Some(plan_id) = pre_persisted_plan_id.as_deref() {
                    self.delete_pre_commit_founding_invite_plan(plan_id);
                }
                self.note_ratchet_tree_custody_changed();
                return Err(error.into());
            }
        };
        self.note_ratchet_tree_custody_changed();
        Ok((effects, has_siblings))
    }

    async fn execute_founding_create_with_mode(
        &mut self,
        spec: FoundingCreateSpec,
        creator_id: cgka_traits::MemberId,
        audit_context: AuditEventContext,
    ) -> Result<(marmot_session::CreateGroupEffects, bool, bool), AppError> {
        let options = spec.options_with_preview_siblings();
        let all_siblings_capable = options.siblings.iter().all(|s| {
            self.runtime
                .private_key_package_supports_ratchet_tree_reference(&s.key_package)
                .unwrap_or(false)
        });
        let full_decision = self
            .measure_founding_inline_needs_reference(&spec.request, &options)
            .await?;

        let kps_by_account = self.group_key_packages_by_account(&spec.request.members)?;
        let mut capable_accounts = HashSet::new();
        for (acct, kps) in &kps_by_account {
            if self.account_supports_ratchet_tree_reference(kps)? {
                capable_accounts.insert(acct.clone());
            }
        }
        let mut capable_members = Vec::with_capacity(spec.request.members.len());
        let mut legacy_members = Vec::new();
        let mut legacy_accounts = Vec::new();
        let mut seen_legacy = HashSet::new();
        for kp in &spec.request.members {
            let meta = marmot_session::key_package_metadata(kp)
                .map_err(|error| AppError::InvalidKeyPackageEvent(error.to_string()))?;
            let acct = meta.credential_identity_hex.to_ascii_lowercase();
            if capable_accounts.contains(&acct) {
                capable_members.push(kp.clone());
            } else {
                if seen_legacy.insert(acct.clone()) {
                    legacy_accounts.push(acct);
                }
                legacy_members.push(kp.clone());
            }
        }

        let upload_endpoints = self.runtime.ratchet_tree_upload_endpoints(None);
        if upload_endpoints.is_empty()
            || !full_decision.needs_external_tree()
            || capable_members.is_empty()
            || (!legacy_members.is_empty() && full_decision.inline_fits_known_relays)
        {
            let (effects, has_siblings) = self
                .execute_founding_create_commit(
                    spec,
                    FoundingCreateTreeMode::Inline,
                    None,
                    audit_context,
                )
                .await?;
            return Ok((effects, has_siblings, false));
        }

        if legacy_members.is_empty() {
            let tree_mode = if full_decision.needs_external_tree() && all_siblings_capable {
                FoundingCreateTreeMode::Reference {
                    endpoints: upload_endpoints,
                    inline_explicitly_admitted: full_decision.inline_explicitly_admitted,
                }
            } else {
                FoundingCreateTreeMode::Inline
            };
            let (effects, has_siblings) = self
                .execute_founding_create_commit(spec, tree_mode, None, audit_context)
                .await?;
            return Ok((effects, has_siblings, false));
        }

        // Decision 9 Option A: refuse incompatible legacy invitees against the
        // founded group's capabilities BEFORE creating any group or consuming stock.
        self.runtime.validate_legacy_invitees_for_founded_group(
            &spec.request,
            &spec.options,
            &capable_members,
            &legacy_members,
        )?;

        let mut founding_admins = Vec::with_capacity(spec.request.initial_admins.len());
        let mut deferred_admins = Vec::new();
        for admin in &spec.request.initial_admins {
            let admin_hex = hex::encode(admin.as_slice());
            if *admin == creator_id || capable_accounts.contains(&admin_hex) {
                founding_admins.push(admin.clone());
            } else {
                deferred_admins.push(admin.clone());
            }
        }

        let mut founding_request = spec.request;
        founding_request.members = capable_members;
        founding_request.initial_admins = founding_admins;

        let smaller_decision = self
            .measure_founding_inline_needs_reference(&founding_request, &options)
            .await?;

        let mut legacy_kps = HashMap::new();
        for acct in &legacy_accounts {
            if let Some(kps) = kps_by_account.get(acct) {
                legacy_kps.insert(acct.clone(), kps.clone());
            }
        }
        let pending_plan = PendingFoundingInvitePlan {
            legacy_accounts,
            deferred_admins,
            legacy_kps,
        };

        let tree_mode = if smaller_decision.needs_external_tree() && all_siblings_capable {
            FoundingCreateTreeMode::Reference {
                endpoints: upload_endpoints,
                inline_explicitly_admitted: smaller_decision.inline_explicitly_admitted,
            }
        } else {
            FoundingCreateTreeMode::Inline
        };
        let (effects, has_siblings) = self
            .execute_founding_create_commit(
                FoundingCreateSpec {
                    request: founding_request,
                    ..spec
                },
                tree_mode,
                Some(&pending_plan),
                audit_context,
            )
            .await?;

        Ok((effects, has_siblings, true))
    }

    pub fn members(&self, group_id: &GroupId) -> Result<Vec<AppGroupMemberRecord>, AppError> {
        let profiles = self.app.profiles_by_id()?;
        self.members_with_profiles(group_id, &profiles)
    }

    /// The groups `GroupCoMembers` counts, read live as `group_co_members`
    /// read them before it answered from A: the saved group listing
    /// (`MarmotApp::groups`), the groups
    /// [`crate::runtime::group_contributes_co_members`] admits, in id order
    /// (mdk#3273 PR 4). It reads nothing A builds, so the oracle can check
    /// A's saved-row snapshot against it.
    pub(crate) fn co_member_groups(&self) -> Result<Vec<GroupId>, AppError> {
        let mut groups = Vec::new();
        for group in self.app.groups(&self.state.label)? {
            if !crate::runtime::group_contributes_co_members(&group) {
                continue;
            }
            groups.push(GroupId::new(hex::decode(&group.group_id_hex)?));
        }
        groups.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
        Ok(groups)
    }

    /// `GroupCoMembers` read live: every other account in `groups`, each
    /// read as the member read reads it. The worker hydrates the groups
    /// first; the oracle compares this with A's answer.
    pub(crate) fn co_members(&self, groups: &[GroupId]) -> Result<Vec<String>, AppError> {
        let local_account_id_hex = self
            .app
            .account_home()
            .account(&self.state.label)?
            .account_id_hex;
        let mut co_members = std::collections::BTreeSet::new();
        for group_id in groups {
            self.ensure_group(group_id)?;
            for (member_id, _) in crate::groups::member_accounts(&self.runtime.members(group_id)?) {
                let member_id_hex = hex::encode(member_id.as_slice());
                if member_id_hex != local_account_id_hex {
                    co_members.insert(member_id_hex);
                }
            }
        }
        Ok(co_members.into_iter().collect())
    }

    pub(crate) fn member_ids_page(
        &self,
        group_ids: &[GroupId],
    ) -> Result<Vec<crate::AppGroupMemberIds>, AppError> {
        group_ids
            .iter()
            .map(|group_id| {
                let group_id = &self.resolve_group_id(group_id)?;
                let group_record = self
                    .state_group_record(group_id)
                    .ok_or_else(|| AppError::UnknownGroup(hex::encode(group_id.as_slice())))?;
                let member_ids_hex =
                    crate::groups::member_accounts(&self.runtime.members(group_id)?)
                        .into_iter()
                        .map(|(member_id, _)| hex::encode(member_id.as_slice()))
                        .collect();
                Ok(crate::AppGroupMemberIds {
                    group_id_hex: hex::encode(group_id.as_slice()),
                    member_ids_hex,
                    admin_ids_hex: group_record.admin_policy.admins,
                })
            })
            .collect()
    }

    /// Build a group's member records against a caller-provided account-profile
    /// map, so a caller reading several groups loads the profiles once.
    fn members_with_profiles(
        &self,
        group_id: &GroupId,
        profiles: &HashMap<String, String>,
    ) -> Result<Vec<AppGroupMemberRecord>, AppError> {
        let group_id = &self.resolve_existing_group(group_id)?;
        self.members_with_profiles_unchecked(group_id, profiles)
    }

    fn members_with_profiles_unchecked(
        &self,
        group_id: &GroupId,
        profiles: &HashMap<String, String>,
    ) -> Result<Vec<AppGroupMemberRecord>, AppError> {
        Ok(
            crate::groups::member_accounts(&self.runtime.members(group_id)?)
                .into_iter()
                .map(|(member_id, device_count)| {
                    let member_id_hex = hex::encode(member_id.as_slice());
                    let account = profiles.get(&member_id_hex).cloned();
                    AppGroupMemberRecord {
                        member_id_hex,
                        local: account.is_some(),
                        account,
                        device_count,
                    }
                })
                .collect(),
        )
    }

    pub fn group_mls_state(&self, group_id: &GroupId) -> Result<AppGroupMlsState, AppError> {
        let group_id = &self.resolve_existing_group(group_id)?;
        self.group_mls_state_unchecked(group_id)
    }

    /// Builds one roster response from live group state and overlays the
    /// separately stored self-membership projection.
    ///
    /// This read path does not classify departures from roster contents.
    /// Legacy defaults are reconciled by the account-open backfill, while
    /// authenticated membership events own steady-state changes.
    pub(crate) fn group_roster_session(
        &self,
        group_id: &GroupId,
    ) -> Result<crate::groups::AppGroupRosterSession, AppError> {
        let group_id = &self.resolve_group_id(group_id)?;
        let group_id_hex = hex::encode(group_id.as_slice());
        let mut group_record = self
            .state
            .groups
            .get_hex(&group_id_hex)
            .cloned()
            .ok_or_else(|| AppError::UnknownGroup(group_id_hex))?;
        let profiles = self.app.profiles_by_id()?;
        let members = self.members_with_profiles_unchecked(group_id, &profiles)?;
        if let Some(membership) = self
            .app
            .stored_group_self_membership(&self.state.label, &group_record.group_id_hex)?
        {
            group_record.self_membership = membership;
        }
        let leave_request = cgka_traits::storage::LeaveRequestStorage::leave_request(
            &self.engine_storage,
            group_id,
        )?;
        group_record.stamp_leave_request(leave_request.as_ref());
        let wait = self.reinit_successor_wait(group_id, &self.runtime.group_record(group_id)?)?;
        group_record.stamp_reinit_successor_wait(wait.as_ref(), self.wall_now_seconds());
        let mls_state = self.group_mls_state_unchecked(group_id)?;
        Ok(crate::groups::AppGroupRosterSession {
            group_record,
            members,
            mls_state,
        })
    }

    /// `group`'s wait for its `ReInit` successor, as
    /// `SqliteAppStorage::reinit_successor_wait` reads it: its tombstone
    /// while no successor is recorded.
    pub(crate) fn reinit_successor_wait(
        &self,
        group_id: &GroupId,
        group: &cgka_traits::group::Group,
    ) -> Result<Option<storage_sqlite::StoredReInitSuccessorWait>, AppError> {
        let Some(tombstone) = group.reinitialized.clone() else {
            return Ok(None);
        };
        Ok(match self.runtime.reinit_successor(group_id)? {
            Some(_) => None,
            None => Some(tombstone.without_secrets().into()),
        })
    }

    fn group_mls_state_unchecked(&self, group_id: &GroupId) -> Result<AppGroupMlsState, AppError> {
        let group = self.runtime.group_record(group_id)?;
        let lifecycle_state = self
            .runtime
            .epoch_state(group_id)
            .as_ref()
            .map(cgka_traits::GroupLifecycleState::from)
            .map(Into::into)
            .unwrap_or_else(|| {
                if group.disbanded.is_some() {
                    crate::AppGroupLifecycleState::Disbanded
                } else if group.reinitialized.is_some() {
                    crate::AppGroupLifecycleState::Reinitialized
                } else if group.unrecoverable {
                    crate::AppGroupLifecycleState::Unrecoverable
                } else {
                    crate::AppGroupLifecycleState::Stable
                }
            });
        let disbanding_enabled = group
            .required_capabilities
            .app_components
            .contains(cgka_traits::app_components::GROUP_LIFECYCLE_COMPONENT_ID)
            && !group.is_terminal();
        let blockers: Vec<_> = if disbanding_enabled || group.is_terminal() {
            Vec::new()
        } else {
            self.runtime
                .disbanding_support_blockers(group_id)?
                .into_iter()
                .map(|account| (account, ()))
                .collect()
        };
        let has_disbanding_blockers = !blockers.is_empty();
        let is_admin = has_disbanding_blockers && self.account_is_admin(group_id)?;
        let (own_account, disbanding_blockers) =
            crate::groups::disclosed_blockers(blockers, &self.runtime.self_id(), is_admin);
        let own_account_blocks_disbanding = own_account.is_some();
        let disbanding_blockers = disbanding_blockers
            .into_iter()
            .map(|(account, ())| hex::encode(account.as_slice()))
            .collect();
        let ciphersuite = if group.disbanded.is_some() {
            0
        } else if let Some(tombstone) = group.reinitialized.as_ref() {
            tombstone.old_ciphersuite
        } else if group.removed {
            self.runtime.group_ciphersuite_id(group_id).unwrap_or(0)
        } else {
            self.runtime.group_ciphersuite_id(group_id)?
        };
        let encryption_status = if group.is_terminal() {
            crate::AppGroupEncryptionStatus::Unavailable
        } else {
            crate::AppGroupEncryptionStatus::from_live_ciphersuite(ciphersuite)
        };
        let leaf_count = u32::try_from(group.members.len()).unwrap_or(u32::MAX);
        Ok(AppGroupMlsState {
            group_id_hex: hex::encode(group_id.as_slice()),
            protocol_profile: group.protocol_profile.into(),
            lifecycle_state,
            epoch: group.epoch.0,
            ciphersuite,
            encryption_status,
            member_count: crate::groups::member_account_count(&group.members),
            leaf_count,
            unrecoverable: group.unrecoverable,
            convergence_parked: self.runtime.convergence_pass_parked(group_id)?,
            required_app_components: group
                .required_capabilities
                .app_components
                .ids
                .iter()
                .copied()
                .collect(),
            disbanding_enabled,
            disbanding: self.runtime.disbanding_in_progress(group_id)?,
            has_disbanding_blockers,
            own_account_blocks_disbanding,
            disbanding_blockers,
            disband_request: self.runtime.disband_request(group_id)?.map(Into::into),
        })
    }

    /// Stored groups that failed session-open hydration and were skipped so the
    /// rest of the account could open (mdk#151 / #417). The application
    /// reads this to surface a per-group recovery flow (mdk#426) — these
    /// groups are not in the live roster and otherwise vanish with no
    /// explanation. Each entry carries a coarse, privacy-safe recovery reason.
    pub fn quarantined_groups(&self) -> Vec<AppQuarantinedGroup> {
        self.runtime
            .quarantined_groups()
            .into_iter()
            .filter(|(group_id, _)| self.host_may_see_group(group_id))
            .map(|(group_id, reason)| AppQuarantinedGroup {
                group_id_hex: hex::encode(group_id.as_slice()),
                reason: reason.into(),
            })
            .collect()
    }

    /// Event projection reads a quarantined group best-effort: its components
    /// are unreadable until it rehydrates (mdk#2318).
    pub(crate) fn skips_quarantined_group_reads(&self, group_id: &GroupId) -> bool {
        #[cfg(test)]
        if self.strict_quarantined_group_reads {
            return false;
        }
        group_is_quarantined(&self.runtime, group_id)
    }

    /// Re-attempt hydration of a single quarantined group (mdk#426).
    ///
    /// This is the non-destructive, user-initiated recovery path for a
    /// transiently-bad group (e.g. a partial DB restore that has since
    /// completed). Returns `Ok(true)` if the group recovered and is now a live
    /// group, `Ok(false)` if it is still unhealthy and stays quarantined.
    /// Errors with `UnknownGroup` if the id is not currently quarantined.
    ///
    /// On success the engine queues a `GroupHydrationRecovered` event, so the
    /// caller should follow up with a sync/catch-up to surface the recovered
    /// group in chat-list projections.
    pub fn retry_hydrate_quarantined_group(
        &mut self,
        group_id: &GroupId,
    ) -> Result<bool, AppError> {
        let observed = self.app.inner.product_analytics.observed(
            crate::ProductFamily::Recovery,
            "hydration",
            crate::ProductUnit::Action,
        );
        let work = || -> Result<bool, AppError> {
            Ok(self.runtime.retry_hydrate_quarantined_group(group_id)?)
        };
        observed.run(work, marmot_observability::success_or_failure)
    }

    pub fn safe_export_secret(
        &mut self,
        group_id: &GroupId,
        component_id: cgka_traits::AppComponentId,
    ) -> Result<SecretBytes, AppError> {
        let group_id = &self.resolve_existing_group(group_id)?;
        Ok(self.runtime.safe_export_secret(group_id, component_id)?)
    }

    pub(crate) fn exporter_secret(
        &self,
        group_id: &GroupId,
        label: &str,
        length: usize,
    ) -> Result<SecretBytes, AppError> {
        let group_id = &self.resolve_existing_group(group_id)?;
        Ok(self.runtime.exporter_secret(group_id, label, length)?)
    }

    /// Invite `member_refs` into `group_id`.
    ///
    /// Invite eligible accounts from `member_refs` atomically in a single
    /// `Add` Commit without creating a durable batched plan.
    ///
    /// Because `GroupMemberResult<SendSummary>` cannot report per-batch
    /// execution failures (such as per-invitee `EventTooLarge`) or return a
    /// plan handle, invites whose `Add` Commit or inline Welcomes exceed relay
    /// limits—or that arrive while a durable invite plan is already active for
    /// `group_id`—refuse atomically rather than partially completing. Call
    /// [`Self::invite_members_with_plan`] for durable multi-batch execution,
    /// per-invitee failure reporting, and plan queueing.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn invite_members(
        &mut self,
        group_id: &GroupId,
        member_refs: &[&str],
    ) -> Result<crate::GroupMemberResult<SendSummary>, AppError> {
        Ok(self
            .invite_members_with_plan_optional_telemetry(
                group_id,
                member_refs,
                &[],
                crate::MemberResolutionPolicy::Partial,
                false,
                None,
            )
            .await?
            .result)
    }

    /// Invite `member_refs` into `group_id`, returning both the
    /// `GroupMemberResult<SendSummary>` and any created durable [`crate::AppInvitePlan`].
    ///
    /// Small invites whose single `Add` Commit and inline Welcomes fit relay
    /// limits execute on the direct single-Commit path without creating an
    /// invite plan row (`plan: None`). Larger, size-constrained, mixed-limit,
    /// or queued invites persist a durable multi-batch plan (`plan: Some(...)`)
    /// queryable via [`Self::invite_plans`] and [`Self::invite_plan`].
    #[cfg(any(test, feature = "test-support"))]
    pub async fn invite_members_with_plan(
        &mut self,
        group_id: &GroupId,
        member_refs: &[&str],
        initial_admin_refs: &[&str],
        member_resolution: crate::MemberResolutionPolicy,
    ) -> Result<crate::AppInviteMembersOutcome, AppError> {
        self.invite_members_with_plan_optional_telemetry(
            group_id,
            member_refs,
            initial_admin_refs,
            member_resolution,
            true,
            None,
        )
        .await
    }

    #[cfg(test)]
    pub(crate) async fn invite_members_with_telemetry(
        &mut self,
        group_id: &GroupId,
        member_refs: &[&str],
        initial_admin_refs: &[&str],
        member_resolution: crate::MemberResolutionPolicy,
        telemetry: &PerformanceRecorder,
    ) -> Result<crate::GroupMemberResult<SendSummary>, AppError> {
        Ok(self
            .invite_members_with_plan_optional_telemetry(
                group_id,
                member_refs,
                initial_admin_refs,
                member_resolution,
                false,
                Some(telemetry),
            )
            .await?
            .result)
    }

    pub(crate) async fn invite_members_with_plan_with_telemetry(
        &mut self,
        group_id: &GroupId,
        member_refs: &[&str],
        initial_admin_refs: &[&str],
        member_resolution: crate::MemberResolutionPolicy,
        telemetry: &PerformanceRecorder,
    ) -> Result<crate::AppInviteMembersOutcome, AppError> {
        self.invite_members_with_plan_optional_telemetry(
            group_id,
            member_refs,
            initial_admin_refs,
            member_resolution,
            true,
            Some(telemetry),
        )
        .await
    }

    pub(crate) async fn invite_members_atomic_with_telemetry(
        &mut self,
        group_id: &GroupId,
        member_refs: &[&str],
        initial_admin_refs: &[&str],
        member_resolution: crate::MemberResolutionPolicy,
        telemetry: &PerformanceRecorder,
    ) -> Result<crate::AppInviteMembersOutcome, AppError> {
        self.invite_members_with_plan_optional_telemetry(
            group_id,
            member_refs,
            initial_admin_refs,
            member_resolution,
            false,
            Some(telemetry),
        )
        .await
    }

    fn invite_audit_context(
        admins: &[cgka_traits::MemberId],
        accounts: usize,
    ) -> AuditEventContext {
        let mut fields = vec!["members"];
        let mut components = Vec::new();
        if !admins.is_empty() {
            fields.push("admins");
            components.push(GROUP_ADMIN_POLICY_COMPONENT_ID);
        }
        Self::local_human_action_context(
            "invite_members",
            fields,
            components,
            Some(accounts as u64),
        )
    }

    async fn invite_pre_send_sync(
        &mut self,
        group_id: &GroupId,
        telemetry: Option<&PerformanceRecorder>,
    ) -> Result<(), AppError> {
        let started_at = PerformanceTimer::start();
        let sync = self.sync_runtime_group_for_send(Some(group_id)).await;
        record_app_performance(
            telemetry,
            AppPerformanceOperation::GroupInvitePreSendSync,
            started_at.elapsed(),
            sync.is_ok(),
        );
        self.tolerate_pre_send_sync_failure("invite_members", sync)
    }

    pub(crate) async fn invite_members_with_plan_optional_telemetry(
        &mut self,
        group_id: &GroupId,
        member_refs: &[&str],
        initial_admin_refs: &[&str],
        member_resolution: crate::MemberResolutionPolicy,
        allow_durable_plan: bool,
        telemetry: Option<&PerformanceRecorder>,
    ) -> Result<crate::AppInviteMembersOutcome, AppError> {
        let group_id = &self.resolve_existing_group(group_id)?;
        let has_active_plan = self.has_active_invite_plan_for_group(group_id)?;
        if allow_durable_plan && has_active_plan {
            self.require_active_group(group_id)?;
        } else {
            self.ensure_group_commit_admitted(group_id)?;
            if !allow_durable_plan && has_active_plan {
                return Err(AppError::GroupCommitPending(hex::encode(
                    group_id.as_slice(),
                )));
            }
        }

        let requested_members = member_refs
            .iter()
            .map(|member| self.app.member_id(member))
            .collect::<Result<HashSet<_>, _>>()?;
        let inviter = self.app.member_id(&self.state.label)?;
        if requested_members.contains(&inviter) {
            return Err(AppError::GroupInviteIncludesInviter);
        }
        let mut initial_admins = initial_admin_refs
            .iter()
            .map(|admin| self.app.member_id(admin))
            .collect::<Result<Vec<_>, _>>()?;
        if !initial_admins.is_empty() {
            let current_members = self.runtime.members(group_id)?;
            if initial_admins.iter().any(|admin| {
                !requested_members.contains(admin)
                    || current_members.iter().any(|member| &member.id == admin)
            }) {
                return Err(marmot_session::SessionError::from(EngineError::Other(
                    "initial admin must be among the invited members".into(),
                ))
                .into());
            }
        }
        let authority = self
            .runtime
            .group_authority_view()
            .with_group_authority_snapshot(group_id, |_, authority| Ok::<_, AppError>(authority))?;
        if !authority.facts.is_admin {
            return Err(
                marmot_session::SessionError::from(EngineError::NotGroupAdmin {
                    group_id: group_id.clone(),
                })
                .into(),
            );
        }

        let key_package_started_at = PerformanceTimer::start();
        let requirements = self
            .runtime
            .invite_key_package_requirements(group_id)
            .map_err(marmot_session::SessionError::from)?;
        let resolution = self.lane_step(crate::RuntimePerformanceOperation::KeyPackageResolution);
        let key_packages = self
            .app
            .directory()
            .resolve_compatible_member_key_packages(
                member_refs
                    .iter()
                    .map(|member| (*member).to_owned())
                    .collect(),
                &requirements,
                nostr_directory::MemberResolutionPurpose::Commit,
                member_resolution,
            )
            .await;
        resolution.finish(&key_packages);
        record_app_performance(
            telemetry,
            AppPerformanceOperation::GroupInviteKeyPackageLookup,
            key_package_started_at.elapsed(),
            key_packages.is_ok(),
        );
        let nostr_directory::ResolvedMemberKeyPackages {
            mut key_packages,
            mut member_outcomes,
            stats,
        } = key_packages?;
        self.record_key_package_read_coverage(stats.key_package_reads);
        if self.check_selected_pq_keys(&mut key_packages, &mut member_outcomes)?
            && member_resolution == nostr_directory::MemberResolutionPolicy::Atomic
        {
            return Err(AppError::PeerPqKeyUnconfirmed);
        }
        if !member_refs.is_empty() && key_packages.is_empty() {
            return Ok(crate::AppInviteMembersOutcome {
                result: crate::GroupMemberResult {
                    operation: None,
                    member_outcomes,
                },
                plan: None,
            });
        }
        if !initial_admins.is_empty() {
            let selected_accounts = member_outcomes
                .iter()
                .filter(|outcome| outcome.status == crate::MemberResolutionStatus::Selected)
                .map(|outcome| outcome.account_id_hex.as_str())
                .collect::<HashSet<_>>();
            initial_admins
                .retain(|admin| selected_accounts.contains(hex::encode(admin.as_slice()).as_str()));
        }

        let routing_refresh_started_at = PerformanceTimer::start();
        let routing_refresh = self.refresh_routing();
        record_app_performance(
            telemetry,
            AppPerformanceOperation::GroupInviteRoutingRefresh,
            routing_refresh_started_at.elapsed(),
            routing_refresh.is_ok(),
        );
        routing_refresh?;

        // The people invited, not their devices' KeyPackages.
        let selected_count = member_outcomes
            .iter()
            .filter(|outcome| outcome.status == crate::MemberResolutionStatus::Selected)
            .count();
        let audit_context = Self::invite_audit_context(&initial_admins, selected_count);
        self.invite_pre_send_sync(group_id, telemetry).await?;

        let result = match if allow_durable_plan {
            self.maybe_plan_durable_invite(
                group_id,
                &initial_admins,
                &key_packages,
                &member_outcomes,
                has_active_plan,
            )
            .await?
        } else {
            let all_capable = self.account_supports_ratchet_tree_reference(&key_packages)?;
            let exceeds = if all_capable {
                self.inline_invite_needs_reference_mode(group_id, &key_packages, &initial_admins)
                    .await?
                    .needs_external_tree()
            } else {
                false
            };
            let mode = if all_capable && exceeds {
                cgka_traits::ratchet_tree_reference::OutboundRatchetTreeMode::ExternalReference
            } else {
                cgka_traits::ratchet_tree_reference::OutboundRatchetTreeMode::Inline
            };
            invite_plans::InviteExecutionPlan::SingleCommit(mode)
        } {
            invite_plans::InviteExecutionPlan::DurablePlan {
                batches,
                initial_kps,
            } => {
                self.start_and_run_durable_invite_plan(
                    group_id,
                    initial_admins,
                    member_outcomes,
                    batches,
                    initial_kps,
                    has_active_plan,
                    telemetry,
                )
                .await
            }
            invite_plans::InviteExecutionPlan::SingleCommit(ratchet_tree_mode) => {
                // Preserve key packages across the fast path only when durable
                // planning is enabled and multiple accounts are selected so an
                // unexpected runtime EventTooLarge can bisect cleanly.
                let fallback_inputs = (allow_durable_plan && selected_count > 1)
                    .then(|| (key_packages.clone(), initial_admins.clone()));

                match self
                    .stage_and_publish_invite_commit_with_mode(
                        group_id,
                        key_packages,
                        initial_admins,
                        ratchet_tree_mode,
                        &audit_context,
                        telemetry,
                        |_| Ok(()),
                    )
                    .await?
                {
                    invite_plans::StagedInviteCommitOutcome::Queued(summary) => {
                        Ok(crate::AppInviteMembersOutcome {
                            result: crate::GroupMemberResult {
                                operation: Some(summary),
                                member_outcomes,
                            },
                            plan: None,
                        })
                    }
                    invite_plans::StagedInviteCommitOutcome::PublishFailed {
                        ref commit_id_hex,
                        error,
                    } if self.invite_plan_commit_is_still_pending(group_id, commit_id_hex)? => {
                        return Err(error);
                    }
                    invite_plans::StagedInviteCommitOutcome::PublishFailed { error, .. }
                    | invite_plans::StagedInviteCommitOutcome::Refused(error) => {
                        self.finish_or_bisect_fast_path_refusal(
                            group_id,
                            error,
                            fallback_inputs,
                            member_outcomes,
                            has_active_plan,
                            telemetry,
                        )
                        .await
                    }
                    invite_plans::StagedInviteCommitOutcome::HeldUnresolved {
                        effects,
                        summary,
                    }
                    | invite_plans::StagedInviteCommitOutcome::Published {
                        effects, summary, ..
                    } => {
                        self.finish_confirmed_invite_local_side_effects(
                            group_id,
                            &audit_context,
                            &effects,
                            telemetry,
                        );
                        self.emit_group_invite_notification_with_telemetry(group_id, telemetry)
                            .await;
                        Ok(crate::AppInviteMembersOutcome {
                            result: crate::GroupMemberResult {
                                operation: Some(summary),
                                member_outcomes,
                            },
                            plan: None,
                        })
                    }
                }
            }
        }?;
        // For direct `AppClient` callers without an account worker (`telemetry.is_none()`),
        // flush owed Welcomes now just as the original `invite_members` did (mdk#2726).
        if telemetry.is_none()
            && result.result.operation.as_ref().is_some_and(|operation| {
                operation.accept_disposition == cgka_traits::SendAcceptDisposition::Published
                    || operation.published > 0
            })
        {
            let _ = self.drive_unpublished_welcome_delivery(None).await;
        }
        Ok(result)
    }

    pub async fn remove_members(
        &mut self,
        group_id: &GroupId,
        member_refs: &[&str],
    ) -> Result<SendSummary, AppError> {
        self.group_action("remove_members")
            .run_async(
                boxed(move || async move {
                    let group_id = &self.resolve_existing_group(group_id)?;
                    self.ensure_group_commit_admitted(group_id)?;
                    let mut members = Vec::with_capacity(member_refs.len());
                    for member in member_refs {
                        members.push(self.app.member_id(member)?);
                    }
                    let audit_context = Self::local_human_action_context(
                        "remove_members",
                        vec!["members"],
                        Vec::new(),
                        Some(member_refs.len() as u64),
                    );
                    let target_hexes = members
                        .iter()
                        .map(|member| hex::encode(member.as_slice()))
                        .collect::<Vec<_>>();

                    self.sync_runtime_groups_for_send("remove_members", Some(group_id))
                        .await?;
                    let wake_snapshot =
                        self.snapshot_group_push_tokens_for_members(group_id, &target_hexes);
                    let effects = self
                        .send_group_change(
                            group_id,
                            SendIntent::RemoveMembers {
                                group_id: group_id.clone(),
                                members,
                            },
                            audit_context,
                        )
                        .await?;
                    self.refresh_group(group_id);
                    self.cleanup_stale_push_tokens_best_effort(group_id);
                    self.save_state_with_pending_local_group_deletion_frontier_clears()?;
                    self.publish_targeted_group_state_wake_best_effort(
                        group_id,
                        wake_snapshot,
                        &effects.events,
                    )
                    .await;
                    Ok(send_summary_from_effects(&effects))
                }),
                marmot_observability::success_or_failure,
            )
            .await
    }

    pub async fn leave_group(&mut self, group_id: &GroupId) -> Result<SendSummary, AppError> {
        self.leave_group_for_reason(group_id, AccountLeaveReason::User)
            .await
    }

    /// Leave `group_id` while signing out. Where its account is an active
    /// admin and another account is too, it sends `StepDownAndLeave`: the
    /// engine records the leave, then steps the account down and leaves.
    /// Anywhere else its account is an active admin it keeps its leaf and
    /// says why. A chat this device is already leaving gets nothing new: its
    /// leave request carries the leave, and the sign-out waits for it as for
    /// one it records (mdk#2818).
    pub(crate) async fn leave_group_for_sign_out(
        &mut self,
        group_id: &GroupId,
    ) -> Result<sign_out::SignOutLeave, AppError> {
        let group_id = &self.resolve_existing_group(group_id)?;
        if self
            .runtime
            .leave_in_progress(group_id)
            .map_err(marmot_session::SessionError::from)?
        {
            return Ok(sign_out::SignOutLeave::Recorded);
        }
        let reason = match self.sign_out_admin_keep(group_id)? {
            None => AccountLeaveReason::SignOut,
            // A device removed while it signs out sends only its SelfRemoves
            // (D67), so it cannot step down.
            Some(sign_out::SignOutAdminKeep::Admin) if !self.removed_while_signing_out()? => {
                AccountLeaveReason::SignOutAsAdmin
            }
            Some(kept) => return Ok(sign_out::SignOutLeave::Kept(kept)),
        };
        let summary = self.leave_group_for_reason(group_id, reason).await?;
        Ok(match reason {
            AccountLeaveReason::SignOutAsAdmin => sign_out::SignOutLeave::Recorded,
            AccountLeaveReason::SignOut
                if summary.accept_disposition
                    == cgka_traits::SendAcceptDisposition::AcceptedPending =>
            {
                sign_out::SignOutLeave::Unfinished
            }
            _ => sign_out::SignOutLeave::Left,
        })
    }

    /// Cancel a blocked leave on this device (mdk#3014, D116). The engine
    /// re-checks that the leave is blocked and refuses anything else with
    /// `LeaveNotBlocked`. Leave records `Left` once its SelfRemove publishes,
    /// but a blocked leave never removed this account, so the chat reads as
    /// joined again. Work queued before the leave drains on the next pass.
    ///
    /// The engine step is the durable one. Membership is then restored the
    /// way a reopen repairs a departed copy whose leaf is still active
    /// (`reconcile_canonical_self_membership`), so if this write fails the
    /// next account open finishes it.
    pub fn cancel_leave(&mut self, group_id: &GroupId) -> Result<(), AppError> {
        let group_id = &self.resolve_existing_group(group_id)?;
        if self
            .runtime
            .leave_in_progress(group_id)
            .map_err(marmot_session::SessionError::from)?
            && self.app.queue_current_push_registration_share_for_group(
                &self.state.label,
                &hex::encode(group_id.as_slice()),
            )?
        {
            self.push_registration_share_queued = true;
        }
        self.runtime.cancel_leave(group_id)?;
        self.pending_convergence_groups.insert(group_id.clone());
        self.reconcile_canonical_self_membership(group_id)?;
        Ok(())
    }

    /// Dismiss the "successor group not received" notice of a reinitialized
    /// group (`features/group-reinit.md`): the engine erases its resumption
    /// secret and unused `ReInit` offers now, so the successor can no longer
    /// be joined and an ordinary invitation can bring the account back. Takes
    /// the reinitialized group's own id, never resolved to a successor: a
    /// group whose successor joined has nothing to dismiss. The engine
    /// refuses a group that was not reinitialized.
    pub fn dismiss_reinit_successor_notice(&mut self, group_id: &GroupId) -> Result<(), AppError> {
        self.ensure_group(group_id)?;
        self.runtime.dismiss_reinit_predecessor(group_id)?;
        let group_id_hex = hex::encode(group_id.as_slice());
        if self
            .app
            .account_storage(&self.state.label)?
            .app_storage()
            .mark_group_reinit_dismissed(&group_id_hex)?
        {
            self.app.invalidate_chat_list_projection(&self.state.label);
        }
        Ok(())
    }

    async fn leave_group_for_reason(
        &mut self,
        group_id: &GroupId,
        reason: AccountLeaveReason<'_>,
    ) -> Result<SendSummary, AppError> {
        self.group_action("leave")
            .run_async(
                boxed(move || async move {
                    let group_id = &self.resolve_group_id(group_id)?;
                    let audit_context = Self::local_human_action_context(
                        "leave_group",
                        vec!["membership"],
                        Vec::new(),
                        Some(1),
                    );
                    self.leave_group_with_audit_context(group_id, audit_context, reason)
                        .await
                }),
                marmot_observability::success_or_failure,
            )
            .await
    }

    /// Atomically install lifecycle-v1 and make it required for this group.
    pub async fn enable_group_disbanding(
        &mut self,
        group_id: &GroupId,
    ) -> Result<SendSummary, AppError> {
        let group_id = &self.resolve_existing_group(group_id)?;
        self.ensure_group_commit_admitted(group_id)?;
        let audit_context = Self::local_human_action_context(
            "enable_group_disbanding",
            vec!["lifecycle"],
            vec![
                cgka_traits::app_components::APP_COMPONENTS_COMPONENT_ID,
                cgka_traits::app_components::GROUP_LIFECYCLE_COMPONENT_ID,
            ],
            None,
        );
        self.sync_runtime_groups_for_send("enable_group_disbanding", Some(group_id))
            .await?;
        let effects = self
            .send_group_change(
                group_id,
                SendIntent::EnableDisbanding {
                    group_id: group_id.clone(),
                },
                audit_context,
            )
            .await?;
        self.refresh_and_save_group(group_id)?;
        // Enabling lifecycle-v1 changes eligibility, not group history. It
        // intentionally emits no kind-1210 system row.
        Ok(send_summary_from_effects(&effects))
    }

    /// What turning on account-devices in `group_id` waits on, as this
    /// account may be told: the group's reason, whether its own devices hold
    /// activation back, and, for an active admin only, every account that
    /// does. An advisory read for offering the action;
    /// [`Self::enable_account_devices`] checks again on the state its Commit
    /// is prepared on.
    pub fn account_devices_activation(
        &self,
        group_id: &GroupId,
    ) -> Result<crate::AppAccountDevicesReadiness, AppError> {
        let group_id = &self.resolve_existing_group(group_id)?;
        let activation = self
            .runtime
            .account_devices_activation_refusal(group_id)?
            .into();
        let blockers: Vec<_> = self
            .runtime
            .account_devices_activation_blockers(group_id)?
            .into_iter()
            .filter_map(|(account, reason)| {
                Some((
                    account,
                    crate::AppAccountDevicesBlock::from_refusal(reason)?,
                ))
            })
            .collect();
        let is_admin = !blockers.is_empty() && self.account_is_admin(group_id)?;
        let (own_account, blocking_accounts) =
            crate::groups::disclosed_blockers(blockers, &self.runtime.self_id(), is_admin);
        Ok(crate::AppAccountDevicesReadiness {
            activation,
            own_account,
            blocking_accounts: blocking_accounts
                .into_iter()
                .map(|(account, block)| crate::AppAccountDevicesBlocker {
                    account_id_hex: hex::encode(account.as_slice()),
                    block,
                })
                .collect(),
        })
    }

    /// Require `marmot.group.account-devices.v1` in one admin Commit, because
    /// the user asked rather than waiting for maintenance to turn it on after
    /// its random delay (`marmot_session`'s automatic activation, on while
    /// device groups are). Refused before anything is
    /// published unless [`Self::account_devices_activation`] would say
    /// `Eligible`.
    pub async fn enable_account_devices(
        &mut self,
        group_id: &GroupId,
    ) -> Result<SendSummary, AppError> {
        let group_id = &self.resolve_existing_group(group_id)?;
        self.ensure_group_commit_admitted(group_id)?;
        let audit_context = Self::local_human_action_context(
            "enable_account_devices",
            vec!["app_components"],
            vec![
                cgka_traits::app_components::APP_COMPONENTS_COMPONENT_ID,
                cgka_traits::app_components::ACCOUNT_DEVICES_COMPONENT_ID,
            ],
            None,
        );
        self.sync_runtime_groups_for_send("enable_account_devices", Some(group_id))
            .await?;
        let effects = self
            .send_group_change(
                group_id,
                SendIntent::EnableAccountDevices {
                    group_id: group_id.clone(),
                },
                audit_context,
            )
            .await?;
        self.refresh_and_save_group(group_id)?;
        // Like enabling disbanding, this changes what the group allows, not
        // its history, so it emits no kind-1210 system row.
        Ok(send_summary_from_effects(&effects))
    }

    /// Persist the irreversible request and return without waiting for the
    /// disband Commit or its mandatory convergence pass.
    pub async fn disband_group(
        &mut self,
        group_id: &GroupId,
    ) -> Result<AppDisbandRequest, AppError> {
        self.group_action("disband")
            .run_async(
                boxed(move || async move {
                    let group_id = &self.resolve_existing_group(group_id)?;
                    self.ensure_group_change_admitted(group_id)?;
                    let audit_context = Self::local_human_action_context(
                        "disband_group",
                        vec!["lifecycle", "membership", "admins"],
                        vec![
                            cgka_traits::app_components::GROUP_LIFECYCLE_COMPONENT_ID,
                            cgka_traits::app_components::GROUP_ADMIN_POLICY_COMPONENT_ID,
                        ],
                        None,
                    );
                    self.sync_runtime_groups_for_send("disband_group", Some(group_id))
                        .await?;
                    let effects = self
                        .runtime
                        .send_host_change_with_audit_context(
                            SendIntent::Disband {
                                group_id: group_id.clone(),
                            },
                            audit_context,
                        )
                        .await?;
                    let _ = self.note_local_sibling_recovery_baseline_mutated(group_id, false);
                    self.remember_published_reports(&effects);
                    if let Err(error) = self
                        .app
                        .delete_message_draft(&self.state.label, &hex::encode(group_id.as_slice()))
                    {
                        // The irreversible engine request is already durable. Treat draft
                        // cleanup like the other repairable post-canonical projections:
                        // report success for the request and reconcile local UI state on
                        // the next account mutation/open rather than inviting a retry.
                        tracing::warn!(
                            target: "marmot_app::client",
                            method = "disband_group",
                            error_kind = error.privacy_safe_kind(),
                            "durable disband request outpaced composer draft cleanup"
                        );
                    }
                    self.save_state_with_pending_local_group_deletion_frontier_clears()?;
                    self.runtime
                        .disband_request(group_id)?
                        .map(Into::into)
                        .ok_or_else(|| AppError::UnknownGroup(hex::encode(group_id.as_slice())))
                }),
                marmot_observability::success_or_failure,
            )
            .await
    }

    pub fn acknowledge_disband_failure(&mut self, group_id: &GroupId) -> Result<bool, AppError> {
        let group_id = &self.resolve_existing_group(group_id)?;
        Ok(self.runtime.acknowledge_disband_failure(group_id)?)
    }

    /// Forget a group on this account-device without publishing a leave.
    /// Old Welcomes stay rejected; a valid invitation created strictly after
    /// this reset can join the same MLS group id with fresh state. Passing any
    /// group id in a stitched `ReInit` lineage chain resolves to the head and
    /// forgets the entire chain locally.
    pub async fn forget_group_local(&mut self, group_id: &GroupId) -> Result<bool, AppError> {
        let slot = Arc::clone(&self.app.inner.forget_slots)
            .acquire_owned()
            .await
            .expect("forget slots are never closed");
        let selection = self.runtime.pause_welcome_starts_for_forget().await;
        let (changed, chain_ids, chain_hex) = crate::runtime::run_blocking_in_place(|| {
            let head = self
                .app
                .resolve_reinit_lineage_head_group_id_rw(&self.state.label, group_id)?;
            let chain_ordered = self.resolve_group_chain_hex(&head)?;
            let mut chain_ids = Vec::with_capacity(chain_ordered.len());
            chain_ids.push(head);
            for hop_hex in chain_ordered.iter().rev() {
                if let Ok(bytes) = hex::decode(hop_hex) {
                    let hop = GroupId::new(bytes);
                    if !chain_ids.contains(&hop) {
                        chain_ids.push(hop);
                    }
                }
            }
            let chain_hex = chain_ordered.into_iter().collect::<HashSet<_>>();
            let changed = self
                .runtime
                .forget_group_chain_local(&chain_ids[0], &chain_ids[1..])?;
            Ok::<_, AppError>((changed, chain_ids, chain_hex))
        })?;
        drop(selection);
        drop(slot);
        self.state
            .groups
            .retain(|group| !chain_hex.contains(&group.group_id_hex));
        for hop in &chain_ids {
            self.routing.replace_group_routes(hop, Vec::new());
            self.history_recovery.forget_recovery_status_update(hop);
            self.announced_convergence_parks.remove(hop);
            self.pending_convergence_park_notices.remove(hop);
            self.pending_superseded_change_events
                .retain(|event| &event.group_id != hop);
            if self
                .unpublished_welcome_delivery
                .as_ref()
                .is_some_and(|work| &work.group_id == hop)
            {
                self.unpublished_welcome_delivery = None;
            }
            self.history_recovery.forget_epoch_gap(hop);
            self.pending_convergence_groups.remove(hop);
            self.forget_pending_effect_projections(hop);
            self.pending_push_leaf_reconciliations.remove(hop);
            self.pending_push_v2_leaf_reconciliations.remove(hop);
            self.pending_member_add_push_shares.remove(hop);
            self.pending_own_add_push_snapshots.remove(hop);
            self.history_recovery.forget_settled_recovery_copy(hop);
            self.forget_push_gossip_memory_for_group(hop);
            self.sibling_add_retries.forget_chat(hop);
        }
        for group_hex in &chain_hex {
            self.push_snapshot_due_at_ms
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .retain(|(group, _), _| group != group_hex);
            self.clear_pending_group_projection(group_hex);
            self.encrypted_media_not_required_epochs.remove(group_hex);
        }
        self.group_facts
            .retain(|group_id| !chain_ids.contains(group_id));
        self.clear_pending_chain_projections(&chain_hex, changed);
        self.pending_welcome_delivery_events
            .retain(|event| !chain_hex.contains(&event.group_id_hex));
        self.app
            .inner
            .presentation_signals
            .wake_account(&self.state.label);
        // Deletion already committed. A failed transport refresh must not make
        // the caller believe the group still exists; ordinary maintenance retries.
        if self.sync_runtime_groups().await.is_err() {
            tracing::warn!(target: "marmot_app::client", method = "forget_group_local",
                "forgotten group subscription cleanup remains pending");
        }
        if changed {
            self.key_package_lifecycle_changed = true;
        }
        Ok(changed)
    }

    pub(crate) fn is_group_forgotten(&self, group_id: &GroupId) -> Result<bool, AppError> {
        use cgka_traits::storage::GroupStorage;
        let group_id = &self.resolve_group_id(group_id)?;
        Ok(self.account_storage()?.is_group_forgotten(group_id)?)
    }

    /// Delete only this group's app-local data. This intentionally does not send
    /// an MLS leave and does not delete the stored MLS/OpenMLS group state; a
    /// future fresh group delivery can recreate the chat-list projection.
    ///
    /// The live transport route is removed and synced before the DB wipe so no
    /// delivery races the deletion transaction, then the current route is
    /// restored without restoring the projection. The durable deletion frontier
    /// filters historical replay until a strictly newer app message arrives.
    pub async fn delete_group_local(&mut self, group_id: &GroupId) -> Result<bool, AppError> {
        self.group_action("delete")
            .run_async(
                boxed(move || async move {
                    let group_id = &self.resolve_group_id(group_id)?;
                    if self.runtime.disbanding_in_progress(group_id)? {
                        return Err(AppError::GroupDisbanding(hex::encode(group_id.as_slice())));
                    }
                    // A local wipe removes this group's transport route. Any already-durable
                    // removal, and any pending share that restores a token retired by this
                    // device's own removal, must publish first; ordinary pending shares are
                    // wiped without blocking local deletion.
                    self.drain_existing_push_registration_removals_for_group(group_id)
                        .await?;
                    let group_id_hex = hex::encode(group_id.as_slice());
                    let chain_hex = self
                        .resolve_group_chain_hex(group_id)?
                        .into_iter()
                        .collect::<HashSet<_>>();
                    let original_groups = self.state.groups.clone();
                    let original_routing = self.routing.snapshot();
                    let was_live = original_groups
                        .iter()
                        .any(|group| chain_hex.contains(&group.group_id_hex));

                    if was_live {
                        self.state
                            .groups
                            .retain(|group| !chain_hex.contains(&group.group_id_hex));
                        if let Err(error) = self.refresh_routing() {
                            self.restore_local_group_after_failed_delete(
                                original_groups,
                                original_routing.clone(),
                                false,
                            )
                            .await;
                            return Err(error);
                        }
                        if let Err(error) = self.sync_runtime_groups().await {
                            self.restore_local_group_after_failed_delete(
                                original_groups,
                                original_routing.clone(),
                                true,
                            )
                            .await;
                            return Err(error);
                        }
                    }

                    let result = match self
                        .app
                        .delete_group_local_data(&self.state.label, &group_id_hex)
                    {
                        Ok(result) => result,
                        Err(error) => {
                            if was_live {
                                self.restore_local_group_after_failed_delete(
                                    original_groups,
                                    original_routing,
                                    true,
                                )
                                .await;
                            }
                            return Err(error);
                        }
                    };
                    // A committed deletion supersedes every previously admitted projection
                    // for this group, including a cached decision to cross an older frontier.
                    for hop in chain_hex
                        .iter()
                        .filter_map(|hop| hex::decode(hop).ok().map(GroupId::new))
                    {
                        self.forget_pending_effect_projections(&hop);
                    }
                    for hop_hex in &chain_hex {
                        self.clear_pending_group_projection(hop_hex);
                    }
                    self.clear_pending_chain_projections(&chain_hex, result);
                    if was_live {
                        // The wipe has committed. Route restoration is a best-effort
                        // post-success step: a transient adapter failure must not report
                        // the durable delete as failed. Startup reconciliation retries it.
                        match self.ensure_local_deleted_group_route(group_id) {
                            Ok(true) => {
                                if let Err(error) = self.sync_runtime_groups().await {
                                    tracing::warn!(
                                        target: "marmot_app::client",
                                        method = "delete_group_local",
                                        error_kind = error.privacy_safe_kind(),
                                        "local-delete route restoration remains pending",
                                    );
                                }
                            }
                            Ok(false) => {}
                            Err(error) => {
                                tracing::warn!(
                                    target: "marmot_app::client",
                                    method = "delete_group_local",
                                    error_kind = error.privacy_safe_kind(),
                                    "local-delete route restoration remains pending",
                                );
                            }
                        }
                    }
                    Ok(was_live || result)
                }),
                marmot_observability::success_or_failure,
            )
            .await
    }

    fn clear_pending_group_projection(&mut self, group_hex: &str) {
        self.pending_group_projection_updates.remove(group_hex);
        self.pending_local_group_deletion_frontier_clears
            .remove(group_hex);
    }

    fn clear_pending_chain_projections(&mut self, chain_hex: &HashSet<String>, changed: bool) {
        self.pending_projection_updates
            .retain(|update| !chain_hex.contains(&update.group_id_hex));
        self.pending_stitch_projection_updates
            .retain(|update| !chain_hex.contains(&update.group_id_hex));
        self.pending_stitch_retire_hops
            .retain(|hop| !chain_hex.contains(hop));
        self.pending_stitch_reinit_system_rows
            .retain(|edge| !chain_hex.contains(&edge.predecessor_group_id_hex));
        self.pending_stitch_head_syncs
            .retain(|hop| !chain_hex.contains(hop));
        if changed {
            self.reinit_lineage_revision = self.reinit_lineage_revision.wrapping_add(1);
            self.app
                .inner
                .reinit_lineage_generation
                .fetch_add(1, std::sync::atomic::Ordering::Release);
        }
    }

    async fn restore_local_group_after_failed_delete(
        &mut self,
        original_groups: crate::group_mirror::GroupMirror,
        original_routing: AppRoutingState,
        sync_transport: bool,
    ) {
        self.state.groups.restore(original_groups);
        self.routing.replace(original_routing);
        if sync_transport && let Err(error) = self.sync_runtime_groups().await {
            tracing::warn!(
                target: "marmot_app::client",
                method = "restore_local_group_after_failed_delete",
                error_kind = error.privacy_safe_kind(),
                "failed local-delete transport compensation remains pending",
            );
        }
    }

    async fn leave_group_with_audit_context(
        &mut self,
        group_id: &GroupId,
        audit_context: AuditEventContext,
        reason: AccountLeaveReason<'_>,
    ) -> Result<SendSummary, AppError> {
        self.ensure_group(group_id)?;
        let initially_admin = self.leave_steps_admin_down(group_id, reason)?;
        if initially_admin {
            self.ensure_group_change_admitted(group_id)?;
        } else if matches!(reason, AccountLeaveReason::User) {
            // A member's leave is a SelfRemove, which the engine prepares only
            // in a stable epoch, so the host's leave or decline fails typed
            // behind a pending commit (mdk#2332). Sign-out reports the
            // engine's refusal as a leave failure, and a received decline
            // waits for a quiet group before it gets here.
            self.ensure_no_pending_commit(group_id)?;
        }
        let local_invitation = if matches!(reason, AccountLeaveReason::User) {
            self.record_user_leave_decision(group_id)?
        } else {
            None
        };
        let invitation = match reason {
            AccountLeaveReason::ReceivedDecline(decision) => Some(decision),
            _ => local_invitation.as_ref(),
        };
        if let Some(invitation) = invitation
            && !self.invitation_decline_is_current(invitation)?
        {
            return Err(AppError::DeviceGroupRefused("invitation_decision_changed"));
        }

        // Once the MLS leave commits we can no longer author an in-group token
        // removal. Atomically queue the removal and compensating share, then
        // drain only the removal first; if the leave later fails, the
        // compensating share is already durable in storage. A device removed
        // while it signs out sends only its SelfRemove (mdk#2628 D67).
        let sign_out_step = self.sign_out_step_permit()?;
        let removed_while_signing_out = sign_out_step.held();
        let pre_departure_compensation = if removed_while_signing_out {
            None
        } else {
            self.drain_push_registration_removal_before_departure(group_id)
                .await?
        };
        let effects = match async {
            self.sync_runtime_groups_for_send("leave_group", Some(group_id))
                .await?;
            if let Some(invitation) = invitation
                && !self.invitation_decline_is_current(invitation)?
            {
                return Err(AppError::DeviceGroupRefused("invitation_decision_changed"));
            }
            let became_admin = !initially_admin && self.leave_steps_admin_down(group_id, reason)?;
            if became_admin {
                self.ensure_group_change_admitted(group_id)?;
            }
            // An admin's Leave (D99) hands its step-down to the engine, which
            // records the leave before publishing anything and then stages
            // the step-down and the SelfRemove, so no failure between the two
            // leaves the account demoted with no leave (mdk#3014). Otherwise a
            // pending admin update may put this intent in the ordinary durable
            // queue. Only native preparation can create SelfRemove, after its
            // selected admin policy permits it.
            let intent = if initially_admin || became_admin {
                SendIntent::StepDownAndLeave {
                    group_id: group_id.clone(),
                }
            } else {
                SendIntent::Leave {
                    group_id: group_id.clone(),
                }
            };
            let effects = sign_out_step
                .run(|| {
                    self.runtime
                        .send_host_change_with_audit_context(intent, audit_context.clone())
                })
                .await?;
            let _ = self.note_local_sibling_recovery_baseline_mutated(group_id, false);
            self.observe_recovery_evidence_then_fail_if_publish_failed(&effects)
                .await?;
            Ok::<_, AppError>(effects)
        }
        .await
        {
            Ok(effects) => effects,
            Err(err) => {
                if let Some(comp) = pre_departure_compensation.as_ref() {
                    if self.runtime.leave_in_progress(group_id).unwrap_or(false) {
                        // The engine durably recorded the departure before the
                        // publish failed; clear the compensating share so retry
                        // neither spins nor resurrects the token while leaving.
                        self.finish_pre_departure_push_share_best_effort(
                            &hex::encode(group_id.as_slice()),
                            comp,
                            true,
                            false,
                        );
                    } else if self.push_gossip_held()
                        || self
                            .retry_pending_push_registration_shares_best_effort()
                            .await
                    {
                        self.push_registration_share_queued = true;
                    }
                }
                return Err(err);
            }
        };
        let summary = if matches!(reason, AccountLeaveReason::SignOut) {
            sign_out::member_leave_send_summary(&effects)
        } else {
            send_summary_from_effects(&effects)
        };
        let queued_for_sign_out = matches!(reason, AccountLeaveReason::SignOut)
            && summary.accept_disposition == cgka_traits::SendAcceptDisposition::AcceptedPending;
        if !queued_for_sign_out {
            self.record_human_action_succeeded(group_id, &audit_context, &effects);
        }
        self.remember_published_reports(&effects);
        self.save_state_with_pending_local_group_deletion_frontier_clears()?;
        let group_id_hex = hex::encode(group_id.as_slice());
        if queued_for_sign_out {
            if let Some(comp) = pre_departure_compensation.as_ref() {
                self.finish_pre_departure_push_share_best_effort(
                    &group_id_hex,
                    comp,
                    true,
                    comp.drained_other_share,
                );
            }
            return Ok(summary);
        }
        // A local leave / decline is a voluntary departure, recorded as `Left`
        // so the chat list can distinguish it from an involuntary removal. The
        // inbound `observe_account_device_effects` path records this for an
        // observed self-removal, but our own relay echoes are skipped, so the
        // locally initiated departure must record (and thereby suppress) here
        // too. No-op if no `account_groups` row exists yet, so it never
        // resurrects pruned projection state. This is the source-of-truth write
        // for the account unread aggregate, so propagate its error (like the
        // nearby projection writes) rather than swallow it: a silently failed
        // update would leave `account_unread_total()` returning an inflated
        // badge after a leave that otherwise reports success. A sign-out's
        // leave from an admin chat waits instead for the member's commit that
        // removes this device, which the inbound path records: it may never
        // come before the wait ends, and the chat is then reported, not left
        // (mdk#2818).
        if !matches!(reason, AccountLeaveReason::SignOutAsAdmin) {
            self.app.set_group_self_membership(
                &self.state.label,
                &group_id_hex,
                SelfMembership::Left,
            )?;
            self.forget_push_gossip_memory_for_group(group_id);
            if let Some(comp) = pre_departure_compensation.as_ref()
                && comp.drained_other_share
            {
                self.finish_pre_departure_push_share_best_effort(&group_id_hex, comp, false, true);
            }
        } else if let Some(comp) = pre_departure_compensation.as_ref() {
            self.finish_pre_departure_push_share_best_effort(
                &group_id_hex,
                comp,
                true,
                comp.drained_other_share,
            );
        }
        Ok(summary)
    }

    fn finish_pre_departure_push_share_best_effort(
        &self,
        group_id_hex: &str,
        comp: &push::PendingPushRemovalCompensation,
        clear_share: bool,
        mark_shared: bool,
    ) {
        if clear_share
            && let Err(err) = self.app.complete_push_registration_share(
                &self.state.label,
                group_id_hex,
                &comp.token_fingerprint,
                comp.registration_updated_at_ms,
            )
        {
            tracing::warn!(
                target: "marmot_app::notifications",
                method = "leave_group_with_audit_context",
                error_kind = err.privacy_safe_kind(),
                "clearing compensating push share after departure failed",
            );
            return;
        }
        if mark_shared
            && let Err(err) = self.app.mark_push_registration_shared(
                &self.state.label,
                &comp.token_fingerprint,
                comp.registration_updated_at_ms,
                self.wall_now_ms(),
            )
        {
            tracing::warn!(
                target: "marmot_app::notifications",
                method = "leave_group_with_audit_context",
                error_kind = err.privacy_safe_kind(),
                "marking push registration shared after departure failed",
            );
        }
    }

    /// Clear in-memory push gossip caches and clocks for a group whose
    /// durable push gossip/repair state was retired, left, removed, or reset.
    pub(crate) fn forget_push_gossip_memory_for_group(&mut self, group_id: &GroupId) {
        self.push_repairs.forget_group(group_id);
        self.push_fetch_clock.forget_group(group_id);
        self.accepted_push_announces.remove(group_id);
        self.push_join_window_jitter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(group, _), _| group != group_id);
    }

    /// One-time open/upgrade backfill of `account_groups.self_membership`.
    ///
    /// Migration 0018 defaults every existing `account_groups` row to
    /// `'member'`, which means accounts that already left / were removed from a
    /// group *before* upgrading keep an inflated `account_unread_total()`: the
    /// frozen unread row has no future removal event to flip the flag to
    /// `'removed'`. This backfill closes that gap by deriving membership from
    /// current engine state once, right after the account is opened. The pass
    /// first reads every candidate roster and performs no membership writes if
    /// any roster is unavailable or reflects a pending local publication, so a
    /// deferred-hydration or publication retry cannot partly classify healthy
    /// groups and then classify them again on a later pass.
    ///
    /// For each row carrying `'member'`, it asks the engine for the group's
    /// roster (`runtime.members`, sourced from the hydrated Marmot record's
    /// post-merge member set) and plans a departure only when this device's own
    /// leaf is gone: `Removed` when the local account id is absent, and
    /// `DeviceRemoved` when the engine has marked the copy removed while a
    /// sibling device keeps the account on the roster (mdk#2628 D62). A
    /// pending publication, engine error, or malformed id aborts
    /// before any plan is written, so uncertainty never suppresses. The work is
    /// gated behind a once-only account-import marker, so subsequent opens are
    /// a single marker read and the hot path stays projection-only.
    ///
    /// A backfilled departure is recorded as `Removed`, not `Left`: roster
    /// absence cannot tell us *why* the account is gone, and `Removed`
    /// ("removed by someone") is the safer unknown bucket — claiming the user
    /// voluntarily left a group an admin actually evicted them from is the more
    /// misleading error. Both states suppress the unread aggregate identically,
    /// so the choice only affects how the chat list labels the departure.
    pub(crate) fn backfill_self_membership_once(&self) -> Result<(), AppError> {
        if self
            .app
            .account_import_marker(&self.state.label, crate::SELF_MEMBERSHIP_BACKFILL_MARKER)?
        {
            return Ok(());
        }
        let local_account_id_hex = self
            .app
            .account_home()
            .account(&self.state.label)?
            .account_id_hex;
        let mut reconciliation = Vec::new();
        for group_id_hex in self
            .app
            .account_group_ids_defaulting_to_member(&self.state.label)?
        {
            let Ok(group_id_bytes) = hex::decode(&group_id_hex) else {
                tracing::warn!(
                    target: "marmot_app::client",
                    method = "backfill_self_membership_once",
                    abort_reason = "malformed_candidate",
                    "aborting self-membership backfill"
                );
                return Ok(());
            };
            let group_id = GroupId::new(group_id_bytes);
            // `members()` deliberately exposes the projected post-merge roster
            // while a local commit awaits publication. That projection can be
            // rolled back, so it cannot durably classify an account departure.
            if matches!(
                self.runtime.epoch_state(&group_id),
                Some(cgka_traits::EpochState::PendingPublish(_))
            ) {
                return Ok(());
            }
            // Authoritative roster from engine state. On any engine error
            // (unknown/quarantined group, partially-missing live state), abort
            // the whole pass before writing anything. The preserving defaults
            // remain and the unset marker makes the next open retry.
            let roster = self
                .runtime
                .members(&group_id)
                .and_then(|members| Ok((members, self.runtime.group_record(&group_id)?.removed)));
            let (members, copy_removed) = match roster {
                Ok(roster) => roster,
                Err(error) => {
                    tracing::warn!(
                        target: "marmot_app::client",
                        method = "backfill_self_membership_once",
                        abort_reason = "roster_unavailable",
                        error_kind = AppError::from(error).privacy_safe_kind(),
                        "aborting self-membership backfill"
                    );
                    return Ok(());
                }
            };
            let account_removed =
                local_account_removed_from_roster(&members, &local_account_id_hex);
            let membership = if copy_removed && !account_removed {
                Some(SelfMembership::DeviceRemoved)
            } else if copy_removed || account_removed {
                Some(SelfMembership::Removed)
            } else {
                None
            };
            reconciliation.push((group_id_hex, membership));
        }
        for (group_id_hex, membership) in reconciliation {
            if let Some(membership) = membership {
                self.app
                    .set_group_self_membership(&self.state.label, &group_id_hex, membership)?;
            }
        }
        self.app.mark_account_import_complete(
            &self.state.label,
            crate::SELF_MEMBERSHIP_BACKFILL_MARKER,
        )?;
        Ok(())
    }

    /// One-time open/upgrade backfill of `direct_conversation_members`.
    ///
    /// Migration 0050 creates the peer index empty. Groups saved after that
    /// write their Direct roster on the projection path. Accounts that already
    /// had unnamed two-member chats need one serialized pass on this worker
    /// lane after hydration can read those rosters. The import marker is set
    /// only when every eligible group is indexed; a failed or not-yet-hydrated
    /// group leaves the marker unset so the next open retries. Steady-state
    /// lookup never scans for unindexed rows.
    pub(crate) fn backfill_direct_conversation_members_once(&self) -> Result<(), AppError> {
        if self.app.account_import_marker(
            &self.state.label,
            crate::DIRECT_CONVERSATION_MEMBERS_BACKFILL_MARKER,
        )? {
            return Ok(());
        }
        let storage = self.app_storage()?;
        let unindexed = storage.unindexed_direct_conversation_group_ids()?;
        let mut hydration_pending = false;
        for group_id_hex in unindexed {
            let Ok(group_id_bytes) = hex::decode(&group_id_hex) else {
                continue;
            };
            if group_id_bytes.is_empty() {
                continue;
            }
            let group_id = GroupId::new(group_id_bytes);
            let members = match self.runtime.members(&group_id) {
                Ok(members) => members,
                Err(err) => {
                    if matches!(
                        AppError::from(err).as_engine_error(),
                        Some(cgka_traits::error::EngineError::GroupNotHydrated(_))
                    ) {
                        hydration_pending = true;
                    }
                    continue;
                }
            };
            let member_ids_hex = crate::groups::member_accounts(&members)
                .into_iter()
                .map(|(member_id, _)| hex::encode(member_id.as_slice()).to_ascii_lowercase())
                .collect::<Vec<_>>();
            storage.fill_unindexed_direct_conversation_members(&group_id_hex, &member_ids_hex)?;
        }
        if !hydration_pending
            && storage
                .unindexed_direct_conversation_group_ids()?
                .is_empty()
        {
            self.app.mark_account_import_complete(
                &self.state.label,
                crate::DIRECT_CONVERSATION_MEMBERS_BACKFILL_MARKER,
            )?;
        }
        Ok(())
    }

    pub fn accept_group_invite(&mut self, group_id: &GroupId) -> Result<AppGroupRecord, AppError> {
        let group_id = &self.resolve_group_id(group_id)?;
        let group_id_hex = hex::encode(group_id.as_slice());
        let authoritative = self
            .app
            .exact_group(&self.state.label, &group_id_hex)?
            .ok_or_else(|| AppError::UnknownGroup(group_id_hex.clone()))?;
        if let Some(sender) = &authoritative.welcomer_account_id_hex
            && self.app_storage()?.is_user_blocked(sender)?
        {
            return Err(AppError::UserBlocked);
        }
        if authoritative.self_membership != SelfMembership::Member
            || !authoritative.pending_confirmation
        {
            return Err(AppError::GroupInviteNotPending);
        }
        self.refuse_invite_with_pq_key_conflicts(group_id)?;

        self.record_local_invitation_decision(group_id, false)?;

        // Departure projection effects are persisted through `MarmotApp` and
        // can be newer than this worker's in-memory snapshot. Adopt that exact
        // authoritative row before confirming so validation and mutation stay
        // one account-worker-serialized operation and a stale snapshot cannot
        // resurrect terminal membership.
        let group = self
            .state
            .groups
            .get_hex_mut(&group_id_hex)
            .ok_or_else(|| AppError::UnknownGroup(group_id_hex))?;
        *group = authoritative;
        let archived = group.archived;
        let audit_origin = self
            .audit_v5_probe
            .as_mut()
            .and_then(|probe| probe.begin_confirmation(group));
        let result = self.set_group_invite_confirmation(group_id, false, archived);
        if result.is_err()
            && let (Some(probe), Some(origin)) = (&mut self.audit_v5_probe, audit_origin)
        {
            probe.rollback_confirmation(origin);
        }
        result
    }

    pub async fn decline_group_invite(
        &mut self,
        group_id: &GroupId,
    ) -> Result<GroupInviteDeclineResult, AppError> {
        self.group_action("decline_invite")
            .run_async(
                boxed(move || async move {
                    let requested = group_id;
                    let group_id = &self.resolve_group_id(group_id)?;
                    // Declining leaves the group. A stale id that now resolves to a
                    // stitched successor may decline it only while that successor is
                    // itself a pending invitation; never leave an accepted chat.
                    if group_id != requested
                        && !self
                            .app
                            .exact_group(&self.state.label, &hex::encode(group_id.as_slice()))?
                            .is_some_and(|group| group.pending_confirmation)
                    {
                        return Err(AppError::GroupInviteNotPending);
                    }
                    let audit_context = Self::local_human_action_context(
                        "decline_group_invite",
                        vec!["membership"],
                        Vec::new(),
                        Some(1),
                    );
                    let summary = self
                        .leave_group_with_audit_context(
                            group_id,
                            audit_context,
                            AccountLeaveReason::User,
                        )
                        .await?;
                    let group = self.set_group_invite_confirmation(group_id, false, true)?;
                    Ok(GroupInviteDeclineResult { group, summary })
                }),
                marmot_observability::success_or_failure,
            )
            .await
    }

    pub async fn promote_admin(
        &mut self,
        group_id: &GroupId,
        member_ref: &str,
    ) -> Result<SendSummary, AppError> {
        self.group_action("promote_admin")
            .run_async(
                boxed(move || async move {
                    let group_id = &self.resolve_existing_group(group_id)?;
                    let member_id = self.app.member_id(member_ref)?;
                    let mut admins = self.runtime.admin_pubkeys(group_id)?;
                    admins.push(admin_pubkey_from_member_id(&member_id)?);
                    let audit_context = Self::local_human_action_context(
                        "promote_admin",
                        vec!["admins"],
                        vec![GROUP_ADMIN_POLICY_COMPONENT_ID],
                        Some(1),
                    );
                    let target_hex = hex::encode(member_id.as_slice());
                    self.update_admin_policy(group_id, admins, audit_context, &[target_hex])
                        .await
                }),
                marmot_observability::success_or_failure,
            )
            .await
    }

    pub async fn demote_admin(
        &mut self,
        group_id: &GroupId,
        member_ref: &str,
    ) -> Result<SendSummary, AppError> {
        self.group_action("demote_admin")
            .run_async(
                boxed(move || async move {
                    let group_id = &self.resolve_existing_group(group_id)?;
                    let member_id = self.app.member_id(member_ref)?;
                    let target = admin_pubkey_from_member_id(&member_id)?;
                    let mut admins = self.runtime.admin_pubkeys(group_id)?;
                    admins.retain(|admin| admin != &target);
                    let audit_context = Self::local_human_action_context(
                        "demote_admin",
                        vec!["admins"],
                        vec![GROUP_ADMIN_POLICY_COMPONENT_ID],
                        Some(1),
                    );
                    let target_hex = hex::encode(member_id.as_slice());
                    self.update_admin_policy(group_id, admins, audit_context, &[target_hex])
                        .await
                }),
                marmot_observability::success_or_failure,
            )
            .await
    }

    pub async fn self_demote_admin(&mut self, group_id: &GroupId) -> Result<SendSummary, AppError> {
        self.group_action("demote_admin")
            .run_async(
                boxed(move || async move {
                    let group_id = &self.resolve_existing_group(group_id)?;
                    let account = self.app.account_home().account(&self.state.label)?;
                    let local = admin_pubkey_from_account_id_hex(&account.account_id_hex)?;
                    let mut admins = self.runtime.admin_pubkeys(group_id)?;
                    admins.retain(|admin| admin != &local);
                    let audit_context = Self::local_human_action_context(
                        "self_demote_admin",
                        vec!["admins"],
                        vec![GROUP_ADMIN_POLICY_COMPONENT_ID],
                        Some(1),
                    );
                    self.update_admin_policy(
                        group_id,
                        admins,
                        audit_context,
                        std::slice::from_ref(&account.account_id_hex),
                    )
                    .await
                }),
                marmot_observability::success_or_failure,
            )
            .await
    }

    async fn update_admin_policy(
        &mut self,
        group_id: &GroupId,
        admins: Vec<[u8; 32]>,
        audit_context: AuditEventContext,
        wake_targets: &[String],
    ) -> Result<SendSummary, AppError> {
        self.ensure_group_commit_admitted(group_id)?;
        let component = AppGroupAdminPolicyComponent::new(admins).to_app_component_data()?;

        self.sync_runtime_groups_for_send("update_admin_policy", Some(group_id))
            .await?;
        let wake_snapshot = self.snapshot_group_push_tokens_for_members(group_id, wake_targets);
        let effects = self
            .send_app_component_update(group_id, component, audit_context)
            .await?;
        self.refresh_and_save_group(group_id)?;
        self.publish_targeted_group_state_wake_best_effort(
            group_id,
            wake_snapshot,
            &effects.events,
        )
        .await;
        Ok(send_summary_from_effects(&effects))
    }

    fn send_app_component_update<'a>(
        &'a mut self,
        group_id: &'a GroupId,
        component: AppComponentData,
        audit_context: AuditEventContext,
    ) -> impl Future<Output = Result<marmot_session::AccountDeviceEffects, AppError>> + 'a {
        self.send_group_change(
            group_id,
            SendIntent::UpdateAppComponents {
                group_id: group_id.clone(),
                updates: vec![component],
            },
            audit_context,
        )
    }

    async fn send_group_change(
        &mut self,
        group_id: &GroupId,
        intent: SendIntent,
        audit_context: AuditEventContext,
    ) -> Result<marmot_session::AccountDeviceEffects, AppError> {
        let effects = self
            .runtime
            .send_host_change_with_audit_context(intent, audit_context.clone())
            .await?;
        let _ = self.note_local_sibling_recovery_baseline_mutated(group_id, false);
        self.observe_recovery_evidence_then_fail_if_publish_failed(&effects)
            .await?;
        self.record_human_action_succeeded(group_id, &audit_context, &effects);
        self.remember_published_reports(&effects);
        Ok(effects)
    }

    fn refresh_and_save_group(&mut self, group_id: &GroupId) -> Result<(), AppError> {
        self.refresh_group(group_id);
        self.save_state_with_pending_local_group_deletion_frontier_clears()
    }

    /// Read opaque application-owned group state. Absent and empty differ.
    pub fn group_app_component(
        &self,
        group_id: &GroupId,
        component_id: u16,
    ) -> Result<Option<Vec<u8>>, AppError> {
        validate_app_component(component_id, &[])?;
        let group_id = &self.resolve_existing_group(group_id)?;
        Ok(self.runtime.app_component(group_id, component_id)?)
    }

    /// Replace optional application-owned state through an admin MLS commit.
    pub async fn update_app_component(
        &mut self,
        group_id: &GroupId,
        component_id: u16,
        data: Vec<u8>,
    ) -> Result<SendSummary, AppError> {
        validate_app_component(component_id, &data)?;
        let group_id = &self.resolve_existing_group(group_id)?;
        self.ensure_group_commit_admitted(group_id)?;
        self.sync_runtime_groups_for_send("update_app_component", Some(group_id))
            .await?;
        // `required_capabilities` is read out of the MLS GroupContext, not
        // from local config, so any admin in the group can mark an
        // application component required — including a peer on another
        // implementation. No MDK binding produces that state, which is why
        // the sync above matters: the requirement can arrive from the network
        // between two local calls.
        if self
            .runtime
            .group_record(group_id)?
            .required_capabilities
            .app_components
            .contains(component_id)
        {
            return Err(AppError::InvalidAppComponent(
                "component is required by the group".into(),
            ));
        }
        let audit_context = Self::local_human_action_context(
            "update_app_component",
            vec!["app_component"],
            vec![component_id],
            None,
        );
        let component = AppComponentData { component_id, data };
        let effects = self
            .send_app_component_update(group_id, component, audit_context)
            .await?;
        self.refresh_and_save_group(group_id)?;
        Ok(send_summary_from_effects(&effects))
    }

    pub async fn update_message_retention(
        &mut self,
        group_id: &GroupId,
        disappearing_message_secs: u64,
    ) -> Result<SendSummary, AppError> {
        self.group_action("retention")
            .run_async(
                boxed(move || async move {
                    let group_id = &self.resolve_existing_group(group_id)?;
                    self.ensure_group_commit_admitted(group_id)?;
                    let component =
                        AppGroupMessageRetentionComponent::new(disappearing_message_secs)
                            .to_app_component_data()?;
                    let audit_context = Self::local_human_action_context(
                        "update_message_retention",
                        vec!["message_retention"],
                        vec![GROUP_MESSAGE_RETENTION_COMPONENT_ID],
                        None,
                    );

                    self.sync_runtime_groups_for_send("update_message_retention", Some(group_id))
                        .await?;
                    let effects = self
                        .send_app_component_update(group_id, component, audit_context)
                        .await?;
                    self.refresh_group(group_id);
                    self.prune_plaintext_retention_for_group(group_id)?;
                    self.save_state_with_pending_local_group_deletion_frontier_clears()?;
                    Ok(send_summary_from_effects(&effects))
                }),
                marmot_observability::success_or_failure,
            )
            .await
    }

    pub async fn replace_encrypted_media_blob_endpoints(
        &mut self,
        group_id: &GroupId,
        endpoints: Vec<AppBlobEndpoint>,
    ) -> Result<SendSummary, AppError> {
        let group_id = &self.resolve_existing_group(group_id)?;
        self.ensure_group_commit_admitted(group_id)?;
        let endpoint_count = endpoints.len() as u64;
        let mut allowed_locator_kinds = Vec::new();
        for endpoint in &endpoints {
            if !allowed_locator_kinds
                .iter()
                .any(|kind| kind == &endpoint.locator_kind)
            {
                allowed_locator_kinds.push(endpoint.locator_kind.clone());
            }
        }
        let existing = self.encrypted_media_policy_for_group(group_id)?;
        let component = match existing.version {
            EncryptedMediaVersion::V1 => AppGroupEncryptedMediaComponent::new_v1(
                EncryptedMediaPolicyV1::new(
                    ENCRYPTED_MEDIA_FORMAT_V1.to_owned(),
                    allowed_locator_kinds,
                    endpoints.into_iter().map(|endpoint| BlobStoreEndpointV1 {
                        locator_kind: endpoint.locator_kind,
                        base_url: endpoint.base_url,
                    }),
                    true,
                )
                .map_err(AppError::InvalidEncryptedMedia)?,
            )?,
            EncryptedMediaVersion::V2 => AppGroupEncryptedMediaComponent::new_v2(
                EncryptedMediaPolicyV2::new(
                    ENCRYPTED_MEDIA_FORMAT_V2.to_owned(),
                    allowed_locator_kinds,
                    endpoints.into_iter().map(|endpoint| BlobStoreEndpointV2 {
                        locator_kind: endpoint.locator_kind,
                        base_url: endpoint.base_url,
                    }),
                )
                .map_err(AppError::InvalidEncryptedMedia)?,
            )?,
        }
        .to_app_component_data()?;
        let audit_context = Self::local_human_action_context(
            "replace_encrypted_media_blob_endpoints",
            vec!["encrypted_media"],
            vec![existing.component_id],
            Some(endpoint_count),
        );

        self.sync_runtime_groups_for_send("replace_encrypted_media_blob_endpoints", Some(group_id))
            .await?;
        let effects = self
            .send_app_component_update(group_id, component, audit_context)
            .await?;
        self.refresh_and_save_group(group_id)?;
        Ok(send_summary_from_effects(&effects))
    }

    /// Set (or clear) the group's URL-based avatar (`marmot.group.avatar-url.v1`).
    /// Passing `url = None` clears the avatar to the absent state. The URL is
    /// validated and normalized before it is committed.
    pub async fn update_group_avatar_url(
        &mut self,
        group_id: &GroupId,
        url: Option<String>,
        dim: Option<String>,
        thumbhash: Option<String>,
    ) -> Result<SendSummary, AppError> {
        let group_id = &self.resolve_existing_group(group_id)?;
        self.ensure_group_commit_admitted(group_id)?;
        let component = match url {
            Some(url) if !url.is_empty() => {
                AppGroupAvatarUrlComponent::new(url, dim, thumbhash)?.to_app_component_data()?
            }
            _ => AppGroupAvatarUrlComponent::absent().to_app_component_data()?,
        };
        let audit_context = Self::local_human_action_context(
            "update_group_avatar_url",
            vec!["avatar_url"],
            vec![GROUP_AVATAR_URL_COMPONENT_ID],
            None,
        );

        self.sync_runtime_groups_for_send("update_group_avatar_url", Some(group_id))
            .await?;
        let effects = self
            .send_app_component_update(group_id, component, audit_context)
            .await?;
        self.refresh_and_save_group(group_id)?;
        Ok(send_summary_from_effects(&effects))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn send(
        &mut self,
        group_id: &GroupId,
        payload: &[u8],
    ) -> Result<SendSummary, AppError> {
        self.send_with_local_projection(group_id, payload, |_| {})
            .await
    }

    pub(crate) async fn send_with_local_projection<F>(
        &mut self,
        group_id: &GroupId,
        payload: &[u8],
        on_local_projection: F,
    ) -> Result<SendSummary, AppError>
    where
        F: FnMut(crate::AppProjectionUpdate),
    {
        // The transport-facing `send` carries plain UTF-8 chat text; structured
        // payloads use `send_app_event` with a typed intent.
        let content = String::from_utf8(payload.to_vec()).map_err(|_| {
            AppError::InvalidAppMessagePayload("chat message must be valid UTF-8".into())
        })?;
        let (_event, summary) = self
            .send_app_event_with_local_projection(
                group_id,
                AppMessageIntent::Chat { content },
                on_local_projection,
            )
            .await?;
        Ok(summary)
    }

    /// Build, encrypt, send, and project the inner Marmot app event for `intent`.
    /// Returns the built event so callers can surface its tags. The authoring
    /// account id and clock are resolved here so the inner `pubkey` always
    /// equals the MLS-authenticated sender.
    pub(crate) async fn send_app_event(
        &mut self,
        group_id: &GroupId,
        intent: AppMessageIntent,
    ) -> Result<(MarmotInnerEvent, SendSummary), AppError> {
        self.send_app_event_with_local_projection(group_id, intent, |_| {})
            .await
    }

    /// Like [`Self::send_app_event`], but also records in `admitted_or_unknown`
    /// whether the intent may already have been published, durably queued, or
    /// left with ambiguous wire exposure before an error occurred (for example,
    /// a post-publish checkpoint error). Callers with a durable pre-send claim
    /// must only compensate it when `*admitted_or_unknown` stays `false`.
    pub(super) async fn send_app_event_tracking_admission(
        &mut self,
        group_id: &GroupId,
        intent: AppMessageIntent,
        admitted_or_unknown: &mut bool,
    ) -> Result<(MarmotInnerEvent, SendSummary), AppError> {
        *admitted_or_unknown = false;
        self.send_app_event_with_context(
            group_id,
            intent,
            |_| {},
            None,
            None,
            None,
            Some(admitted_or_unknown),
        )
        .await
    }

    pub(crate) async fn send_app_event_with_local_projection<F>(
        &mut self,
        group_id: &GroupId,
        intent: AppMessageIntent,
        on_local_projection: F,
    ) -> Result<(MarmotInnerEvent, SendSummary), AppError>
    where
        F: FnMut(crate::AppProjectionUpdate),
    {
        self.send_app_event_with_draft_context(group_id, intent, on_local_projection, None)
            .await
    }

    pub(crate) async fn send_app_event_with_draft_context<F>(
        &mut self,
        group_id: &GroupId,
        intent: AppMessageIntent,
        on_local_projection: F,
        draft: Option<(crate::MessageDraftRevision, Option<String>)>,
    ) -> Result<(MarmotInnerEvent, SendSummary), AppError>
    where
        F: FnMut(crate::AppProjectionUpdate),
    {
        self.send_app_event_with_context(
            group_id,
            intent,
            on_local_projection,
            draft,
            None,
            None,
            None,
        )
        .await
    }

    pub(crate) async fn publish_local_submission<F>(
        &mut self,
        submission: &storage_sqlite::LocalSubmission,
        on_projection: F,
    ) -> Result<SendSummary, AppError>
    where
        F: FnMut(crate::AppProjectionUpdate),
    {
        let group = GroupId::new(hex::decode(&submission.group_id_hex).map_err(|_| {
            AppError::InvalidAppMessagePayload("invalid local submission group".into())
        })?);
        let group_hex = hex::encode(group.as_slice());
        if self
            .app
            .resolve_reinit_lineage_head_hex(&self.state.label, &group_hex)?
            != group_hex
            || self
                .state
                .groups
                .get_hex(&group_hex)
                .is_some_and(|group| group.reinitialized)
        {
            return Err(AppError::UnknownGroup(submission.group_id_hex.clone()));
        }
        let (request, edit_of_client_token) =
            crate::local_submissions::LocalMessageRequest::decode_retained(
                submission.request_json.as_deref().ok_or_else(|| {
                    AppError::InvalidAppMessagePayload("missing local submission request".into())
                })?,
            )?;
        let intent = if let Some(original_token) = edit_of_client_token {
            let original = self
                .app_storage()?
                .local_submission(&submission.group_id_hex, &original_token)?
                .ok_or_else(|| {
                    AppError::InvalidAppMessagePayload("original local send was not found".into())
                })?;
            if original.state != 1 {
                return Err(AppError::InvalidAppMessagePayload(
                    "original local send was not accepted by the engine".into(),
                ));
            }
            // The engine's acceptance cleared the original's request, so its
            // row says what it is, as at admission.
            let original_is_agent_item = self
                .app
                .reaction_target(
                    &self.state.label,
                    &submission.group_id_hex,
                    &original.message_id_hex,
                )?
                .is_some_and(|row| row.kind == cgka_traits::MARMOT_APP_EVENT_KIND_AGENT_ITEM);
            request.edit_intent(original.message_id_hex, original_is_agent_item)
        } else {
            request.intent()
        };
        let only_to_members = request.only_to_members()?;
        let (event, payload) = crate::local_submissions::retained_event(submission)?;
        if !request.attachments.is_empty() {
            self.ensure_chat_hydrated(&group)?;
            self.ensure_group_application_messages_allowed(&group)?;
            self.sync_runtime_groups_for_send("publish_local_submission", Some(&group))
                .await?;
            self.validate_draft_media_references(&group, &request.attachments)?;
        }
        self.send_app_event_with_context(
            &group,
            intent,
            on_projection,
            None,
            Some((event, payload)),
            only_to_members,
            None,
        )
        .await
        .map(|(_, summary)| summary)
    }

    fn ensure_poll_response_valid_at(
        &self,
        group_id_hex: &str,
        poll_event_id: &str,
        option_ids: &[String],
        response_created_at: u64,
    ) -> Result<(), AppError> {
        let message = self
            .app
            .timeline_message(&self.state.label, group_id_hex, poll_event_id)?
            .ok_or_else(|| {
                AppError::InvalidAppMessagePayload(
                    "poll response requires a valid locally accepted poll in this group".into(),
                )
            })?;
        if message.poll.is_none() {
            return Err(AppError::InvalidAppMessagePayload(
                "poll response requires a valid locally accepted poll in this group".into(),
            ));
        }
        let poll_event = MarmotInnerEvent {
            id: message.message_id_hex,
            pubkey: message.sender,
            created_at: message.timeline_at,
            kind: message.kind,
            tags: message.tags,
            content: message.plaintext,
        };
        validate_stamped_poll_response(&poll_event, response_created_at, option_ids)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal send pipeline threads optional draft, prebuilt event, audience, and admission tracker"
    )]
    async fn send_app_event_with_context<F>(
        &mut self,
        group_id: &GroupId,
        intent: AppMessageIntent,
        mut on_local_projection: F,
        draft: Option<(crate::MessageDraftRevision, Option<String>)>,
        prepared: Option<(MarmotInnerEvent, Vec<u8>)>,
        only_to_members: Option<Vec<cgka_traits::MemberId>>,
        mut admitted_or_unknown: Option<&mut bool>,
    ) -> Result<(MarmotInnerEvent, SendSummary), AppError>
    where
        F: FnMut(crate::AppProjectionUpdate),
    {
        use crate::{ProductFamily as Family, ProductUnit};
        let (family, operation) = match &intent {
            AppMessageIntent::Report { .. } | AppMessageIntent::DismissReports { .. } => {
                (Family::MessageAction, "custom")
            }
            AppMessageIntent::Chat { .. }
            | AppMessageIntent::TaggedChat { .. }
            | AppMessageIntent::Sticker { .. } => (Family::MessageAction, "text"),
            AppMessageIntent::Reply { .. } => (Family::MessageAction, "reply"),
            AppMessageIntent::Reaction { .. } => (Family::MessageAction, "reaction"),
            AppMessageIntent::Unreact { .. } | AppMessageIntent::DeleteReactions { .. } => {
                (Family::MessageAction, "unreact")
            }
            AppMessageIntent::Edit { .. } | AppMessageIntent::AgentItemEdit { .. } => {
                (Family::MessageAction, "edit")
            }
            AppMessageIntent::Poll { .. } => (Family::MessageAction, "poll"),
            AppMessageIntent::PollResponse { .. } => (Family::MessageAction, "poll_response"),
            AppMessageIntent::Delete { .. } | AppMessageIntent::RemoveMessage { .. } => {
                (Family::MessageAction, "delete")
            }
            AppMessageIntent::Media { .. } => (Family::MessageAction, "media"),
            AppMessageIntent::ThreadMessage { attachments, .. } if !attachments.is_empty() => {
                (Family::MessageAction, "media")
            }
            AppMessageIntent::ThreadMessage { .. } => (Family::MessageAction, "reply"),
            AppMessageIntent::PushTokenUpdate { .. } | AppMessageIntent::PushTokenList { .. } => {
                (Family::Notification, "update")
            }
            AppMessageIntent::PushTokenRemoval { .. } => (Family::Notification, "remove"),
            AppMessageIntent::GroupSystem { .. } | AppMessageIntent::Custom { .. } => {
                (Family::MessageAction, "custom")
            }
        };
        let observed =
            self.app
                .inner
                .product_analytics
                .observed(family, operation, ProductUnit::Action);
        observed
            .run_async(
                boxed(move || async move {
            let group_id = &self.resolve_group_id(group_id)?;
            self.ensure_chat_hydrated(group_id)?;
            self.ensure_group_application_messages_allowed(group_id)?;
            // A retained sticker was authorized before its event was admitted.
            if prepared.is_none()
                && let AppMessageIntent::Sticker { sticker_ref, .. } = &intent
            {
                let storage = self.app_storage()?;
                MarmotApp::authorize_sticker_ref(&storage, sticker_ref)?;
            }
            // Capture the human-action descriptor before `Unreact` is rewritten to
            // `DeleteReactions` below, so the audit log records the user's actual
            // intent.
            let mut audit_context = Self::message_human_action_context(&intent);
            let sender = self
                .app
                .account_home()
                .account(&self.state.label)?
                .account_id_hex;
            // NIP-25 has no native un-react: kind-7 reactions are retracted with a
            // kind-5 delete. Resolve every matching active own reaction from the
            // projection and place all ids in one tombstone so remove-all is atomic.
            let mut intent = match intent {
                AppMessageIntent::Report {
                    target_message_id,
                    reason,
                    explanation,
                    ..
                } => {
                    let storage = self.account_storage()?;
                    let group_hex = hex::encode(group_id.as_slice());
                    let author = storage
                        .app_storage()
                        .report_target_author(&group_hex, &target_message_id)?
                        .ok_or_else(|| {
                            AppError::InvalidAppMessagePayload(
                                "report target is unavailable".into(),
                            )
                        })?;
                    AppMessageIntent::Report {
                        target_message_id,
                        reason,
                        explanation,
                        target_author: Some(author),
                    }
                }
                AppMessageIntent::DismissReports { ref report_ids, .. } => {
                    if !self.delete_moderation_grant(group_id, &sender) {
                        return Err(AppError::InvalidAppMessagePayload(
                            "group admin authority required".into(),
                        ));
                    }
                    let storage = self.account_storage()?;
                    for id in report_ids {
                        if !storage
                            .app_storage()
                            .report_is_reviewable(&hex::encode(group_id.as_slice()), id)?
                        {
                            return Err(AppError::InvalidAppMessagePayload(
                                "report is unavailable in this group".into(),
                            ));
                        }
                    }
                    intent
                }
                // Fail fast on edits recipients would ignore: the target must be an
                // available chat or NIP-22 comment by the same author in this device's view
                // now. Recipients stay authoritative; a delete or convergence change
                // landing after this check yields a harmlessly ignored edit, so it is
                // not re-checked later. Retained edits were checked at admission and
                // keep their stamped identity; re-rejecting them here would erase
                // their text. `local_publish_failed` is a local delivery state that
                // recipients never see, and the row can still be published.
                AppMessageIntent::Edit {
                    ref target_message_id,
                    ..
                } if prepared.is_none() => {
                    self.app_storage()?
                        .timeline_message(&hex::encode(group_id.as_slice()), target_message_id)?
                        .filter(|target| {
                            (target.kind == cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT
                                || crate::messages::is_nip22_comment(target.kind, &target.tags))
                                && target.sender == sender
                                && !target.deleted
                                // A failed local publish is retried; recipients
                                // resolve the edit once the original arrives.
                                && target.invalidation_status.as_deref().is_none_or(|status| {
                                    status == crate::LOCAL_PUBLISH_FAILED_REASON
                                })
                        })
                        .ok_or(AppError::InvalidEditTarget)?;
                    intent
                }
                // Durable admission already fixed the placement in the retained event.
                AppMessageIntent::ThreadMessage {
                    parent_message_id,
                    content,
                    attachments,
                    message_tags,
                    placement: None,
                } if prepared.is_none() => {
                    if !attachments.is_empty() {
                        self.sync_runtime_groups_for_send("send_thread_message", Some(group_id))
                            .await?;
                        self.validate_draft_media_references(group_id, &attachments)?;
                    }
                    let storage = self.app_storage()?;
                    let placement = crate::thread_placement::thread_placement(
                        &storage,
                        &hex::encode(group_id.as_slice()),
                        &parent_message_id,
                    )?;
                    AppMessageIntent::ThreadMessage {
                        parent_message_id,
                        content,
                        attachments,
                        message_tags,
                        placement: Some(placement),
                    }
                }
                AppMessageIntent::Delete { target_message_id } => {
                    let storage = self.app_storage()?;
                    let target = storage
                        .app_message(&hex::encode(group_id.as_slice()), &target_message_id)?;
                    // An admin retracts their own message as its author (kind 5),
                    // so every client shows it as deleted by its author.
                    if target.as_ref().is_some_and(|target| {
                        target.kind == cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT
                            && target.sender != sender
                    }) && self.delete_moderation_grant(group_id, &sender)
                        && storage
                            .report_target_author(
                                &hex::encode(group_id.as_slice()),
                                &target_message_id,
                            )?
                            .is_some()
                    {
                        AppMessageIntent::RemoveMessage { target_message_id }
                    } else {
                        if target.is_some_and(|target| target.sender != sender) {
                            return Err(AppError::InvalidAppMessagePayload(
                                "an available chat message and group admin authority are required to remove another account's content".into(),
                            ));
                        }
                        // An unavailable moderation target does not take away the
                        // author's ordinary retraction path after invalidation or pruning.
                        AppMessageIntent::Delete { target_message_id }
                    }
                }
                AppMessageIntent::Unreact {
                    target_message_id,
                    emoji,
                } => {
                    if let Some(emoji) = emoji.as_deref() {
                        crate::messages::validate_reaction_content(emoji)?;
                    }
                    let reaction_message_ids = self.own_reaction_event_ids(
                        group_id,
                        &sender,
                        &target_message_id,
                        emoji.as_deref(),
                    )?;
                    AppMessageIntent::DeleteReactions {
                        reaction_message_ids,
                    }
                }
                other => other,
            };
            // Media and custom-reaction artwork must use the exact branch
            // that encrypted the upload. The engine enforces this through its
            // own convergence/preflight, and refuses to retain pinned work.
            let expected_epoch = match &intent {
                AppMessageIntent::Media { attachments, .. }
                | AppMessageIntent::ThreadMessage { attachments, .. }
                | AppMessageIntent::Reaction { attachments, .. } => {
                    self.media_send_epoch_pin(group_id, attachments)?
                }
                _ => None,
            };
            let group_id_hex = hex::encode(group_id.as_slice());
            let (event, payload) = if let Some((event, payload)) = prepared {
                event.validate_sender(&sender).map_err(|_| {
                    AppError::InvalidAppMessagePayload("invalid local submission author".into())
                })?;
                (event, payload)
            } else {
                let created_at = self.runtime.wall_clock_now().0;
                if let AppMessageIntent::PollResponse {
                    poll_event_id,
                    option_ids,
                    revision,
                } = &mut intent
                {
                    self.ensure_poll_response_valid_at(
                        &group_id_hex,
                        poll_event_id,
                        option_ids,
                        created_at,
                    )?;
                    let storage = self.app_storage()?;
                    if option_ids.is_empty()
                        && storage
                            .poll_vote_time(&group_id_hex, poll_event_id, &sender)?
                            .is_some_and(|voted_at| voted_at > created_at)
                    {
                        return Err(AppError::InvalidAppMessagePayload(
                            "poll withdrawal timestamp precedes the current vote".into(),
                        ));
                    }
                    *revision = match storage.poll_response_revision_at(
                        &group_id_hex,
                        poll_event_id,
                        &sender,
                        created_at,
                    )? {
                        Some(previous) => previous.checked_add(1).ok_or_else(|| {
                            AppError::InvalidAppMessagePayload(
                                "poll response revision exhausted".into(),
                            )
                        })?,
                        None => i64::from(option_ids.is_empty()),
                    };
                }
                let mut event = match draft.as_ref().and_then(|(_, reply)| reply.as_deref()) {
                    Some(reply) => build_inner_event_with_media_reply(
                        &intent,
                        &sender,
                        created_at,
                        Some(reply),
                    )?,
                    None => build_inner_event(&intent, &sender, created_at)?,
                };
                // Reaction inner event ids are NIP-01 hashes over
                // (sender, created_at, kind, tags, emoji). Re-adding an emoji
                // within the same wall-clock second after a kind-5 retraction
                // would mint the exact deleted id, which stays tombstoned on
                // every device. Advance `created_at` past any already-recorded
                // reaction id in this group so re-reacting always mints a fresh id.
                if matches!(intent, AppMessageIntent::Reaction { .. }) {
                    let storage = self.app_storage()?;
                    let mut bumped_at = created_at;
                    while storage.app_message(&group_id_hex, &event.id)?.is_some() {
                        bumped_at = bumped_at.checked_add(1).ok_or_else(|| {
                            AppError::InvalidAppMessagePayload(
                                "reaction timestamp overflow".into(),
                            )
                        })?;
                        event = build_inner_event(&intent, &sender, bumped_at)?;
                    }
                }
                let payload = encode_inner_event(&event)?;
                (event, payload)
            };
            let _draft_guard = if let Some((revision, _)) = draft {
                let storage = self.app.draft_storage(&self.state.label)?;
                self.engine_storage.set_message_draft_commit_observer(
                    self.app.draft_commit_observer(&self.state.label),
                );
                storage
                    .app_storage()
                    .stage_message_draft_submission(&revision, &event.id, &payload)
                    .map_err(|error| {
                        crate::drafts::revision_error(error, revision.group_id_hex())
                    })?;
                Some(crate::drafts::DraftSubmissionGuard {
                    storage,
                    revision,
                    app_event_id: event.id.clone(),
                })
            } else {
                None
            };

            let app_event_id = event.id.clone();
            audit_context
                .get_or_insert_with(Default::default)
                .operation_id = Some(marmot_forensics::application_send_operation_id(
                group_id.as_slice(),
                &app_event_id,
            ));

            let should_project_locally = !notifications::is_push_gossip_kind(event.kind);
            if should_project_locally {
                let update = self.record_send_intent_projection(group_id, &sender, &event)?;
                on_local_projection(update);
                self.publish_conversation_captures(group_id);
                if !self.is_device_group(group_id).unwrap_or(false) {
                    let _ = self.note_local_sibling_recovery_baseline_mutated(group_id, true);
                }
            }

            let send_result = match self
                .sync_runtime_groups_for_send(
                    "send_app_event_with_local_projection",
                    Some(group_id),
                )
                .await
            {
                Ok(()) => {
                    let send_intent = SendIntent::AppMessage {
                        group_id: group_id.clone(),
                        payload,
                        expected_epoch,
                        only_to_members,
                    };
                    // Thread the human-action context through the engine so the
                    // send's audit rows carry `human_action`, matching
                    // create_group/invite/etc.
                    match &audit_context {
                        Some(context) => {
                            self.runtime
                                .send_with_audit_context(send_intent, context.clone())
                                .await
                        }
                        None => self.runtime.send(send_intent).await,
                    }
                    .map_err(|error| {
                        // `AccountDeviceRuntime::send` runs `session.send` and
                        // then `publish_accepted`; a storage or transport error
                        // here can arise after engine acceptance or wire send.
                        if matches!(
                            &error,
                            marmot_session::AccountError::Transport(_)
                                | marmot_session::AccountError::Session(
                                    marmot_session::SessionError::Engine(
                                        cgka_traits::error::EngineError::Storage(_)
                                    )
                                )
                                | marmot_session::AccountError::Engine(
                                    cgka_traits::error::EngineError::Storage(_)
                                )
                        ) && let Some(flag) = admitted_or_unknown.as_deref_mut()
                        {
                            *flag = true;
                        }
                        AppError::from(error)
                    })
                }
                // The inactive-account queue carries no epoch pin, so an
                // epoch-bound payload cannot take it: it would drain under
                // whatever epoch the group has by then.
                Err(error) if error.is_account_not_active() && expected_epoch.is_none() => {
                    let context = audit_context.clone().unwrap_or_default();
                    self.runtime
                        .queue_app_message_with_audit_context(
                            group_id.clone(),
                            payload,
                            only_to_members,
                            context,
                        )
                        .await
                        .map_err(AppError::from)
                }
                Err(error) => Err(error),
            }
            .map_err(|error| pinned_media_send_error(expected_epoch, error));
            // The publish-status gate is applied separately from obtaining the
            // effects: even when the outbound publish hard-fails, the engine may
            // already have folded retained peer commits into this send, and those
            // applied `GroupStateChanged` / `EpochChanged` events must still be
            // observed and broadcast — only the local message is retracted.
            let effects = match send_result {
                Ok(effects) => effects,
                Err(err) => {
                    self.retract_failed_local_projection(
                        should_project_locally,
                        &group_id_hex,
                        &app_event_id,
                        &mut on_local_projection,
                    );
                    return Err(err);
                }
            };
            // The send's relay wait, apart from the writer's own work in
            // `send_execution`.
            if let (Some(telemetry), Some(duration)) =
                (&self.runtime_telemetry, effects.publish_duration)
            {
                let published = effects.published_app_messages.iter().any(|message| {
                    message.group_id == *group_id && message.app_event_id == app_event_id
                });
                telemetry.record_runtime(
                    crate::RuntimePerformanceOperation::SendPublication,
                    duration,
                    if published {
                        marmot_observability::Outcome::Success
                    } else {
                        marmot_observability::Outcome::Failure
                    },
                );
            }
            if should_project_locally {
                if let Some(duration) = effects.local_accept_duration {
                    record_app_performance(
                        self.send_telemetry.as_ref(),
                        AppPerformanceOperation::OutboundMessageLocalAccept,
                        duration,
                        true,
                    );
                }
                if let Some(duration) = effects.publish_duration {
                    let published = effects.published_app_messages.iter().any(|message| {
                        message.group_id == *group_id && message.app_event_id == app_event_id
                    });
                    record_app_performance(
                        self.send_telemetry.as_ref(),
                        AppPerformanceOperation::OutboundMessagePublish,
                        duration,
                        published,
                    );
                }
            }
            if let Err(publish_err) = self
                .observe_recovery_evidence_then_gate_send_publish(&effects, group_id, &app_event_id)
                .await
            {
                self.retract_failed_local_projection(
                    should_project_locally,
                    &group_id_hex,
                    &app_event_id,
                    &mut on_local_projection,
                );
                return Err(publish_err);
            }
            if let Some(flag) = admitted_or_unknown.as_deref_mut() {
                *flag = true;
            }
            if let Some(context) = &audit_context {
                self.record_human_action_succeeded(group_id, context, &effects);
            }
            self.remember_published_reports(&effects);
            let published = effects.published_app_messages.iter().find(|published| {
                published.group_id == *group_id && published.app_event_id == app_event_id
            });
            let completion_unknown = effects.unresolved_app_messages.iter().any(|unresolved| {
                unresolved.group_id == *group_id && unresolved.app_event_id == app_event_id
            });
            let source_message_id_hex =
                published.map(|published| hex::encode(published.message_id.as_slice()));
            let source_state = published.map(|published| {
                (
                    published.source_epoch.0,
                    published.retention,
                    published.authority,
                )
            });
            if published.is_some() {
                self.group_facts.unsettle_media(group_id);
            }
            if should_project_locally {
                let projection = self.with_app_storage_tx(|this| {
                    let update = this.record_local_app_event_projection(
                        group_id,
                        &sender,
                        &event,
                        source_message_id_hex,
                        source_state,
                        published.is_some(),
                    )?;
                    // Coalesce any pending account-state checkpoint and
                    // push-announce bookkeeping with the local send projection
                    // before retiring the engine fanout below.
                    this.save_state_with_pending_local_group_deletion_frontier_clears()?;
                    this.note_push_announce_after_send(group_id);
                    Ok(update)
                });
                match projection {
                    Ok(update) => {
                        on_local_projection(update);
                        // Secure deletion toggles `PRAGMA secure_delete = ON`
                        // and checkpoints the WAL, so it must run outside any
                        // enclosing SQLite transaction.
                        let cleanup = (|| {
                            if published.is_some()
                                && matches!(
                                    event.kind,
                                    cgka_traits::app_event::MARMOT_APP_EVENT_KIND_DELETE
                                        | cgka_traits::app_event::MARMOT_APP_EVENT_KIND_REMOVE
                                )
                            {
                                self.scrub_deleted_app_events_by_control(group_id, &event.id)?;
                            }
                            self.prune_plaintext_retention_for_group(group_id)
                        })();
                        if let Err(error) = cleanup {
                            self.pending_convergence_groups.insert(group_id.clone());
                            tracing::warn!(
                                target: "marmot_app::messages",
                                method = "send_app_event_with_local_projection",
                                error_kind = error.privacy_safe_kind(),
                                "accepted application-message projection deferred",
                            );
                        }
                    }
                    Err(error) => {
                        self.pending_convergence_groups.insert(group_id.clone());
                        tracing::warn!(
                            target: "marmot_app::messages",
                            method = "send_app_event_with_local_projection",
                            error_kind = error.privacy_safe_kind(),
                            "accepted application-message projection deferred",
                        );
                        self.note_push_announce_after_send(group_id);
                    }
                }
            }
            // Finalization skips an already-completed local projection, repairs
            // failed source writes, and forwards sibling updates before retiring
            // the accepted fanouts.
            self.retry_send_applied_effects_best_effort().await;
            self.save_state_with_pending_local_group_deletion_frontier_clears()?;
            if published.is_some() && event_wakes_members(event.kind, &event.tags, &event.pubkey) {
                // A checkpoint is needed only when another transport wait follows;
                // otherwise the worker can service the already-invalidated window.
                if should_project_locally {
                    self.publish_conversation_captures(group_id);
                }
                self.publish_notification_trigger_best_effort(
                    group_id,
                    notifications::NotificationTrigger::NewMessage,
                )
                .await;
                self.remember_message_notification_sent(group_id, &app_event_id);
            }
            #[cfg(test)]
            if !should_project_locally {
                self.test_sent_push_gossip
                    .push((group_id.clone(), event.clone()));
            }
            Ok((
                event,
                SendSummary {
                    published: usize::from(published.is_some()),
                    message_ids: vec![app_event_id],
                    // Per-message, not per-pass: `published` above matched this
                    // exact `app_event_id` in `effects.published_app_messages`. A
                    // send that folded peer commits can publish other work in the
                    // same pass, so counting `effects.reports` or the group-wide
                    // queue would misreport this row. Absent means the engine
                    // accepted and retained it (mdk#1177).
                    accept_disposition: if published.is_some() {
                        cgka_traits::SendAcceptDisposition::Published
                    } else if completion_unknown {
                        cgka_traits::SendAcceptDisposition::CompletionUnknown
                    } else {
                        cgka_traits::SendAcceptDisposition::AcceptedPending
                    },
                    maintenance_disposition: effects.maintenance_disposition,
                },
            ))
                }),
                |result| {
                    marmot_observability::send_outcome(result, |(_, summary)| {
                        summary.accept_disposition
                    })
                },
            )
            .await
    }

    /// Apply the publish gate to one completed application send's effects —
    /// observing the same batch's epoch-gap recovery evidence first — and,
    /// when that send failed, broadcast peer commits the batch folded before
    /// the caller surfaces the error.
    ///
    /// Split out of `send_app_event_with_local_projection` so the ordering is
    /// exercisable against a given batch of effects. An aggregate effects batch
    /// can contain an accepted, unresolved, or durably queued current send plus
    /// an unrelated sibling failure; that sibling must not retract the row.
    /// The caller keeps the local-projection retraction, which needs the send's
    /// own locals.
    pub(crate) async fn observe_recovery_evidence_then_gate_send_publish(
        &mut self,
        effects: &marmot_session::AccountDeviceEffects,
        group_id: &GroupId,
        app_event_id: &str,
    ) -> Result<(), AppError> {
        let is_current_send = |message_group: &GroupId, message_event: &str| {
            message_group == group_id && message_event == app_event_id
        };
        let current_send_failure = effects
            .failed_app_messages
            .iter()
            .find(|failed| is_current_send(&failed.group_id, &failed.app_event_id));
        if current_send_failure.is_some() {
            let mut retained = effects.clone();
            retained
                .failed_app_messages
                .retain(|failed| !is_current_send(&failed.group_id, &failed.app_event_id));
            self.retain_applied_effects(&retained);
        } else {
            self.retain_applied_effects(effects);
        }

        if effects
            .published_app_messages
            .iter()
            .any(|published| is_current_send(&published.group_id, &published.app_event_id))
            || effects
                .unresolved_app_messages
                .iter()
                .any(|unresolved| is_current_send(&unresolved.group_id, &unresolved.app_event_id))
        {
            return Ok(());
        }
        let publish_err = if let Some(failed) = current_send_failure {
            // A folded commit's confirmation says nothing about this fanout.
            // Classify the failure using this message's transport id alone.
            effects
                .failures
                .iter()
                .find(|failure| failure.message_id == failed.message_id)
                .map_or_else(
                    || AppError::Publish(failed.reason.clone()),
                    |failure| publish_failure_error(std::slice::from_ref(failure)),
                )
        } else if effects
            .queued
            .iter()
            .any(|queued| queued.group_id == *group_id)
        {
            return Ok(());
        } else {
            match fail_if_publish_failed(effects) {
                Ok(()) => return Ok(()),
                Err(publish_err) => publish_err,
            }
        };
        // This send failed, but the aggregate batch can still contain a
        // successfully published sibling. Finalize and broadcast that sibling
        // before returning the current send's error; otherwise its durable row
        // remains visibly pending until an unrelated recovery pass. Keep this
        // best-effort so projection trouble cannot mask the primary publish
        // failure.
        self.retry_send_applied_effects_best_effort().await;
        if let Err(_save_err) = self.save_state_with_pending_local_group_deletion_frontier_clears()
        {
            tracing::warn!(
                target: "marmot_app::messages",
                method = "send_app_event_with_local_projection",
                error_code = "send_applied_state_save_failed",
                "failed to persist state observed from a failed send"
            );
        }
        Err(publish_err)
    }

    /// Retract the optimistic local timeline row for a send that failed. No
    /// read-marker rollback is needed: the marker only advances in the
    /// post-publish success projection.
    fn retract_failed_local_projection<F>(
        &mut self,
        should_project_locally: bool,
        group_id_hex: &str,
        app_event_id: &str,
        on_local_projection: &mut F,
    ) where
        F: FnMut(crate::AppProjectionUpdate),
    {
        if !should_project_locally {
            return;
        }
        match self.app.invalidate_timeline_app_event(
            &self.state.label,
            group_id_hex,
            app_event_id,
            crate::LOCAL_PUBLISH_FAILED_REASON,
        ) {
            Ok(Some(update)) => on_local_projection(update),
            Ok(None) => {}
            Err(_) => {
                tracing::warn!(
                    target: "marmot_app::messages",
                    method = "send_app_event_with_local_projection",
                    error_code = "local_projection_retract_failed",
                    "failed to retract local projection after publish failure"
                );
            }
        }
    }

    /// Active reactions this account authored on `target_message_id`, filtered
    /// by exact content when requested and identified by their message ids.
    fn own_reaction_event_ids(
        &self,
        group_id: &GroupId,
        sender: &str,
        target_message_id: &str,
        emoji: Option<&str>,
    ) -> Result<Vec<String>, AppError> {
        let group_id_hex = hex::encode(group_id.as_slice());
        let reaction_message_ids = self
            .app
            .timeline_message(&self.state.label, &group_id_hex, target_message_id)?
            .map(|message| {
                message
                    .reactions
                    .user_reactions
                    .into_iter()
                    .filter(|reaction| {
                        reaction.sender == sender
                            && emoji.is_none_or(|expected| reaction.emoji == expected)
                    })
                    .map(|reaction| reaction.reaction_message_id_hex)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if reaction_message_ids.is_empty() {
            Err(AppError::ReactionNotFound)
        } else {
            Ok(reaction_message_ids)
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn react_to_message(
        &mut self,
        group_id: &GroupId,
        target_message_id: &str,
        emoji: &str,
    ) -> Result<SendSummary, AppError> {
        self.react_to_message_with_local_projection(
            group_id,
            target_message_id,
            emoji,
            Vec::new(),
            Vec::new(),
            |_| {},
        )
        .await
    }

    pub(crate) async fn react_to_message_with_local_projection<F>(
        &mut self,
        group_id: &GroupId,
        target_message_id: &str,
        emoji: &str,
        tags: Vec<Vec<String>>,
        attachments: Vec<MediaAttachmentReference>,
        on_local_projection: F,
    ) -> Result<SendSummary, AppError>
    where
        F: FnMut(crate::AppProjectionUpdate),
    {
        let group_id = &self.resolve_group_id(group_id)?;
        self.ensure_chat_hydrated(group_id)?;
        self.ensure_group_application_messages_allowed(group_id)?;
        crate::messages::validate_reaction_content(emoji)?;
        if !attachments.is_empty() {
            self.sync_runtime_groups_for_send(
                "react_to_message_with_local_projection",
                Some(group_id),
            )
            .await?;
            self.validate_draft_media_references(group_id, &attachments)?;
        }
        let sender = self
            .app
            .account_home()
            .account(&self.state.label)?
            .account_id_hex;
        match self.own_reaction_event_ids(group_id, &sender, target_message_id, Some(emoji)) {
            Ok(existing) => {
                let existing_id = existing.last().expect("non-empty reaction ids").clone();
                if let Some(context) =
                    Self::message_human_action_context(&AppMessageIntent::Reaction {
                        target_message_id: target_message_id.to_owned(),
                        emoji: emoji.to_owned(),
                        tags: Vec::new(),
                        attachments: Vec::new(),
                    })
                {
                    self.record_human_action_noop_succeeded(
                        group_id,
                        &context,
                        vec![existing_id.clone()],
                    );
                }
                return Ok(SendSummary {
                    published: 0,
                    message_ids: vec![existing_id],
                    // Idempotent no-op, not a retained intent: the reaction is
                    // already canonical group output and `message_ids` names
                    // it. Nothing is being held for a later drain, so there is
                    // nothing pending to report (mdk#1177).
                    accept_disposition: cgka_traits::SendAcceptDisposition::Published,
                    maintenance_disposition: cgka_traits::SendMaintenanceDisposition::Ready,
                });
            }
            Err(AppError::ReactionNotFound) => {}
            Err(error) => return Err(error),
        }
        let (_event, summary) = self
            .send_app_event_with_local_projection(
                group_id,
                AppMessageIntent::Reaction {
                    target_message_id: target_message_id.to_owned(),
                    emoji: emoji.to_owned(),
                    tags,
                    attachments,
                },
                on_local_projection,
            )
            .await?;
        Ok(summary)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn report_message(
        &mut self,
        group_id: &GroupId,
        message_id: &str,
        reason: crate::ReportReason,
        explanation: &str,
    ) -> Result<SendSummary, AppError> {
        let (_, summary) = self
            .send_app_event(
                group_id,
                AppMessageIntent::Report {
                    target_message_id: message_id.into(),
                    reason,
                    explanation: explanation.into(),
                    target_author: None,
                },
            )
            .await?;
        Ok(summary)
    }
    #[cfg(any(test, feature = "test-support"))]
    pub async fn dismiss_reports(
        &mut self,
        group_id: &GroupId,
        report_ids: Vec<String>,
        explanation: &str,
    ) -> Result<SendSummary, AppError> {
        let (_, summary) = self
            .send_app_event(
                group_id,
                AppMessageIntent::DismissReports {
                    report_ids,
                    explanation: explanation.into(),
                },
            )
            .await?;
        Ok(summary)
    }

    /// Remove a whole chat with kind 4891 when an eligible admin, including one's
    /// own chat. Otherwise delete one's own target with kind 5. A non-admin
    /// targeting another account's known message receives an error before send.
    /// Older clients may retain content removed by kind 4891.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn delete_message(
        &mut self,
        group_id: &GroupId,
        target_message_id: &str,
    ) -> Result<SendSummary, AppError> {
        let (_event, summary) = self
            .send_app_event(
                group_id,
                AppMessageIntent::Delete {
                    target_message_id: target_message_id.to_owned(),
                },
            )
            .await?;
        Ok(summary)
    }

    /// Drop a failed own send from this device without publishing anything;
    /// see [`crate::MarmotAppRuntime::discard_failed_send`].
    pub(crate) fn discard_failed_send_with_local_projection<F>(
        &mut self,
        group_id: &GroupId,
        message_id_hex: &str,
        mut on_projection: F,
    ) -> Result<crate::DiscardFailedSendResult, AppError>
    where
        F: FnMut(crate::AppProjectionUpdate),
    {
        let unchanged = |outcome| crate::DiscardFailedSendResult {
            outcome,
            media_ciphertext_sha256: Vec::new(),
            erasure_pending: false,
        };
        let head = self.resolve_group_id(group_id)?;
        let head_hex = hex::encode(head.as_slice());
        let storage = self.app_storage()?;
        let failed = storage
            .timeline_message(&head_hex, message_id_hex)?
            .is_some_and(|row| {
                row.direction == "sent"
                    && row.source_message_id_hex.is_none()
                    && row.invalidation_status.as_deref()
                        == Some(crate::LOCAL_PUBLISH_FAILED_REASON)
            });
        if !failed {
            return Ok(unchanged(crate::DiscardFailedSendOutcome::NotFailedSend));
        }
        // A failed verdict is not always final: an intent the engine still
        // queues, or a fanout it still retries, can publish the message later
        // (`revive_published_local_send`). The engine cannot cancel one, so
        // discard waits until the sends of the `ReInit` hop it was made in settle.
        let origin = match storage.message_origin_group_id_hex(&head_hex, message_id_hex)? {
            Some(origin) if origin != head_hex => GroupId::new(hex::decode(origin)?),
            _ => head.clone(),
        };
        if self.runtime.has_queued_outbound_intents(&origin)?
            || self.runtime.has_pending_outbound_fanouts(&origin)?
        {
            return Ok(unchanged(crate::DiscardFailedSendOutcome::StillSending));
        }
        Ok(
            match self
                .app
                .discard_failed_send(&self.state.label, &head_hex, message_id_hex)?
            {
                Some((pruned, update)) => {
                    on_projection(update);
                    crate::DiscardFailedSendResult {
                        outcome: crate::DiscardFailedSendOutcome::Discarded,
                        media_ciphertext_sha256: pruned.media_ciphertext_sha256,
                        erasure_pending: pruned.erasure_pending,
                    }
                }
                None => unchanged(crate::DiscardFailedSendOutcome::NotFailedSend),
            },
        )
    }

    /// Submit exactly the selected composer revision. Media references must be
    /// prepared in selected attachment order and match each attachment's
    /// filename, media type, and `plaintext_sha256` against the selected draft
    /// revision (save transcoded upload bytes as a new draft revision before
    /// uploading). Durable outbox acceptance clears only that revision; a later
    /// delivery error does not restore the composer.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn send_message_draft(
        &mut self,
        group: &GroupId,
        revision: crate::MessageDraftRevision,
        attachments: Vec<MediaAttachmentReference>,
    ) -> Result<SendSummary, AppError> {
        self.send_message_draft_with_local_projection(group, revision, attachments, |_| {})
            .await
    }
    pub(crate) async fn send_message_draft_with_local_projection<F>(
        &mut self,
        group: &GroupId,
        revision: crate::MessageDraftRevision,
        attachments: Vec<MediaAttachmentReference>,
        on_projection: F,
    ) -> Result<SendSummary, AppError>
    where
        F: FnMut(crate::AppProjectionUpdate),
    {
        let group = &self.resolve_group_id(group)?;
        self.ensure_chat_hydrated(group)?;
        self.ensure_group_application_messages_allowed(group)?;
        let selected = self
            .app
            .selected_message_draft(&self.state.label, &hex::encode(group.as_slice()))?;
        if selected.revision != revision {
            return Err(AppError::MessageDraftRevisionConflict);
        }
        let draft = selected
            .draft
            .ok_or_else(|| AppError::InvalidMessageDraft("draft is empty".into()))?;
        if (!attachments.is_empty() || !draft.media_attachments.is_empty())
            && !self.app.draft_media_matches_refs(
                &self.state.label,
                &self.app.account_storage(&self.state.label)?,
                &revision,
                &draft,
                &attachments,
            )?
        {
            return Err(AppError::InvalidMessageDraft(
                "prepared media must match the selected draft".into(),
            ));
        }
        let (intent, media_reply) = if attachments.is_empty() {
            match draft.reply_to_message_id_hex {
                Some(target_message_id) => (
                    AppMessageIntent::Reply {
                        target_message_id,
                        text: draft.content,
                        tags: Vec::new(),
                    },
                    None,
                ),
                None => (
                    AppMessageIntent::Chat {
                        content: draft.content,
                    },
                    None,
                ),
            }
        } else {
            self.sync_runtime_groups_for_send(
                "send_message_draft_with_local_projection",
                Some(group),
            )
            .await?;
            self.validate_draft_media_references(group, &attachments)?;
            (
                AppMessageIntent::Media {
                    message_tags: Vec::new(),
                    attachments,
                    caption: Some(draft.content),
                },
                draft.reply_to_message_id_hex,
            )
        };
        let (_, summary) = self
            .send_app_event_with_draft_context(
                group,
                intent,
                on_projection,
                Some((revision, media_reply)),
            )
            .await?;
        Ok(summary)
    }

    fn validate_draft_media_references(
        &mut self,
        group_id: &GroupId,
        attachments: &[MediaAttachmentReference],
    ) -> Result<(), AppError> {
        // Validate every outbound attachment against the group's exact,
        // profile-selected media version and locator policy.
        let policy = self.encrypted_media_policy_for_group(group_id)?;
        for attachment in attachments {
            attachment.validate_outbound(
                policy.version,
                &policy.allowed_locator_kinds,
                self.app.allow_loopback_blob_endpoints(),
            )?;
        }
        // The `imeta` tag carries no epoch: a recipient derives the media
        // secret from the epoch of the message that delivers the tag. A
        // structurally valid reference whose ciphertext was produced under an
        // earlier epoch would publish successfully and then fail to decrypt for
        // every recipient, so refuse it here, before publication, and ask for
        // a fresh upload. This is the early, typed answer; the binding check is
        // the epoch pin `send_app_event` puts on the send intent, which the
        // engine enforces at encryption time after any convergence it folds
        // into the send, and which keeps the message out of the retention
        // queue while the epoch is unsettled.
        let (sending_epoch, _) = self.encrypted_media_secret(group_id)?;
        let current = self.runtime.epoch_pin(group_id)?;
        if let Some(stale) = attachments
            .iter()
            .find(|attachment| attachment.upload_epoch_pin() != Some(current))
        {
            return Err(AppError::MediaReferenceStaleEpoch {
                source_epoch: stale.source_epoch,
                current_epoch: sending_epoch,
            });
        }
        Ok(())
    }

    /// Read the upload's pin, never manufacture provenance from the branch
    /// this device happens to hold at send time. Legacy/received descriptors
    /// are downloadable but must be uploaded again before an outbound send.
    fn media_send_epoch_pin(
        &self,
        group_id: &GroupId,
        attachments: &[MediaAttachmentReference],
    ) -> Result<Option<cgka_traits::EpochPin>, AppError> {
        let Some(first) = attachments.first() else {
            return Ok(None);
        };
        let pin = first.upload_epoch_pin();
        if pin.is_none()
            || attachments
                .iter()
                .any(|attachment| attachment.upload_epoch_pin() != pin)
        {
            return Err(AppError::MediaReferenceStaleEpoch {
                source_epoch: first.source_epoch,
                current_epoch: self.runtime.epoch_pin(group_id)?.epoch.0,
            });
        }
        Ok(pin)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn send_media_attachments(
        &mut self,
        group_id: &GroupId,
        attachments: Vec<MediaAttachmentReference>,
        caption: Option<String>,
    ) -> Result<SendSummary, AppError> {
        self.send_tagged_media(group_id, attachments, caption, Vec::new())
            .await
    }

    /// Send already-uploaded attachments as one kind-9 chat that also carries
    /// application tags, such as NIP-30 `emoji` tags naming those attachments.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn send_tagged_media(
        &mut self,
        group_id: &GroupId,
        attachments: Vec<MediaAttachmentReference>,
        caption: Option<String>,
        message_tags: Vec<Vec<String>>,
    ) -> Result<SendSummary, AppError> {
        let mut admitted_or_unknown = false;
        self.send_tagged_media_tracking_admission(
            group_id,
            attachments,
            caption,
            message_tags,
            &mut admitted_or_unknown,
        )
        .await
    }

    async fn send_tagged_media_tracking_admission(
        &mut self,
        group_id: &GroupId,
        attachments: Vec<MediaAttachmentReference>,
        caption: Option<String>,
        message_tags: Vec<Vec<String>>,
        admitted_or_unknown: &mut bool,
    ) -> Result<SendSummary, AppError> {
        *admitted_or_unknown = false;
        let group_id = &self.resolve_group_id(group_id)?;
        self.ensure_group_application_messages_allowed(group_id)?;
        self.sync_runtime_groups_for_send("send_tagged_media", Some(group_id))
            .await?;
        self.validate_draft_media_references(group_id, &attachments)?;
        let (_event, summary) = self
            .send_app_event_tracking_admission(
                group_id,
                AppMessageIntent::Media {
                    message_tags,
                    attachments,
                    caption,
                },
                admitted_or_unknown,
            )
            .await?;
        Ok(summary)
    }

    /// Build one outbound encrypted-media `imeta` tag using the target
    /// group's actual profile-selected media version and locator policy.
    ///
    /// This is the checked bridge used by host apps for optimistic message
    /// records. It deliberately performs no publish.
    pub async fn build_media_imeta_tag(
        &mut self,
        group_id: &GroupId,
        reference: &MediaAttachmentReference,
    ) -> Result<Vec<String>, AppError> {
        let group_id = &self.resolve_group_id(group_id)?;
        self.ensure_group_application_messages_allowed(group_id)?;
        self.sync_runtime_groups_for_send("build_media_imeta_tag", Some(group_id))
            .await?;
        let policy = self.encrypted_media_policy_for_group(group_id)?;
        reference.build_imeta_tag(
            policy.version,
            &policy.allowed_locator_kinds,
            self.app.allow_loopback_blob_endpoints(),
        )
    }

    /// Stage every body in the media store, upload, then send. A body the
    /// disk cannot hold fails with the storage-full error before any upload.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn upload_media(
        &mut self,
        group_id: &GroupId,
        request: MediaUploadRequest,
    ) -> Result<MediaUploadResult, AppError> {
        let (http, finish) = self
            .prepare_encrypted_media_upload(group_id, request)
            .await?;
        let (result, uploads) = http.run().await?;
        let (result, handoff) = self
            .finish_encrypted_media_upload(finish, result, uploads)
            .await?;
        // Returned to the caller here: the descriptors are delivered.
        if let Some(handoff) = handoff {
            handoff.into_tokens();
        }
        Ok(result)
    }

    /// Cheap exclusive-client setup for an encrypted-media upload. The returned
    /// HTTP job must run without holding `&mut AppClient` so the account worker
    /// can keep polling inbound delivery.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) async fn prepare_encrypted_media_upload(
        &mut self,
        group_id: &GroupId,
        request: MediaUploadRequest,
    ) -> Result<(EncryptedMediaUploadHttp, EncryptedMediaUploadFinish), AppError> {
        self.prepare_encrypted_media_upload_payload(
            group_id,
            crate::media::file_transfer::MediaUploadPayload::Bytes(request),
        )
        .await
    }

    pub(crate) async fn prepare_encrypted_media_upload_payload(
        &mut self,
        group_id: &GroupId,
        request: crate::media::file_transfer::MediaUploadPayload,
    ) -> Result<(EncryptedMediaUploadHttp, EncryptedMediaUploadFinish), AppError> {
        if let crate::media::file_transfer::MediaUploadPayload::Files(_, ref control) = request {
            control.check()?;
        }
        let group_id = &self.resolve_group_id(group_id)?;
        self.ensure_chat_hydrated(group_id)?;
        self.ensure_group_application_messages_allowed(group_id)?;
        self.sync_runtime_groups_for_send("prepare_encrypted_media_upload_payload", Some(group_id))
            .await?;
        let server = request.server().clone();
        let (policy, upload_plan) = self.media_upload_endpoints(group_id, server.is_some())?;
        let allow_loopback = self.app.allow_loopback_blob_endpoints();
        let (source_epoch, media_secret) = self.encrypted_media_secret(group_id)?;
        // No await or engine mutation separates these reads on the worker.
        // Both methods include a pending commit's epoch, if one exists.
        let source_pin = self.runtime.epoch_pin(group_id)?;
        crate::messages::validate_message_tags(request.tags())?;
        let message_tags = request.tags().to_vec();
        let should_send = request.send();
        let caption = request.caption().clone();
        request.validate()?;
        let (control, rules) = match &request {
            crate::media::file_transfer::MediaUploadPayload::Files(_, control) => {
                (Some(control.clone()), crate::media::UploadRules::File)
            }
            crate::media::file_transfer::MediaUploadPayload::Bytes(_) => {
                (None, crate::media::UploadRules::Bytes)
            }
        };
        let storage = self.account_storage()?;
        let media = self.app.account_media_store(&self.state.label, &storage)?;
        let account_dir = self.app.account_dir(&self.state.label);
        let fallback_policy =
            crate::runtime::attachment_controls::default_policy(&self.app.inner.config);
        Ok((
            EncryptedMediaUploadHttp {
                app: self.app.clone(),
                account_label: self.state.label.clone(),
                request,
                source_epoch,
                source_epoch_identity: hex::encode(source_pin.identity),
                media_secret: media_secret.clone(),
                version: policy.version,
                default_endpoints: upload_plan.primary,
                mirror_trusted_endpoints: upload_plan.mirror_trusted,
                allowed_locator_kinds: policy.allowed_locator_kinds,
                allow_loopback_http: allow_loopback,
                transport: self.blossom_http_transport.clone(),
                storage,
                media,
                account_dir,
                fallback_policy,
                tasks: crate::runtime::account_worker::WorkerTaskScope::new(),
                retention_group: group_id.clone(),
                audit: crate::media::audit::MediaAuditSink::live(
                    self.audit.clone(),
                    self.app.audit_consent_tracker(),
                ),
            },
            EncryptedMediaUploadFinish {
                group_id: group_id.clone(),
                source_epoch,
                media_secret,
                should_send,
                caption,
                message_tags,
                control,
                server,
                reuploads: 0,
                rules,
                hold: upload_holds::UploadHold::new(
                    self.upload_holds.clone(),
                    self.app.clone(),
                    group_id.clone(),
                ),
            },
        ))
    }

    /// The group's media policy and the resolved default Blossom upload plan
    /// when the request names no explicit server (mdk#4626):
    /// - Primary endpoints preserve usable group endpoints strictly in group
    ///   policy order (so cross-deployment receivers that trust the group's
    ///   first endpoint keep auto-fetch even on partial overlap), followed by
    ///   remaining usable deployment endpoints only as outage fallback if every
    ///   group endpoint fails.
    /// - When the winning primary server is not in the active deployment's
    ///   receiver-fetchable trusted subset, the upload best-effort mirrors the
    ///   exact same ciphertext (with the same ephemeral upload key) to a
    ///   receiver-fetchable deployment server (preferring one also in the
    ///   group's endpoints, bounded by a shared per-batch mirror budget and
    ///   skipping failed mirror servers within the batch). Mirroring is skipped
    ///   when the winning primary server is already in that receiver-fetchable
    ///   deployment subset.
    /// - Empty when the request names its own explicit `blossom_server`.
    fn media_upload_endpoints(
        &self,
        group_id: &GroupId,
        has_explicit_server: bool,
    ) -> Result<
        (
            crate::groups::AppEncryptedMediaPolicy,
            crate::media::DefaultUploadPlan,
        ),
        AppError,
    > {
        let policy = self.encrypted_media_policy_for_group(group_id)?;
        // `upload_encrypted_media` always performs Blossom upload semantics and
        // emits a `blossom-v1` locator, so every default upload candidate MUST be
        // a Blossom endpoint. Private, link-local, documentation, IPv6-transition,
        // multicast, and HTTPS-loopback hosts are always skipped (`host_safety.rs`);
        // cleartext HTTP loopback endpoints are skipped unless dev/test loopback is
        // explicitly enabled (`allow_loopback_blob_endpoints`). An explicit
        // per-request `blossom_server` pins the upload to that single server
        // without failover or deployment mirroring, while the group policy must
        // still allow `blossom-v1` locators.
        let allow_loopback = self.app.allow_loopback_blob_endpoints();
        let policy_allows_blossom = policy.allowed_locator_kinds.is_empty()
            || policy
                .allowed_locator_kinds
                .iter()
                .any(|kind| kind == BLOSSOM_LOCATOR_KIND_V1);
        if !policy_allows_blossom {
            return Err(AppError::InvalidEncryptedMedia(
                "group policy does not allow any Blossom endpoint for upload".into(),
            ));
        }
        if has_explicit_server {
            return Ok((policy, crate::media::DefaultUploadPlan::default()));
        }
        let trusted_endpoints = self.deployment_trusted_blob_endpoints();
        let plan = crate::media::resolve_default_upload_plan(
            &trusted_endpoints,
            &policy.default_blob_endpoints,
            allow_loopback,
        );
        if plan.primary.is_empty() {
            return Err(AppError::InvalidEncryptedMedia(
                "neither the group policy nor the active deployment has a usable Blossom endpoint for upload"
                    .into(),
            ));
        }
        Ok((policy, plan))
    }

    /// When the group moved to another epoch or branch while a completed
    /// upload was on the network, its references would be refused as stale
    /// (mdk#2158). Prepare encrypting the staged bodies again at the current
    /// epoch, and point `finish` at it, up to [`MAX_EPOCH_REUPLOADS`] times.
    /// When a `ReInit` replaced the group meanwhile, the current epoch is the
    /// successor's, the chat's lineage head, and `finish` moves there with
    /// the staging (mdk#4194).
    /// `None` when the references are still current. Once the bound is spent
    /// the upload fails as stale, so no caller gets references it cannot send.
    /// Once the caller stopped waiting (`caller_waiting` false), an
    /// upload-only result has no one to receive it and is not uploaded again,
    /// while an upload that sends still is: dropping the wait is not a
    /// cancellation, so the message goes out either way.
    pub(crate) fn prepare_reupload_after_epoch_change(
        &mut self,
        finish: &mut EncryptedMediaUploadFinish,
        result: &MediaUploadResult,
        caller_waiting: bool,
        audit: crate::media::audit::MediaAuditSink,
    ) -> Result<Option<StagedReupload>, AppError> {
        if !caller_waiting && !finish.should_send {
            return Ok(None);
        }
        let group_id = self.resolve_group_id(&finish.group_id)?;
        let Some(uploaded) = result
            .attachments
            .first()
            .and_then(|attachment| attachment.reference.upload_epoch_pin())
        else {
            return Ok(None);
        };
        // A group that ended, is disbanding, or that this device cannot read
        // as live (quarantined) has no epoch to upload at, and once a disband
        // settles no MLS state to read one from: leave the result as it is,
        // so a send reports the group's state, as it does for an upload no
        // commit overtook. A group only seeded at open is hydrated first, as
        // the worker hydrates a group before it acts on it.
        let _ = self.runtime.ensure_group_hydrated(&group_id);
        let live = self
            .runtime
            .group_record(&group_id)
            .is_ok_and(|group| !group.is_terminal());
        if !live || self.runtime.disbanding_in_progress(&group_id)? {
            return Ok(None);
        }
        let current = self.runtime.epoch_pin(&group_id)?;
        if current == uploaded {
            return Ok(None);
        }
        // A host's cancellation wins over a spent bound, as it does at
        // admission (`finish_encrypted_media_upload`).
        if let Some(control) = &finish.control {
            control.check()?;
        }
        if finish.reuploads >= MAX_EPOCH_REUPLOADS {
            return Err(AppError::MediaReferenceStaleEpoch {
                source_epoch: uploaded.epoch.0,
                current_epoch: current.epoch.0,
            });
        }
        // Spend no transfer on a group that no longer takes messages.
        self.ensure_group_application_messages_allowed(&group_id)?;
        let (policy, upload_plan) =
            self.media_upload_endpoints(&group_id, finish.server.is_some())?;
        let (source_epoch, media_secret) = self.encrypted_media_secret(&group_id)?;
        // As in prepare: no await or engine mutation separates these reads.
        let source_pin = self.runtime.epoch_pin(&group_id)?;
        let storage = self.account_storage()?;
        let media = self.app.account_media_store(&self.state.label, &storage)?;
        finish.group_id = group_id.clone();
        finish.hold.move_to(&group_id);
        finish.source_epoch = source_epoch;
        finish.media_secret = media_secret.clone();
        finish.reuploads += 1;
        tracing::info!(
            target: "marmot_app::media",
            method = "reupload_after_epoch_change",
            attempt = finish.reuploads,
            attachments = result.attachments.len(),
            "upload overtaken by an epoch change; uploading again"
        );
        Ok(Some(StagedReupload {
            group_id_hex: hex::encode(group_id.as_slice()),
            source_epoch,
            source_epoch_identity: hex::encode(source_pin.identity),
            media_secret,
            version: policy.version,
            default_endpoints: upload_plan.primary,
            mirror_trusted_endpoints: upload_plan.mirror_trusted,
            allowed_locator_kinds: policy.allowed_locator_kinds,
            allow_loopback_http: self.app.allow_loopback_blob_endpoints(),
            server: finish.server.clone(),
            transport: self.blossom_http_transport.clone(),
            storage,
            media,
            control: finish.control.clone(),
            rules: finish.rules,
            audit,
        }))
    }

    /// Complete a successful upload. `uploads` keeps owning the staged
    /// uploads until a message admits them; a cancellation or a refused send
    /// releases them, and so does dropping this future before admission. An
    /// upload-only request returns the guard still armed: whoever delivers
    /// the descriptors disarms it once the caller has them.
    pub(crate) async fn finish_encrypted_media_upload(
        &mut self,
        mut finish: EncryptedMediaUploadFinish,
        mut result: MediaUploadResult,
        mut uploads: crate::media::outgoing::OutgoingUploads,
    ) -> Result<
        (
            MediaUploadResult,
            Option<crate::media::outgoing::OutgoingUploads>,
        ),
        AppError,
    > {
        if !finish.should_send {
            if let Some(control) = &finish.control
                && let Err(error) = control.check()
            {
                uploads.release().await;
                return Err(error);
            }
            // Upload only: the host sends the references later, and admission
            // then protects the bound uploads; unsent ones expire.
            finish.hold.hand_over();
            return Ok((result, Some(uploads)));
        }
        uploads.detach_mirror_host_cancel();
        if let Some(control) = &finish.control
            && let Err(error) = control.check()
        {
            uploads.release().await;
            return Err(error);
        }
        let attachments: Vec<_> = result
            .attachments
            .iter()
            .map(|attachment| attachment.reference.clone())
            .collect();
        let mut admitted_or_unknown = false;
        let summary = match self
            .send_tagged_media_tracking_admission(
                &finish.group_id,
                attachments,
                finish.caption.clone(),
                finish.message_tags.clone(),
                &mut admitted_or_unknown,
            )
            .await
        {
            Ok(summary) => summary,
            Err(error) => {
                // Keep the background mirror alive whenever the send may have
                // been admitted (including ambiguous transport/storage errors);
                // definite pre-admission refusals drop the guard and cancel it.
                if admitted_or_unknown {
                    uploads.let_mirror_go();
                }
                uploads.release().await;
                return Err(error);
            }
        };
        // Admitted: the message's descriptors own the uploads now.
        uploads.into_tokens();
        // The post-publish projection now durably references this source
        // epoch. Persist again so a prior final-reference retirement cannot
        // suppress the secret needed by the newly retained message.
        if let Err(error) = self.remember_encrypted_media_epoch_secret(
            &finish.group_id,
            finish.source_epoch,
            finish.media_secret.as_ref(),
        ) {
            // Publication already succeeded. Do not report a false send
            // failure that could make the caller publish a duplicate; the
            // normal current-epoch cache pass can retry this durable write.
            tracing::warn!(
                target: "marmot_app::media",
                method = "finish_encrypted_media_upload",
                error_code = "encrypted_media_secret_cache_skipped",
                error_kind = error.privacy_safe_kind(),
                "failed to cache encrypted media source epoch secret after publish",
            );
        }
        result.sent = Some(summary);
        Ok((result, None))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn download_media(
        &mut self,
        group_id: &GroupId,
        reference: MediaAttachmentReference,
    ) -> Result<MediaDownloadResult, AppError> {
        self.prepare_encrypted_media_download(group_id, reference)
            .await?
            .run(None)
            .await
    }

    /// Refuse a one-shot media fetch with [`AppError::HeldForBlockedAccount`]
    /// while this account blocks the author of the message carrying
    /// `reference` (mdk#4230): `message_id_hex` when the caller names it,
    /// which must be a stored message whose tags carry the reference, or
    /// otherwise any message of the chat whose attachment history names the
    /// reference's ciphertext. Fails closed as `MediaUnfetchable` when no such
    /// carrier is stored, since then its author cannot be checked. Reads the
    /// block list now: callers check right before the fetch starts.
    pub(crate) fn ensure_media_author_not_blocked(
        &self,
        group_id: &GroupId,
        message_id_hex: Option<&str>,
        reference: &MediaAttachmentReference,
    ) -> Result<(), AppError> {
        let storage = self.account_storage()?;
        let app = storage.app_storage();
        let group_id_hex = hex::encode(group_id.as_slice());
        let blocked = match message_id_hex {
            Some(message) => app.message_carrier_author_blocked(
                &group_id_hex,
                message,
                reference.source_epoch,
                &reference.ciphertext_sha256,
            )?,
            None => app.attachment_ciphertext_author_blocked(
                &group_id_hex,
                reference.source_epoch,
                &reference.ciphertext_sha256,
            )?,
        };
        match blocked {
            Some(false) => Ok(()),
            Some(true) => Err(AppError::HeldForBlockedAccount),
            None => Err(AppError::MediaUnfetchable(
                "the attachment's message is not stored in this chat".into(),
            )),
        }
    }

    #[cfg(test)]
    pub(crate) fn prepare_background_attachment_download(
        &self,
        group_id: &GroupId,
        reference: MediaAttachmentReference,
        max_bytes: u64,
    ) -> Result<Option<EncryptedMediaDownloadHttp>, AppError> {
        self.prepare_background_attachment_download_for_message(
            group_id, None, reference, max_bytes, true,
        )
    }

    /// Storage-only preparation for automatic work. Received-message projection
    /// caches each message's source-epoch secret and sync warms current epochs;
    /// missing/retired epoch material cannot trigger engine hydration here.
    /// Queued explicit work first calls `cache_attachment_source_epoch_secret`.
    /// The key a sibling sent with this very message (`message_id_hex`, when
    /// this device imported it) opens it first: this device's own secret for
    /// that epoch number can come from a branch it left. A message this device
    /// received waits for its secret.
    fn resolve_message_origin_group_id(
        &self,
        head_group_id: &GroupId,
        message_id_hex: Option<&str>,
    ) -> Result<GroupId, AppError> {
        let Some(message_id_hex) = message_id_hex else {
            return Ok(head_group_id.clone());
        };
        let head_hex = hex::encode(head_group_id.as_slice());
        if let Some(origin_hex) = self
            .app_storage()?
            .message_origin_group_id_hex(&head_hex, message_id_hex)?
        {
            return Ok(GroupId::new(hex::decode(&origin_hex)?));
        }
        Ok(head_group_id.clone())
    }

    fn deployment_trusted_blob_endpoints(&self) -> Vec<AppBlobEndpoint> {
        self.app
            .deployment()
            .new_group_media_endpoints
            .iter()
            .map(|base_url| AppBlobEndpoint {
                locator_kind: BLOSSOM_LOCATOR_KIND_V1.to_owned(),
                base_url: base_url.clone(),
            })
            .collect()
    }

    fn deployment_trusted_fetch_endpoints(&self) -> Vec<AppBlobEndpoint> {
        crate::media::usable_deployment_fetch_endpoints(
            &self.app.deployment().new_group_media_endpoints,
            self.app.allow_loopback_blob_endpoints(),
        )
    }

    pub(crate) fn prepare_background_attachment_download_for_message(
        &self,
        group_id: &GroupId,
        message_id_hex: Option<&str>,
        reference: MediaAttachmentReference,
        max_bytes: u64,
        allow_untrusted_locators: bool,
    ) -> Result<Option<EncryptedMediaDownloadHttp>, AppError> {
        let group_id = &self.resolve_existing_group(group_id)?;
        let policy = self
            .state
            .groups
            .iter()
            .find(|group| group.group_id_hex == hex::encode(group_id.as_slice()))
            .ok_or_else(|| AppError::InvalidEncryptedMedia("group projection unavailable".into()))?
            .encrypted_media
            .endpoint_policy()?;
        let version = EncryptedMediaVersion::parse(&reference.version)?;
        let storage = self.account_storage()?;
        let origin_group_id = self.resolve_message_origin_group_id(group_id, message_id_hex)?;
        let imported =
            self.imported_media_file_key(&origin_group_id, message_id_hex, &reference)?;
        let key = if let Some(key) = imported {
            MediaDownloadKey::File(key)
        } else if storage
            .app_storage()
            .encrypted_media_epoch_secret_may_be_served(
                &hex::encode(origin_group_id.as_slice()),
                reference.source_epoch,
            )?
            && let Some(secret) = self.cached_encrypted_media_epoch_secret(
                &origin_group_id,
                version.component_id(),
                reference.source_epoch,
            )?
        {
            MediaDownloadKey::EpochSecret(SecretBytes::new(secret))
        } else {
            return Ok(None);
        };
        Ok(Some(EncryptedMediaDownloadHttp {
            reference,
            key,
            trusted_blob_endpoints: self.deployment_trusted_fetch_endpoints(),
            default_blob_endpoints: policy.default_blob_endpoints,
            allow_untrusted_locators,
            allowed_locator_kinds: policy.allowed_locator_kinds,
            transport: self
                .blossom_http_transport
                .clone()
                .with_download_limit(max_bytes),
            audit_observation: crate::media::audit::new_download_observation(&self.audit),
        }))
    }

    /// Cache `reference`'s source-epoch secret, exported live or derived from
    /// the epoch's retained anchor, as the `DownloadMedia` command does. Queued
    /// explicit work (Retry, download again) needs this for references projected
    /// before their source epoch was cached. Reads live engine state only: an
    /// unhydrated group errors instead of hydrating.
    /// A message this device imported with its file's key (mdk#2628 4.2a)
    /// needs no epoch secret.
    pub(crate) fn cache_attachment_source_epoch_secret(
        &self,
        group_id: &GroupId,
        message_id_hex: &str,
        reference: &MediaAttachmentReference,
    ) -> Result<(), AppError> {
        let group_id = &self.resolve_existing_group(group_id)?;
        let origin_group_id =
            self.resolve_message_origin_group_id(group_id, Some(message_id_hex))?;
        let component_id = EncryptedMediaVersion::parse(&reference.version)?.component_id();
        if self
            .imported_media_file_key(&origin_group_id, Some(message_id_hex), reference)?
            .is_some()
        {
            return Ok(());
        }
        match self.encrypted_media_secret_if_available(
            &origin_group_id,
            reference.source_epoch,
            component_id,
        )? {
            EpochMediaSecret::Available(_) => Ok(()),
            EpochMediaSecret::Unavailable(error) => Err(error),
        }
    }

    /// See [`chat_history::imported_file_key_for_reference`] (mdk#2628 4.2a).
    fn imported_media_file_key(
        &self,
        group_id: &GroupId,
        message_id_hex: Option<&str>,
        reference: &MediaAttachmentReference,
    ) -> Result<Option<zeroize::Zeroizing<[u8; 32]>>, AppError> {
        chat_history::imported_file_key_for_reference(
            &self.app_storage()?,
            &hex::encode(group_id.as_slice()),
            message_id_hex,
            reference,
            self.app.allow_loopback_blob_endpoints(),
        )
    }

    pub(crate) async fn prepare_encrypted_media_download(
        &mut self,
        group_id: &GroupId,
        reference: MediaAttachmentReference,
    ) -> Result<EncryptedMediaDownloadHttp, AppError> {
        let group_id = &self.resolve_group_id(group_id)?;
        self.ensure_chat_hydrated(group_id)?;
        if self
            .app
            .stored_group_standing(&self.state.label, &hex::encode(group_id.as_slice()))?
            .is_none_or(|standing| standing.pending_confirmation)
        {
            return Err(AppError::MediaUnfetchable(
                "the chat's invitation has not been accepted".into(),
            ));
        }
        let policy = self.encrypted_media_policy_for_group(group_id)?;
        // The current group policy governs fetch endpoints, but the retained
        // attachment's own version governs KDF/AAD and which versioned cache
        // row contains its source-epoch exporter. Adopted V1 -> V2 migration
        // deliberately leaves historical V1 references as V1.
        let reference_version = EncryptedMediaVersion::parse(&reference.version)?;
        // Secrets are keyed by the ReInit hop the message was sent in, and
        // epochs restart at each ReInit, so the hop comes from the chat's
        // attachment history; the head when no earlier hop names this file.
        let ciphertext_sha256 = reference.ciphertext_sha256.to_ascii_lowercase();
        let key_group_id = match self.app_storage()?.attachment_ciphertext_hop(
            &hex::encode(group_id.as_slice()),
            reference.source_epoch,
            &ciphertext_sha256,
        )? {
            Some(hop) => GroupId::new(hex::decode(hop)?),
            None => group_id.clone(),
        };
        let group_id = &key_group_id;
        // The host names no message, so an imported key opens the file when it
        // came with a message that names this very file (mdk#2628 4.2a).
        let key = match self.imported_media_file_key(group_id, None, &reference)? {
            Some(key) => MediaDownloadKey::File(key),
            None => match self.encrypted_media_secret_if_available(
                group_id,
                reference.source_epoch,
                reference_version.component_id(),
            )? {
                EpochMediaSecret::Available(secret) => MediaDownloadKey::EpochSecret(secret),
                EpochMediaSecret::Unavailable(error) => return Err(error),
            },
        };
        Ok(EncryptedMediaDownloadHttp {
            reference,
            key,
            trusted_blob_endpoints: self.deployment_trusted_fetch_endpoints(),
            default_blob_endpoints: policy.default_blob_endpoints,
            allow_untrusted_locators: true,
            allowed_locator_kinds: policy.allowed_locator_kinds,
            transport: self.blossom_http_transport.clone(),
            audit_observation: crate::media::audit::new_download_observation(&self.audit),
        })
    }

    /// Encrypt + upload a group avatar to Blossom, then publish the
    /// `marmot.group.blossom.image.v1` component via an MLS commit. Admin
    /// authorization is enforced by the engine on send. Passing an empty
    /// `plaintext` clears the image.
    pub async fn update_group_image(
        &mut self,
        group_id: &GroupId,
        plaintext: Vec<u8>,
        media_type: &str,
    ) -> Result<SendSummary, AppError> {
        self.group_action("image_update")
            .run_async(
                boxed(move || async move {
                    let group_id = &self.resolve_group_id(group_id)?;
                    self.ensure_group_application_messages_allowed(group_id)?;
                    self.ensure_group_commit_admitted(group_id)?;
                    let audit_context = Self::local_human_action_context(
                        "update_group_image",
                        vec!["image"],
                        vec![GROUP_BLOSSOM_IMAGE_COMPONENT_ID],
                        None,
                    );
                    self.sync_runtime_groups_for_send("update_group_image", Some(group_id))
                        .await?;
                    let input = if plaintext.is_empty() {
                        AppGroupImageInput::default()
                    } else {
                        let endpoint = self.app.deployment().group_image_endpoint_for(None)?;
                        let step =
                            self.lane_step(crate::RuntimePerformanceOperation::GroupImageUpload);
                        let upload = upload_group_image(
                            &plaintext,
                            media_type,
                            &endpoint,
                            &self.blossom_http_transport,
                        )
                        .await;
                        step.finish(&upload);
                        AppGroupImageInput::from(upload?)
                    };
                    let component = AppGroupImageComponent::new(input);
                    let data = hex::decode(&component.data_hex)?;
                    let update = AppComponentData {
                        component_id: GROUP_BLOSSOM_IMAGE_COMPONENT_ID,
                        data,
                    };
                    let effects = self
                        .send_app_component_update(group_id, update, audit_context)
                        .await?;
                    let summary = send_summary_from_effects(&effects);
                    self.refresh_and_save_group(group_id)?;
                    Ok(summary)
                }),
                marmot_observability::success_or_failure,
            )
            .await
    }

    pub(crate) async fn prepare_group_image_download(
        &mut self,
        group_id: &GroupId,
    ) -> Result<GroupImageDownloadHttp, AppError> {
        let group_id = &self.resolve_existing_group(group_id)?;
        self.sync_runtime_groups_for_send("prepare_group_image_download", Some(group_id))
            .await?;
        let mut input = self.image_for_group(group_id);
        GroupImageDownloadHttp::try_from_input(
            &mut input,
            || self.app.deployment().group_image_endpoint_for(None),
            self.blossom_http_transport.clone(),
        )
    }

    /// Send an app-defined event with an arbitrary non-reserved kind. `tags`
    /// and `content` pass through verbatim; kinds MDK owns (chat, reaction,
    /// edit, delete, agent, group system, push token, device group) are
    /// rejected so an app cannot forge protocol events.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn send_custom_event(
        &mut self,
        group_id: &GroupId,
        kind: u64,
        tags: Vec<Vec<String>>,
        content: String,
    ) -> Result<SendSummary, AppError> {
        let (_event, summary) = self
            .send_app_event(
                group_id,
                AppMessageIntent::Custom {
                    kind,
                    tags,
                    content,
                },
            )
            .await?;
        Ok(summary)
    }

    pub async fn retry_group_convergence(
        &mut self,
        group_id: &GroupId,
    ) -> Result<SendSummary, AppError> {
        let observed = self.app.inner.product_analytics.observed(
            crate::ProductFamily::Recovery,
            "convergence",
            crate::ProductUnit::Action,
        );
        observed
            .run_async(
                boxed(move || async move {
                    let group_id = &self.resolve_existing_group(group_id)?;

                    // Unlike a send, a convergence retry needs live subscriptions, and its
                    // pass re-syncs routes before checkpointing. Refuse it up front rather
                    // than publish and then fail that checkpoint.
                    self.sync_runtime_groups().await?;
                    // An explicit retry is the user's evidence: a parked or backing-off
                    // pass makes its next attempt now (mdk#2684). The worker's next
                    // schedule read re-arms the group whatever the attempt returns: an
                    // advance that errors before it re-parks the pass would otherwise
                    // leave it due with no wake.
                    if self.runtime.retry_failed_convergence_pass(group_id)? {
                        self.pending_convergence_groups.insert(group_id.clone());
                    }
                    #[cfg(test)]
                    if std::mem::take(&mut self.fail_next_convergence_retry_advance) {
                        return Err(AppError::Storage(cgka_traits::storage::StorageError::Busy(
                            "injected convergence retry advance failure".to_owned(),
                        )));
                    }
                    let effects = self.runtime.advance_convergence(group_id).await?;
                    self.observe_convergence_retry_effects(group_id, &effects)
                        .await
                }),
                marmot_observability::success_or_failure,
            )
            .await
    }

    /// Project one convergence retry's effects, split from the advance itself so
    /// the projection is exercisable against a given batch of effects.
    pub(crate) async fn observe_convergence_retry_effects(
        &mut self,
        group_id: &GroupId,
        effects: &marmot_session::AccountDeviceEffects,
    ) -> Result<SendSummary, AppError> {
        // Manual and scheduled retries consume the same one-shot native events.
        // Reuse their complete observer, including reportless membership effects,
        // source finalization, route refresh, and persistence before broadcasting.
        self.observe_scheduled_convergence_effects(group_id, effects)
            .await?;
        let mut summary = self.take_pending_applied_sync_summary();
        self.drain_epoch_stall_escalations(&mut summary);
        self.pending_projection_updates
            .extend(std::mem::take(&mut summary.projection_updates));
        self.pending_applied_sync_summary.merge(summary);
        Ok(send_summary_from_effects(effects))
    }

    pub async fn update_group_profile(
        &mut self,
        group_id: &GroupId,
        name: Option<&str>,
        description: Option<&str>,
    ) -> Result<SendSummary, AppError> {
        self.group_action("profile_update")
            .run_async(
                boxed(move || async move {
                    if name.is_none() && description.is_none() {
                        return Err(AppError::InvalidGroupProfile(
                            "name or description is required".into(),
                        ));
                    }
                    validate_group_profile(name.unwrap_or(""), description.unwrap_or(""))?;
                    let group_id = &self.resolve_existing_group(group_id)?;
                    self.ensure_group_commit_admitted(group_id)?;
                    let mut fields = Vec::new();
                    if name.is_some() {
                        fields.push("name");
                    }
                    if description.is_some() {
                        fields.push("description");
                    }
                    let audit_context = Self::local_human_action_context(
                        "update_group_profile",
                        fields,
                        vec![GROUP_PROFILE_COMPONENT_ID],
                        None,
                    );

                    self.sync_runtime_groups_for_send("update_group_profile", Some(group_id))
                        .await?;
                    let effects = self
                        .runtime
                        .send_host_change_with_audit_context(
                            SendIntent::UpdateGroupData {
                                group_id: group_id.clone(),
                                name: name.map(ToOwned::to_owned),
                                description: description.map(ToOwned::to_owned),
                            },
                            audit_context.clone(),
                        )
                        .await?;
                    let _ = self.note_local_sibling_recovery_baseline_mutated(group_id, false);
                    self.observe_recovery_evidence_then_fail_if_publish_failed_and_finish_sync(
                        &effects,
                        |this| {
                            this.record_human_action_succeeded(group_id, &audit_context, &effects);
                            this.remember_published_reports(&effects);
                            let group_metadata = this.runtime.group_record(group_id).ok();
                            let projection =
                                this.event_group_projection(group_id, group_metadata.as_ref())?;
                            add_group(
                                &mut this.state,
                                group_id,
                                &projection,
                                GroupConfirmationProjection::Preserve,
                            );
                            this.mark_group_projection_dirty(group_id);
                            Ok(())
                        },
                    )
                    .await?;
                    Ok(send_summary_from_effects(&effects))
                }),
                marmot_observability::success_or_failure,
            )
            .await
    }

    fn ensure_chat_hydrated(&mut self, group_id: &GroupId) -> Result<(), AppError> {
        self.ensure_group(group_id)?;
        if !self.runtime.ensure_group_hydrated(group_id)?
            || group_is_quarantined(&self.runtime, group_id)
        {
            return Err(AppError::UnknownGroup(hex::encode(group_id.as_slice())));
        }
        Ok(())
    }

    pub(crate) fn resolve_group_id(&self, group_id: &GroupId) -> Result<GroupId, AppError> {
        if self.engine_storage.is_closed()
            || self
                .app
                .inner
                .storage_closed
                .load(std::sync::atomic::Ordering::Acquire)
        {
            return Ok(group_id.clone());
        }
        let requested_hex = hex::encode(group_id.as_slice());
        let chain = self
            .app_storage()?
            .reinit_lineage_chain_hex_rw(&requested_hex)?;
        for hop_hex in chain.into_iter().rev() {
            if self.state.groups.get_hex(&hop_hex).is_some()
                && let Ok(bytes) = hex::decode(&hop_hex)
            {
                return Ok(GroupId::new(bytes));
            }
        }
        Ok(group_id.clone())
    }

    fn resolve_group_chain_hex(&self, group_id: &GroupId) -> Result<Vec<String>, AppError> {
        let mut chain = Vec::new();
        let mut seen = HashSet::new();
        let mut push_hex = |hex_id: String| {
            if seen.insert(hex_id.clone()) {
                chain.push(hex_id);
            }
        };
        let head = self.resolve_group_id(group_id)?;
        let head_hex = hex::encode(head.as_slice());
        if !self
            .app
            .inner
            .storage_closed
            .load(std::sync::atomic::Ordering::Acquire)
        {
            for hop_hex in self.app_storage()?.reinit_lineage_chain_hex_rw(&head_hex)? {
                push_hex(hop_hex);
            }
        }
        push_hex(hex::encode(group_id.as_slice()));
        Ok(chain)
    }

    pub(crate) fn resolve_existing_group(&self, group_id: &GroupId) -> Result<GroupId, AppError> {
        let group = self.resolve_group_id(group_id)?;
        self.ensure_group(&group)?;
        Ok(group)
    }

    fn ensure_group(&self, group_id: &GroupId) -> Result<(), AppError> {
        let group_id_hex = hex::encode(group_id.as_slice());
        if self.state.groups.get_hex(&group_id_hex).is_some() {
            Ok(())
        } else {
            Err(AppError::UnknownGroup(group_id_hex))
        }
    }

    /// Run one bounded, targeted catch-up for `group_id` when it is currently
    /// held behind an active epoch-gap gate (`GroupCatchingUp`, mdk#2283).
    ///
    /// Returns [`GroupCatchUpOutcome::NotBehind`] immediately when the group is
    /// not behind. Otherwise wakes a single-group, backoff-bypassing fetch +
    /// drain inside the existing recovery runner scoped strictly to `group_id`'s
    /// current and retained routes, returning as soon as the epoch advances /
    /// gap clears, no actionable work remains, the clamped `budget` expires, or
    /// cancellation/shutdown begins.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn catch_up_group(
        &mut self,
        group_id: &GroupId,
        budget: Option<Duration>,
    ) -> Result<crate::GroupCatchUpOutcome, AppError> {
        let deadline = tokio::time::Instant::now() + crate::clamp_group_catch_up_budget(budget);
        self.catch_up_group_until_cancellable(
            group_id,
            deadline,
            tokio_util::sync::CancellationToken::new(),
            None,
        )
        .await
    }

    pub(crate) async fn catch_up_group_until_cancellable(
        &mut self,
        group_id: &GroupId,
        deadline: tokio::time::Instant,
        cancel: tokio_util::sync::CancellationToken,
        spawned: Option<&mut history_recovery::recovery_runner::host::SpawnedRunner>,
    ) -> Result<crate::GroupCatchUpOutcome, AppError> {
        self.catch_up_group_through_runner(group_id, deadline, cancel, spawned)
            .await
    }

    /// Record that the user accepts the fork risk of changing a group that is
    /// still catching up, after [`AppError::GroupCatchingUp`]. The next group
    /// change attempt at the current local epoch proceeds; the attempt
    /// consumes the acknowledgement whether or not it commits. Returns `false`, recording
    /// nothing, when the group is not catching up.
    pub fn acknowledge_group_catching_up(&mut self, group_id: &GroupId) -> Result<bool, AppError> {
        let group_id = &self.resolve_existing_group(group_id)?;
        let epoch = self.runtime.group_record(group_id)?.epoch;
        let now_ms = recovery::wall_now_ms()?;
        if !self.group_change_catching_up(group_id, epoch, now_ms)? {
            self.stale_commit_acknowledgements.remove(group_id);
            return Ok(false);
        }
        self.stale_commit_acknowledgements
            .insert(group_id.clone(), epoch);
        let _ = self.wake_active_invite_plans_on_connectivity_restored();
        Ok(true)
    }

    /// Admit a group change that prepares a commit: none while the group's
    /// own last commit is pending (mdk#2332), then
    /// [`Self::ensure_group_change_admitted`]. The engine stages one commit at
    /// a time, so no acknowledgement could help: the pending commit wins over
    /// both advisory gates, and leaves their acknowledgements unspent. A
    /// disband or an admin's leave is a request the engine records in any
    /// epoch state, so it stays on the advisory gates alone.
    fn ensure_group_commit_admitted(&mut self, group_id: &GroupId) -> Result<(), AppError> {
        self.ensure_no_pending_commit(group_id)?;
        self.ensure_group_change_admitted(group_id)
    }

    /// Refuse a group change, typed as [`AppError::GroupCommitPending`],
    /// while the group's own last commit is pending (mdk#2332): the engine
    /// prepares a commit, or a member's SelfRemove, only in a stable epoch.
    fn ensure_no_pending_commit(&self, group_id: &GroupId) -> Result<(), AppError> {
        if self.runtime.pending_commit(group_id)?.is_some() {
            tracing::info!(
                target: "marmot_app::client",
                method = "ensure_no_pending_commit",
                "group change refused while the group's own commit is pending"
            );
            return Err(AppError::GroupCommitPending(hex::encode(
                group_id.as_slice(),
            )));
        }
        Ok(())
    }

    /// Admit a group change only past both advisory commit gates.
    ///
    /// **Catching up (mdk#2258).** Unresolved epoch-gap recovery says the group
    /// moved past this device's local epoch. A commit authored from that epoch
    /// forks the group, and fork choice can then rewind everyone else's history
    /// onto it. The pre-send sync only re-registers subscriptions, so it cannot
    /// prove the device caught up. The evidence behind an epoch gap is
    /// undecryptable traffic anyone can mint, so the gate must never wedge a
    /// group: [`Self::acknowledge_group_catching_up`] accepts the fork risk for
    /// the current epoch while automatic recovery is still active. Otherwise
    /// the gate lifts when recovery clears the gap, when automatic epoch-gap
    /// recovery gives up (parks after exhausting its return visits or is
    /// dismissed via `dismiss_history_notice`), when the gap has been open for
    /// [`EPOCH_GAP_SELF_UPDATE_HOLD_MS`] (24 hours), or when the device leaves
    /// the stalled epoch.
    ///
    /// **Undelivered commit (mdk#2255, mdk#2333).** A confirmed own commit is
    /// still owed to a group relay, or a group relay refused it for good. It
    /// confirmed on its first acknowledgement; members who read only the
    /// other relays may not have it, and every further change builds on a
    /// commit they lack. Groups often list a relay that is gone for good and
    /// retried forever, so this gate is advisory too:
    /// [`Self::acknowledge_group_commit_undelivered`] accepts that risk and
    /// dismisses the group's refusals. Otherwise an owed commit stops gating
    /// once every owed relay accepts it; a refusal gates until acknowledged.
    /// A refusal is final, so it gates at once; an owed commit gates only once
    /// it has been owed for [`COMMIT_DELIVERY_GATE_GRACE_SECS`]: the first
    /// publish cuts slower relays off at the first acknowledgement and
    /// retries them 30 s later. The attempt is admitted only while every
    /// commit that gates was owed or refused when the user acknowledged.
    ///
    /// An acknowledgement admits exactly one attempt: an admitted attempt
    /// consumes it even if the change then fails, so a different change asks
    /// again. When the other gate refuses the attempt, a still-valid
    /// acknowledgement is kept, so a caller can satisfy both gates in turn.
    ///
    /// Application messages and leave are not gated: neither commits.
    fn ensure_group_change_admitted(&mut self, group_id: &GroupId) -> Result<(), AppError> {
        let epoch = self.runtime.group_record(group_id)?.epoch;
        let now_ms = recovery::wall_now_ms()?;
        let catching_up = self.group_change_catching_up(group_id, epoch, now_ms)?;
        let now_secs = now_ms / 1_000;
        // A refusal gates at once: it is final when it arrives, so a grace
        // buys nothing (mdk#2333). An owed commit gates once its grace ends.
        let undelivered = self
            .runtime
            .undelivered_commits_in(group_id, None)?
            .0
            .into_iter()
            .filter(|commit| {
                !commit.refused_endpoints.is_empty()
                    || commit_delivery_gates_change(
                        commit.since.0,
                        now_secs,
                        self.commit_delivery_gate_grace_secs,
                    )
            })
            .collect::<Vec<_>>();
        // Stale acknowledgements (another epoch, a commit they did not
        // cover) are discarded.
        let stale_ack = self
            .stale_commit_acknowledgements
            .remove(group_id)
            .filter(|acknowledged| *acknowledged == epoch);
        let undelivered_ack = self
            .undelivered_commit_acknowledgements
            .remove(group_id)
            .filter(|acknowledged| {
                acknowledgement_covers(
                    acknowledged,
                    &undelivered
                        .iter()
                        .map(|commit| &commit.message_id)
                        .collect::<Vec<_>>(),
                )
            });
        let refusal = if catching_up && stale_ack.is_none() {
            tracing::info!(
                target: "marmot_app::client",
                method = "ensure_group_change_admitted",
                "group change refused while epoch-gap recovery is unresolved"
            );
            Some(AppError::GroupCatchingUp(hex::encode(group_id.as_slice())))
        } else if !undelivered.is_empty() && undelivered_ack.is_none() {
            tracing::info!(
                target: "marmot_app::client",
                method = "ensure_group_change_admitted",
                gating_commits = undelivered.len(),
                owed_relays = undelivered
                    .iter()
                    .map(|commit| commit.owed_endpoints.len())
                    .sum::<usize>(),
                refused_relays = undelivered
                    .iter()
                    .map(|commit| commit.refused_endpoints.len())
                    .sum::<usize>(),
                "group change refused while a commit is owed to or refused by a relay"
            );
            Some(AppError::GroupCommitUndelivered(hex::encode(
                group_id.as_slice(),
            )))
        } else {
            None
        };
        if let Some(refusal) = refusal {
            if let Some(acknowledged) = stale_ack {
                self.stale_commit_acknowledgements
                    .insert(group_id.clone(), acknowledged);
            }
            if let Some(acknowledged) = undelivered_ack {
                self.undelivered_commit_acknowledgements
                    .insert(group_id.clone(), acknowledged);
            }
            return Err(refusal);
        }
        if catching_up {
            tracing::info!(
                target: "marmot_app::client",
                method = "ensure_group_change_admitted",
                "user accepted fork risk for a group change while catching up"
            );
        }
        if !undelivered.is_empty() {
            tracing::info!(
                target: "marmot_app::client",
                method = "ensure_group_change_admitted",
                "user accepted a group change while a commit is undelivered"
            );
        }
        Ok(())
    }

    /// Record that the user accepts changing a group whose changes have not
    /// reached every relay, after [`AppError::GroupCommitUndelivered`]. Every
    /// relay refusal in the group is dismissed for good (mdk#2333), and the
    /// next group change attempt proceeds if no commit gates that this did not
    /// cover: each one owed or refused now, inside its grace or past it. The
    /// attempt consumes the acknowledgement whether or not it commits. Returns
    /// `false`, recording nothing, when no relay is owed or has refused a
    /// change of yours.
    pub fn acknowledge_group_commit_undelivered(
        &mut self,
        group_id: &GroupId,
    ) -> Result<bool, AppError> {
        let group_id = &self.resolve_existing_group(group_id)?;
        let (undelivered, _) = self.runtime.undelivered_commits_in(group_id, None)?;
        if undelivered.is_empty() {
            self.undelivered_commit_acknowledgements.remove(group_id);
            return Ok(false);
        }
        self.runtime.acknowledge_commit_refusals(group_id)?;
        self.undelivered_commit_acknowledgements.insert(
            group_id.clone(),
            undelivered
                .into_iter()
                .map(|commit| commit.message_id)
                .collect(),
        );
        let _ = self.wake_active_invite_plans_on_connectivity_restored();
        Ok(true)
    }

    /// The group's changes of yours that were not applied (mdk#2332), oldest
    /// first: each one's caller got an unresolved answer, and its commit was
    /// then rolled back. Each stays until acknowledged by its commit id.
    pub fn group_changes_not_delivered(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<crate::GroupChangeNotDelivered>, AppError> {
        let group_id = &self.resolve_existing_group(group_id)?;
        Ok(self
            .runtime
            .group_changes_not_delivered(group_id)?
            .into_iter()
            .map(crate::GroupChangeNotDelivered::from)
            .collect())
    }

    /// Delete one of [`Self::group_changes_not_delivered`] by its commit id
    /// (mdk#2332). Returns `false`, changing nothing, when the group holds no
    /// such record. A malformed id is an `AppError::Hex`.
    pub fn acknowledge_change_not_delivered(
        &mut self,
        group_id: &GroupId,
        commit_id_hex: &str,
    ) -> Result<bool, AppError> {
        let commit_id = cgka_traits::MessageId::new(hex::decode(commit_id_hex)?);
        let group_id = &self.resolve_existing_group(group_id)?;
        Ok(self
            .runtime
            .acknowledge_change_not_delivered(group_id, &commit_id)?)
    }

    /// The group's own commit that has not confirmed yet, if any (mdk#2332):
    /// `Sending`, or `Stuck` once it is ten minutes past its first attempt
    /// while some relay may hold it and none has acknowledged it. While it is
    /// pending, group changes fail with [`AppError::GroupCommitPending`].
    pub fn group_pending_commit(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<crate::GroupPendingCommit>, AppError> {
        let group_id = &self.resolve_existing_group(group_id)?;
        Ok(self
            .runtime
            .pending_commit(group_id)?
            .map(crate::GroupPendingCommit::from))
    }

    /// The group's confirmed change of yours that a group relay refused, until
    /// acknowledged, or else the oldest one some group relays still owe; `None`
    /// once no relay is owed a change of yours and every relay refusal has been
    /// acknowledged (mdk#2255, mdk#2333). Reported immediately; the group
    /// change gate refuses at once on a refusal, and waits out the two-minute
    /// delivery grace from `since` on an owed relay.
    pub fn group_commit_delivery(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<crate::GroupCommitDelivery>, AppError> {
        let group_id = &self.resolve_existing_group(group_id)?;
        Ok(self.group_commit_delivery_until(group_id, None)?.0)
    }

    /// [`Self::group_commit_delivery`] past its mirror gate, and the
    /// wall-clock window its answer holds in without a write. `rows`, when
    /// given, stands in for the account-wide loads.
    fn group_commit_delivery_until(
        &self,
        group_id: &GroupId,
        rows: Option<&marmot_session::GroupMaintenanceRows>,
    ) -> Result<
        (
            Option<crate::GroupCommitDelivery>,
            marmot_session::WallClockWindow,
        ),
        AppError,
    > {
        let (undelivered, window) = self.runtime.undelivered_commit_until_in(group_id, rows)?;
        let delivery = undelivered.map(|undelivered| crate::GroupCommitDelivery {
            owed_relay_urls: undelivered
                .owed_endpoints
                .into_iter()
                .map(|endpoint| endpoint.0)
                .collect(),
            refused_relays: undelivered
                .refused_endpoints
                .into_iter()
                .map(|refused| crate::GroupCommitRefusedRelay {
                    relay_url: refused.endpoint.0,
                    cause: refused.cause.into(),
                })
                .collect(),
            relay_count: u32::try_from(undelivered.endpoint_count).unwrap_or(u32::MAX),
            since: undelivered.since.0,
        });
        Ok((delivery, window))
    }

    /// Whether unresolved epoch-gap recovery still gates a user-initiated group
    /// change at `epoch` (`GroupCatchingUp`). Bounded by
    /// [`EPOCH_GAP_SELF_UPDATE_HOLD_MS`] (24 hours) and lifted once automatic
    /// epoch-gap recovery has given up (parked after exhausting visits or
    /// retired via `dismiss_history_notice`).
    pub(crate) fn group_change_catching_up(
        &self,
        group_id: &GroupId,
        epoch: cgka_traits::EpochId,
        now_ms: u64,
    ) -> Result<bool, AppError> {
        let app = self.app_storage()?;
        let Some(since) = app.epoch_gap_recovery_open_since(group_id.as_slice(), epoch.0)? else {
            return Ok(false);
        };
        if !self_update_waits_for_epoch_gap(since, now_ms) {
            return Ok(false);
        }
        Ok(!app.epoch_gap_recovery_given_up(group_id.as_slice(), epoch.0)?)
    }

    /// When unresolved epoch-gap recovery first covered this group's `epoch`.
    fn epoch_gap_open_since(
        &self,
        group_id: &GroupId,
        epoch: cgka_traits::EpochId,
    ) -> Result<Option<u64>, AppError> {
        Ok(self
            .app_storage()?
            .epoch_gap_recovery_open_since(group_id.as_slice(), epoch.0)?)
    }

    /// Whether a group's due self-update waits for epoch-gap recovery. Automatic
    /// rotation has nobody to ask, so the hold is bounded by
    /// [`EPOCH_GAP_SELF_UPDATE_HOLD_MS`]: forged gap evidence can delay
    /// rotation but never suppress it.
    fn epoch_gap_holds_group(&self, group_id: &GroupId, now_ms: u64) -> Result<bool, AppError> {
        let epoch = self.runtime.group_record(group_id)?.epoch;
        Ok(self
            .epoch_gap_open_since(group_id, epoch)?
            .is_some_and(|since| self_update_waits_for_epoch_gap(since, now_ms)))
    }

    /// Every group currently held by the same bounded epoch-gap predicate.
    pub(crate) fn epoch_gap_held_groups(&self) -> Result<Vec<GroupId>, AppError> {
        #[cfg(test)]
        if self.test_fail_epoch_gap_read {
            return Err(AppError::TransportClosed);
        }
        let gaps = self.app_storage()?.epoch_gap_recovery_open_sinces()?;
        if gaps.is_empty() {
            return Ok(Vec::new());
        }
        let now_ms = recovery::wall_now_ms()?;
        let mut live_groups: Option<HashSet<GroupId>> = None;
        let mut held = Vec::new();
        for gap in gaps {
            if !self_update_waits_for_epoch_gap(gap.opened_at_ms, now_ms) {
                continue;
            }
            let live = match live_groups.as_ref() {
                Some(live) => live,
                None => live_groups.insert(self.runtime.live_group_ids()?.into_iter().collect()),
            };
            let group_id = GroupId::new(gap.group_id);
            if !live.contains(&group_id) {
                continue;
            }
            let epoch = self.runtime.group_record(&group_id)?.epoch;
            if gap.stalled_epoch >= epoch.0 {
                held.push(group_id);
            }
        }
        Ok(held)
    }

    /// Fail before optimistic projection, media upload, or any other
    /// application-message preparation once terminal convergence has gated the
    /// group. The engine repeats this check at the authoritative mutation
    /// boundary; this app-layer preflight keeps clients from briefly rendering
    /// a message that can only be retracted.
    fn ensure_group_application_messages_allowed(
        &self,
        group_id: &GroupId,
    ) -> Result<(), AppError> {
        self.ensure_group(group_id)?;
        if self
            .app_storage()?
            .direct_conversation_has_blocked_user(&hex::encode(group_id.as_slice()))?
        {
            return Err(AppError::UserBlocked);
        }
        self.require_active_group(group_id)
    }

    fn require_active_group(&self, group_id: &GroupId) -> Result<(), AppError> {
        // One `is_terminal` gate, two errors. Both terminal reasons block the
        // send, but they are not the same news for the user: disbanded means
        // the group is gone for everyone, removed means it goes on without
        // this device. Reporting "disbanding" for a removal claims a group no
        // longer exists when it does.
        if let Ok(group) = self.runtime.group_record(group_id)
            && group.is_terminal()
        {
            let group_id_hex = hex::encode(group_id.as_slice());
            return Err(if group.removed {
                AppError::GroupRemoved(group_id_hex)
            } else {
                AppError::GroupDisbanding(group_id_hex)
            });
        }
        if self.runtime.disbanding_in_progress(group_id)? {
            return Err(AppError::GroupDisbanding(hex::encode(group_id.as_slice())));
        }
        Ok(())
    }

    /// Flip a group's local `archived` flag on the worker-owned in-memory
    /// `AccountState` and persist it. Routing archive toggles through here (and
    /// the account worker) instead of a detached `MarmotApp::set_group_archived`
    /// keeps the long-lived worker's snapshot authoritative: a later inbound
    /// delivery that re-persists `self.state` will carry the updated flag rather
    /// than silently reverting it to a stale `archived = false`.
    pub fn set_group_archived(
        &mut self,
        group_id: &GroupId,
        archived: bool,
    ) -> Result<AppGroupRecord, AppError> {
        // A linked device's next run records and sends the edit (mdk#3265).
        self.small_state_edited = true;
        let observed = self.app.inner.product_analytics.observed(
            crate::ProductFamily::Group,
            if archived { "archive" } else { "unarchive" },
            crate::ProductUnit::Action,
        );
        let work = || -> Result<AppGroupRecord, AppError> {
            let group_id = &self.resolve_group_id(group_id)?;
            let group_id_hex = hex::encode(group_id.as_slice());
            let group = self
                .state
                .groups
                .get_hex_mut(&group_id_hex)
                .ok_or_else(|| AppError::UnknownGroup(group_id_hex.clone()))?;
            let previous = group.archived;
            group.archived = archived;
            let group = group.clone();
            self.mark_group_projection_dirty_hex(group_id_hex.clone());
            // Roll the in-memory flag back if persistence fails so the worker's
            // authoritative snapshot stays consistent with what is on disk; a later
            // unrelated `save_state` must not silently re-apply a toggle the caller
            // was told had failed.
            if let Err(err) = self.save_state_with_pending_local_group_deletion_frontier_clears() {
                if let Some(group) = self.state.groups.get_hex_mut(&group_id_hex) {
                    group.archived = previous;
                }
                return Err(err);
            }
            Ok(group)
        };
        observed.run(work, marmot_observability::success_or_failure)
    }

    fn set_group_invite_confirmation(
        &mut self,
        group_id: &GroupId,
        pending_confirmation: bool,
        archived: bool,
    ) -> Result<AppGroupRecord, AppError> {
        let group_id_hex = hex::encode(group_id.as_slice());
        let group = self
            .state
            .groups
            .get_hex_mut(&group_id_hex)
            .ok_or_else(|| AppError::UnknownGroup(group_id_hex.clone()))?;
        let previous_pending_confirmation = group.pending_confirmation;
        let previous_archived = group.archived;
        group.pending_confirmation = pending_confirmation;
        group.archived = archived;
        let updated = group.clone();
        self.mark_group_projection_dirty_hex(group_id_hex.clone());
        if let Err(err) = self.save_state_with_pending_local_group_deletion_frontier_clears() {
            if let Some(group) = self.state.groups.get_hex_mut(&group_id_hex) {
                group.pending_confirmation = previous_pending_confirmation;
                group.archived = previous_archived;
            }
            return Err(err);
        }
        // The push share the unanswered invitation held is owed now. The
        // worker keeps retrying it if the first attempt cannot publish.
        self.push_registration_share_queued |=
            previous_pending_confirmation && !pending_confirmation;
        Ok(updated)
    }

    fn encrypted_media_policy_for_group(
        &self,
        group_id: &GroupId,
    ) -> Result<crate::groups::AppEncryptedMediaPolicy, AppError> {
        self.encrypted_media_for_group(group_id).endpoint_policy()
    }

    fn encrypted_media_secret(
        &mut self,
        group_id: &GroupId,
    ) -> Result<(u64, SecretBytes), AppError> {
        let (epoch, secret) = self.runtime.exporter_secret_with_epoch(
            group_id,
            GROUP_ENCRYPTED_MEDIA_EXPORTER_CACHE_KEY,
            32,
        )?;
        self.remember_encrypted_media_epoch_secret(group_id, epoch.0, secret.as_ref())?;
        Ok((epoch.0, secret))
    }

    /// The epoch's media secret, or why this device does not hold it (retired,
    /// or neither cached nor exportable). Storage and engine failures are
    /// errors, not unavailability.
    fn encrypted_media_secret_if_available(
        &self,
        group_id: &GroupId,
        source_epoch: u64,
        component_id: u16,
    ) -> Result<EpochMediaSecret, AppError> {
        let group_id_hex = hex::encode(group_id.as_slice());
        if !self
            .app_storage()?
            .encrypted_media_epoch_secret_may_be_served(&group_id_hex, source_epoch)?
        {
            return Ok(EpochMediaSecret::Unavailable(
                AppError::InvalidEncryptedMedia(format!(
                    "encrypted media secret retired for epoch {source_epoch}"
                )),
            ));
        }
        if let Some(secret) =
            self.cached_encrypted_media_epoch_secret(group_id, component_id, source_epoch)?
        {
            return Ok(EpochMediaSecret::Available(SecretBytes::new(secret)));
        }
        if let Some(secret) = self.exportable_encrypted_media_secret(group_id, source_epoch)? {
            self.remember_encrypted_media_epoch_secret_for_component(
                group_id,
                component_id,
                source_epoch,
                secret.as_ref(),
            )?;
            if let Some(secret) =
                self.cached_encrypted_media_epoch_secret(group_id, component_id, source_epoch)?
            {
                return Ok(EpochMediaSecret::Available(SecretBytes::new(secret)));
            }
        }
        Ok(EpochMediaSecret::Unavailable(
            AppError::InvalidEncryptedMedia(format!(
                "missing encrypted media secret for epoch {source_epoch}"
            )),
        ))
    }

    /// Store the current epoch's secret if it is missing. Returns whether the
    /// group is settled: its secret is stored, or refused because the epoch is
    /// retired, so a later pass could store nothing more for this epoch.
    fn remember_current_encrypted_media_secret(
        &self,
        group_id: &GroupId,
        facts: group_facts::RecordFacts,
    ) -> Result<bool, AppError> {
        // Exporting the secret loads the full MLS group state, so skip it when
        // the current epoch's secret is already cached. The record epoch can
        // trail a staged commit by one epoch; that window is covered by the
        // live-export fallback in `encrypted_media_secret_for_epoch`.
        // A retired epoch's secret is refused until a message refers to it;
        // every path that records one unsettles the group.
        if self
            .cached_encrypted_media_epoch_secret(group_id, facts.media_component_id, facts.epoch)?
            .is_some()
            || !self
                .app_storage()?
                .encrypted_media_epoch_secret_may_be_served(
                    &hex::encode(group_id.as_slice()),
                    facts.epoch,
                )?
        {
            return Ok(true);
        }
        let (epoch, secret) = self.runtime.exporter_secret_with_epoch(
            group_id,
            GROUP_ENCRYPTED_MEDIA_EXPORTER_CACHE_KEY,
            32,
        )?;
        self.remember_encrypted_media_epoch_secret(group_id, epoch.0, secret.as_ref())?;
        Ok(epoch.0 == facts.epoch)
    }

    /// Persist an already-resolved received source key. Resolve any live or
    /// retained exporter before opening the app projection transaction: the
    /// engine may have to read a retained anchor in a transaction of its own.
    /// The caller commits this write together with the source attachment slots.
    fn remember_received_encrypted_media_secret(
        &self,
        group_id: &GroupId,
        source_epoch: u64,
        tags: &[Vec<String>],
        secret: &[u8],
    ) -> Result<(), AppError> {
        let allow_loopback = self.app.allow_loopback_blob_endpoints();
        let mut component_ids = Vec::new();
        for tag in tags
            .iter()
            .filter(|tag| tag.first().map(String::as_str) == Some("imeta"))
        {
            let Ok(reference) = crate::media::media_attachment_from_imeta_tag(
                tag,
                Some(source_epoch),
                allow_loopback,
            ) else {
                continue;
            };
            let Ok(version) = EncryptedMediaVersion::parse(&reference.version) else {
                continue;
            };
            let component_id = version.component_id();
            if !component_ids.contains(&component_id) {
                component_ids.push(component_id);
            }
        }
        if component_ids.is_empty() {
            return Ok(());
        }
        for component_id in component_ids {
            self.remember_encrypted_media_epoch_secret_for_component(
                group_id,
                component_id,
                source_epoch,
                secret,
            )?;
        }
        Ok(())
    }

    /// The group's encrypted-media exporter secret at `source_epoch`: exported
    /// live while that epoch is current, otherwise derived from the epoch's
    /// retained anchor. `None` once the epoch has left the anchor horizon.
    /// A failed live export still consults the anchor; its error surfaces only
    /// when the anchor yields no secret either.
    fn exportable_encrypted_media_secret(
        &self,
        group_id: &GroupId,
        source_epoch: u64,
    ) -> Result<Option<SecretBytes>, AppError> {
        let live_error = match self.runtime.exporter_secret_with_epoch(
            group_id,
            GROUP_ENCRYPTED_MEDIA_EXPORTER_CACHE_KEY,
            32,
        ) {
            Ok((epoch, secret)) if epoch.0 == source_epoch => return Ok(Some(secret)),
            Ok(_) => None,
            Err(error) => Some(error),
        };
        let retained = self
            .runtime
            .retained_encrypted_media_exporter_secret(group_id, cgka_traits::EpochId(source_epoch));
        match (retained, live_error) {
            (Ok(Some(secret)), _) => Ok(Some(secret)),
            (_, Some(live_error)) => Err(live_error.into()),
            (retained, None) => Ok(retained?),
        }
    }
}

fn warn_current_encrypted_media_secret_skipped(error: &AppError) {
    tracing::warn!(
        target: "marmot_app::media",
        method = "cache_current_encrypted_media_epoch_secrets",
        error_code = "encrypted_media_secret_cache_skipped",
        error_kind = error.privacy_safe_kind(),
        "failed to cache encrypted media epoch secret for one group",
    );
}

/// Per-pass accounting for one encrypted-media epoch-secret warm sweep.
/// Aggregate counts only (privacy-safe).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct EncryptedMediaWarmStats {
    /// Groups visited from the in-memory account projection.
    pub(crate) groups_considered: usize,
    /// Groups skipped because the authoritative component was already
    /// confirmed not-required at the group's current epoch in this client.
    pub(crate) skipped_unchanged_epoch: usize,
    /// Authoritative component lookups (`MlsGroup::load`) performed. This
    /// is the expensive step the epoch map exists to bound.
    pub(crate) authoritative_checks: usize,
    /// Groups skipped because this device's copy has ended (removed,
    /// disbanded or replaced): no later epoch will need its secret, and a
    /// removed copy can no longer export one (mdk#2701).
    pub(crate) skipped_terminal: usize,
    /// Groups skipped because nothing changed since a pass settled them.
    pub(crate) skipped_settled: usize,
    /// Groups whose current-epoch secret was cached this pass.
    pub(crate) warmed: usize,
    /// Groups skipped after a transient lookup/warm failure (retried next
    /// pass).
    pub(crate) failures: usize,
}

impl AppClient {
    pub(crate) fn cache_current_encrypted_media_epoch_secrets(
        &mut self,
    ) -> EncryptedMediaWarmStats {
        let mut stats = EncryptedMediaWarmStats::default();
        // Drop confirmations for groups no longer in the projection (leave,
        // archive, local deletion): the map must stay bounded by the live
        // group set.
        let live: HashSet<&str> = self
            .state
            .groups
            .iter()
            .map(|group| group.group_id_hex.as_str())
            .collect();
        self.encrypted_media_not_required_epochs
            .retain(|group_id_hex, _| live.contains(group_id_hex.as_str()));
        self.group_facts
            .retain(|group_id| self.state.groups.contains(group_id));
        let unhydrated: HashSet<GroupId> =
            self.runtime.unhydrated_group_ids().into_iter().collect();
        for group in &self.state.groups {
            stats.groups_considered += 1;
            let Ok(group_id_bytes) = hex::decode(&group.group_id_hex) else {
                tracing::warn!(
                    target: "marmot_app::media",
                    method = "cache_current_encrypted_media_epoch_secrets",
                    error_code = "encrypted_media_group_record_skipped",
                    "skipping malformed encrypted media group record",
                );
                stats.failures += 1;
                continue;
            };
            let group_id = GroupId::new(group_id_bytes);
            if unhydrated.contains(&group_id) {
                continue;
            }
            let facts = match self.group_facts.read(&self.runtime, &group_id) {
                Ok(facts) => facts,
                Err(error) => {
                    // Transient read failure: leave the group unconfirmed so a
                    // later pass retries it.
                    if group.encrypted_media.required {
                        warn_current_encrypted_media_secret_skipped(&error.into());
                    }
                    stats.failures += 1;
                    continue;
                }
            };
            if facts.ended {
                stats.skipped_terminal += 1;
                continue;
            }
            if self.group_facts.media_settled(&group_id) {
                stats.skipped_settled += 1;
                continue;
            }
            // The projected component is a positive-only fast path: `true`
            // warms without an MLS group load. A projected `false` may be
            // stale (a rebuild error can leave it lagging the signed
            // component), so it must re-check the authoritative component
            // before skipping — a missed warm here can strand a
            // historical epoch's media once the group advances. A confirmed
            // negative is authoritative until the next commit, and a commit
            // always advances the group epoch, so a confirmed-negative entry
            // keyed on the current engine epoch skips the re-check (mdk#1380).
            if !group.encrypted_media.required {
                let epoch = facts.epoch;
                if self
                    .encrypted_media_not_required_epochs
                    .get(&group.group_id_hex)
                    .is_some_and(|confirmed| *confirmed == epoch)
                {
                    self.group_facts.settle_media(&group_id);
                    stats.skipped_unchanged_epoch += 1;
                    continue;
                }
                let component = match self.try_encrypted_media_for_group(&group_id) {
                    Ok(component) => component,
                    Err(_) => {
                        stats.failures += 1;
                        continue;
                    }
                };
                stats.authoritative_checks += 1;
                if !component.required {
                    self.encrypted_media_not_required_epochs
                        .insert(group.group_id_hex.clone(), epoch);
                    self.group_facts.settle_media(&group_id);
                    continue;
                }
                // Authoritative required: drop any stale confirmation so the
                // map only ever holds live negatives.
                self.encrypted_media_not_required_epochs
                    .remove(&group.group_id_hex);
            }
            match self.remember_current_encrypted_media_secret(&group_id, facts) {
                Ok(settled) => {
                    if settled {
                        self.group_facts.settle_media(&group_id);
                    }
                    stats.warmed += 1;
                }
                Err(error) => {
                    warn_current_encrypted_media_secret_skipped(&error);
                    stats.failures += 1;
                }
            }
        }
        stats
    }

    fn remember_encrypted_media_epoch_secret(
        &self,
        group_id: &GroupId,
        source_epoch: u64,
        secret: &[u8],
    ) -> Result<(), AppError> {
        let component_id = self
            .encrypted_media_policy_for_group(group_id)?
            .component_id;
        self.remember_encrypted_media_epoch_secret_for_component(
            group_id,
            component_id,
            source_epoch,
            secret,
        )
    }

    fn remember_encrypted_media_epoch_secret_for_component(
        &self,
        group_id: &GroupId,
        component_id: u16,
        source_epoch: u64,
        secret: &[u8],
    ) -> Result<(), AppError> {
        self.app_storage()?.remember_encrypted_media_epoch_secret(
            &hex::encode(group_id.as_slice()),
            component_id,
            source_epoch,
            secret,
        )?;
        Ok(())
    }

    fn cached_encrypted_media_epoch_secret(
        &self,
        group_id: &GroupId,
        component_id: u16,
        source_epoch: u64,
    ) -> Result<Option<Vec<u8>>, AppError> {
        Ok(self.app_storage()?.encrypted_media_epoch_secret(
            &hex::encode(group_id.as_slice()),
            component_id,
            source_epoch,
        )?)
    }

    /// The encrypted-media component for a new group, or `None` when the
    /// deployment sets no media servers: the group is then text-only for
    /// life, since `replace_encrypted_media_blob_endpoints` can't add the
    /// component later.
    fn encrypted_media_component_for_new_group(
        &self,
    ) -> Result<Option<AppComponentData>, AppError> {
        let endpoints = self.app.deployment().new_group_media_endpoints.clone();
        if endpoints.is_empty() {
            return Ok(None);
        }
        let component = match self.runtime.new_protocol_profile() {
            ProtocolProfile::Legacy => {
                let policy = EncryptedMediaPolicyV1::blossom_default(endpoints, true)
                    .map_err(AppError::InvalidEncryptedMedia)?;
                AppGroupEncryptedMediaComponent::new_v1(policy)?.to_app_component_data()
            }
            ProtocolProfile::Current => {
                let policy = EncryptedMediaPolicyV2::blossom_default(endpoints)
                    .map_err(AppError::InvalidEncryptedMedia)?;
                AppGroupEncryptedMediaComponent::new_v2(policy)?.to_app_component_data()
            }
        }?;
        Ok(Some(component))
    }

    /// A projected chat keeps its current and prior routes from disk while it
    /// is seeded, unless the durable engine record says this device departed.
    /// Read the marker without loading MLS or draining any recovered work.
    fn prune_seeded_terminal_routes(&self, routing: &AppTransportRouting) -> Result<(), AppError> {
        use cgka_traits::storage::GroupStorage as _;
        for group_id in self.runtime.unhydrated_group_ids() {
            if self.engine_storage.get_group(&group_id)?.is_terminal() {
                routing.replace_group_routes(&group_id, Vec::new());
            }
        }
        Ok(())
    }

    fn expired_prior_route_prune_epoch(
        group_facts: &mut group_facts::GroupFactsCache,
        runtime: &AppRuntime,
        group_id: &GroupId,
        group: &AppGroupRecord,
    ) -> Option<u64> {
        if group.prior_nostr_routes.is_empty() {
            return None;
        }
        let facts = group_facts.read(runtime, group_id).ok()?;
        (!facts.ended
            && group.has_expired_prior_nostr_routes(facts.epoch)
            && !runtime
                .has_pending_convergence_inputs(group_id)
                .unwrap_or(true))
        .then_some(facts.epoch)
    }

    fn sync_group_routing_entry(
        group_facts: &mut group_facts::GroupFactsCache,
        runtime: &AppRuntime,
        routing: &AppTransportRouting,
        group_id: &GroupId,
        group: &AppGroupRecord,
        method: &'static str,
    ) -> bool {
        let terminal = match group_facts.read(runtime, group_id) {
            Ok(facts) => facts.ended,
            Err(error)
                if matches!(
                    error.as_engine_error(),
                    Some(EngineError::GroupNotHydrated(_))
                ) =>
            {
                return false;
            }
            Err(_) => false,
        };
        if terminal {
            return routing.replace_group_routes(group_id, Vec::new());
        }
        match group.transport_subscriptions(group_id) {
            Ok(subscriptions) => routing.replace_group_routes(group_id, subscriptions),
            Err(_) => {
                tracing::warn!(
                    target: "marmot_app::client",
                    method = method,
                    error_kind = "invalid_persisted_group_route",
                    "skipping malformed persisted group route",
                );
                false
            }
        }
    }

    /// Reconcile either one target group's routes or every group's routes.
    pub(crate) fn refresh_group_routes_for_scope(
        &mut self,
        scope_group: Option<&GroupId>,
    ) -> Result<GroupRouteRefresh, AppError> {
        match scope_group {
            Some(group_id) => self.refresh_group_route(group_id),
            None => self.refresh_group_routes(),
        }
    }

    /// Reconcile a single group's current and still-live prior transport
    /// subscriptions without pruning or touching unrelated groups' retained
    /// routes (mdk#5128).
    pub(crate) fn refresh_group_route(
        &mut self,
        group_id: &GroupId,
    ) -> Result<GroupRouteRefresh, AppError> {
        let mut refresh = GroupRouteRefresh::default();
        let prune_epoch = self.state.groups.get(group_id).and_then(|group| {
            Self::expired_prior_route_prune_epoch(
                &mut self.group_facts,
                &self.runtime,
                group_id,
                group,
            )
        });
        if let Some(epoch) = prune_epoch
            && let Some(group) = self.state.groups.get_mut(group_id)
            && group.prune_prior_nostr_routes(epoch)
        {
            self.pending_group_projection_updates
                .insert(group.group_id_hex.clone());
            refresh.state_pruned = true;
        }
        if let Some(group) = self.state.groups.get(group_id)
            && Self::sync_group_routing_entry(
                &mut self.group_facts,
                &self.runtime,
                &self.routing,
                group_id,
                group,
                "refresh_group_route",
            )
        {
            refresh.routing_changed = true;
        }
        Ok(refresh)
    }

    /// Reconcile every group's current and still-live prior transport
    /// subscriptions, returning whether any installed route changed.
    pub(crate) fn refresh_group_routes(&mut self) -> Result<GroupRouteRefresh, AppError> {
        let mut refresh = GroupRouteRefresh::default();
        // Scan immutably first: mutating `self.state.groups` via `iter_mut()`
        // logs `Changed::Every`, whereas almost every delivery has no expired
        // prior route to prune (mdk#3805). Retention is epoch-derived, never
        // process-uptime-derived. Do not prune while convergence still has
        // unresolved inputs: the retained anchor is not settled yet, so
        // conservatively keep every prior address until the next stable
        // reconciliation.
        let mut to_prune = Vec::new();
        for group in &self.state.groups {
            let Ok(group_id_bytes) = hex::decode(&group.group_id_hex) else {
                continue;
            };
            let group_id = GroupId::new(group_id_bytes);
            if let Some(epoch) = Self::expired_prior_route_prune_epoch(
                &mut self.group_facts,
                &self.runtime,
                &group_id,
                group,
            ) {
                to_prune.push((group_id, epoch));
            }
        }
        for (group_id, epoch) in to_prune {
            if let Some(group) = self.state.groups.get_mut(&group_id)
                && group.prune_prior_nostr_routes(epoch)
            {
                self.pending_group_projection_updates
                    .insert(group.group_id_hex.clone());
                refresh.state_pruned = true;
            }
        }
        for group in &self.state.groups {
            let Ok(group_id_bytes) = hex::decode(&group.group_id_hex) else {
                tracing::warn!(
                    target: "marmot_app::client",
                    method = "refresh_group_routes",
                    error_kind = "invalid_persisted_route_identifier",
                    "skipping malformed persisted group route",
                );
                continue;
            };
            let group_id = GroupId::new(group_id_bytes);
            if Self::sync_group_routing_entry(
                &mut self.group_facts,
                &self.runtime,
                &self.routing,
                &group_id,
                group,
                "refresh_group_routes",
            ) {
                refresh.routing_changed = true;
            }
        }
        Ok(refresh)
    }

    /// Rebuild the whole routing table and install it.
    ///
    /// The rebuild reseeds every projected group, including ones this device is
    /// terminal in: `routing_for` can only filter disband tombstones. Prune
    /// those routes before the table goes live, because every caller hands it
    /// straight to the adapter (`activate_transport` / `sync_runtime_groups`),
    /// which would re-subscribe the removed group.
    pub(crate) fn refresh_routing(&mut self) -> Result<(), AppError> {
        let routing = self.app.routing_for(&self.state)?;
        self.restore_hidden_group_routes(&routing)?;
        self.prune_seeded_terminal_routes(&routing)?;
        let mut snapshot = routing.snapshot();
        snapshot
            .group_routes
            .retain(|route| !group_is_terminal(&self.runtime, &route.group_id));
        self.routing.replace(snapshot);
        Ok(())
    }

    /// Refresh only the account's KeyPackage publication endpoints from the
    /// latest directory relay lists so a live worker or maintenance pass picks
    /// up NIP-65 read/write changes without rebuilding group subscriptions.
    pub(crate) fn refresh_key_package_routing(&self) -> Result<bool, AppError> {
        let relay_lists = self.app.account_relay_list_status(&self.state.label)?;
        let endpoints = self
            .app
            .key_package_endpoints(&self.state.label, &relay_lists)?;
        Ok(self.routing.replace_key_package_endpoints(endpoints))
    }

    /// Install the inbox routes of the given members, which a Welcome publish
    /// needs. Key-package resolution has just stored their relay lists, and
    /// nothing else in the table can have changed, so this replaces a
    /// `refresh_routing` rebuild whose cost grows with the account's chats
    /// (mdk#2110). The new group's own routes are installed by `add_group`.
    fn refresh_member_inbox_routes<'a>(
        &self,
        members: impl Iterator<Item = &'a str>,
    ) -> Result<(), AppError> {
        for member in members {
            let route = self.app.member_inbox_route(member)?;
            self.routing
                .replace_inbox_route(cgka_traits::MemberId::new(hex::decode(member)?), route);
        }
        Ok(())
    }

    /// Queue this batch's superseded own commits for the runtime worker to
    /// broadcast as `GroupChangeSuperseded` events (mdk#1734).
    pub(crate) fn note_superseded_intent_reports(
        &mut self,
        effects: &marmot_session::AccountDeviceEffects,
    ) {
        for report in &effects.superseded_intents {
            // A roster update this device made lost to another branch, whose
            // roster the devices and sign-ins now read; the update may have
            // carried a sign-in rejection (mdk#2628 3.2).
            if report.kind == cgka_traits::engine::SupersededIntentKind::AppComponents
                && self.is_device_group(&report.group_id).unwrap_or(true)
            {
                self.note_device_roster_changed();
                self.recheck_sign_in_rejections();
            }
            if !self.host_may_see_group(&report.group_id) {
                continue;
            }
            if report.outcome == cgka_traits::engine::SupersededIntentOutcome::ReinviteRequired {
                self.mark_group_projection_dirty_hex(hex::encode(report.group_id.as_slice()));
                // The app owns automatic fresh-material recovery; only terminal
                // failure should ask the inviter to take manual action.
                continue;
            }
            if self
                .pending_superseded_change_events
                .iter()
                .any(|pending| pending.commit_id == report.commit_id)
            {
                continue;
            }
            tracing::info!(
                target: "marmot_app::client",
                method = "note_superseded_intent_reports",
                kind = report.kind.as_str(),
                outcome = report.outcome.as_str(),
                "convergence superseded an own commit"
            );
            self.pending_superseded_change_events.push(report.clone());
        }
    }

    pub(crate) fn take_pending_superseded_change_events(
        &mut self,
    ) -> Vec<cgka_traits::engine::SupersededIntentReport> {
        std::mem::take(&mut self.pending_superseded_change_events)
    }

    fn remember_published_reports(&mut self, effects: &marmot_session::AccountDeviceEffects) {
        self.note_superseded_intent_reports(effects);
        self.note_welcome_delivery_failures(effects);
        self.pending_convergence_groups
            .extend(effects.pending_convergence.iter().cloned());
        if effects.reports.is_empty() {
            return;
        }
        for report in &effects.reports {
            let event_id = hex::encode(report.message_id.as_slice());
            self.remember_seen_event(event_id);
        }
    }

    pub(crate) fn mark_group_projection_dirty(&mut self, group_id: &GroupId) {
        self.pending_group_projection_updates
            .insert(hex::encode(group_id.as_slice()));
    }

    pub(crate) fn mark_group_projection_dirty_hex(&mut self, group_id_hex: String) {
        self.pending_group_projection_updates.insert(group_id_hex);
    }

    /// Record each Welcome a publish could not deliver as a pending Welcome
    /// delivery, and queue its `WelcomeDeliveryPending` event (mdk#352),
    /// whichever path published it: a create or invite, a commit the runtime
    /// released its Welcomes after, maintenance, or a device link. The added
    /// member stays in the roster; pending does not prove whether it received
    /// the Welcome. Each Welcome is announced once per process; the engine
    /// still owes it, so a failed write only leaves the row to the next
    /// reconcile. Later attempts update only the best-effort diagnosis, even
    /// after this process has announced the handle; query it for that change.
    pub(crate) fn note_welcome_delivery_failures(
        &mut self,
        effects: &marmot_session::AccountDeviceEffects,
    ) {
        let recorded_at = self.wall_now_seconds();
        for failure in &effects.welcome_failures {
            let Some(group_id) = &failure.group_id else {
                continue;
            };
            let message_id_hex = hex::encode(failure.message_id.as_slice());
            let group_id_hex = hex::encode(group_id.as_slice());
            let recipient_hex = hex::encode(failure.recipient.as_slice());
            let recorded = self.account_storage().and_then(|storage| {
                Ok(storage
                    .app_storage()
                    .record_pending_welcome_delivery_failure(
                        &storage_sqlite::PendingWelcomeDeliveryRecord {
                            message_id_hex: message_id_hex.clone(),
                            group_id_hex: group_id_hex.clone(),
                            recipient_hex: recipient_hex.clone(),
                            recorded_at,
                            size_class: failure.size_class,
                        },
                    )?)
            });
            if let Err(error) = recorded {
                tracing::warn!(
                    target: "marmot_app::client",
                    method = "note_welcome_delivery_failures",
                    error_kind = error.privacy_safe_kind(),
                    "pending Welcome delivery left to the next reconcile"
                );
            }
            if !self
                .announced_welcome_failures
                .insert(failure.message_id.clone())
            {
                continue;
            }
            self.pending_welcome_delivery_events
                .push(PendingWelcomeDelivery {
                    size_class: failure.size_class,
                    group_id_hex,
                    message_id_hex,
                    recipient_hex,
                    recorded_at,
                });
        }
    }

    /// Derive the current-profile founding Welcome message ids needed by the
    /// in-process fanout driver. The engine's retained outbound Welcome rows
    /// are authoritative; the app repair table is convenience-only and is
    /// rebuilt on demand or populated only for actual delivery failures.
    fn founding_welcome_delivery_intent_ids(
        effects: &marmot_session::SessionEffects,
    ) -> Result<Vec<String>, AppError> {
        let mut message_ids = Vec::new();
        for work in &effects.publish {
            let PublishWork::FoundingGroupCreated { welcomes: items } = work else {
                continue;
            };
            for welcome in items {
                if !matches!(welcome.envelope, TransportEnvelope::Welcome { .. }) {
                    return Err(AppError::Publish(
                        "delivery artifact was not a Welcome".into(),
                    ));
                }
                message_ids.push(hex::encode(welcome.id.as_slice()));
            }
        }
        Ok(message_ids)
    }

    fn clear_confirmed_welcome_intent(
        &self,
        storage: &storage_sqlite::SqliteAppStorage,
        message_id_hex: &str,
    ) -> Result<(), AppError> {
        let observation = self
            .app
            .inner
            .product_analytics
            .operation(
                crate::ProductFamily::Welcome,
                "publish",
                crate::ProductUnit::Transition,
            )
            .map(marmot_observability::ProductOperation::counts_only);
        if storage.take_pending_welcome_delivery(message_id_hex)?
            && let Some(observation) = observation
        {
            observation.count("confirmed", crate::ProductUnit::Transition, 1);
        }
        Ok(())
    }

    /// Clear only the pending rows whose exact Welcome met its
    /// acknowledgement policy, counting each row removed as a confirmed
    /// publish. A Welcome has a row only once a publish failed or a reconcile
    /// wrote it; failed or unattempted rows stay durable for re-delivery.
    fn clear_delivered_welcome_rows(
        &mut self,
        message_ids: &[String],
        effects: &marmot_session::AccountDeviceEffects,
    ) -> Result<(), AppError> {
        if message_ids.is_empty() {
            return Ok(());
        }
        let storage = self.account_storage()?;
        for message_id_hex in message_ids {
            let delivered = effects.reports.iter().any(|report| {
                hex::encode(report.message_id.as_slice()) == *message_id_hex
                    && report.met_required_acks()
            }) && !effects
                .welcome_failures
                .iter()
                .any(|failure| hex::encode(failure.message_id.as_slice()) == *message_id_hex);
            if delivered {
                self.clear_confirmed_welcome_intent(&storage.app_storage(), message_id_hex)?;
            }
        }
        Ok(())
    }

    /// Reconcile the app-facing repair index from the engine's authoritative
    /// retained Welcome obligations.
    ///
    /// The engine persists founding Welcomes at canonical creation and promotes
    /// invite Welcomes in the transaction that confirms their Add commit. This
    /// closes the crash window between the canonical boundary and this
    /// convenience index: a cold restart can rebuild missing rows without
    /// re-creating the group, re-committing the invite, or re-consuming
    /// KeyPackages.
    fn reconcile_pending_welcome_delivery_index(&self) -> Result<(), AppError> {
        let storage = self.app_storage()?;
        // Only existing rows need tracked IDs to distinguish settled Welcomes
        // from legacy entries. Still scan every live group for missing obligations.
        // If a row appeared during that scan, reconcile it against a fresh index.
        let owed = if storage.list_pending_welcome_deliveries()?.is_empty() {
            Some(self.runtime.outstanding_welcome_deliveries()?)
        } else {
            None
        };
        let (outstanding, tracked_ids, existing) = if let Some(owed) = owed
            && storage.list_pending_welcome_deliveries()?.is_empty()
        {
            (owed, HashSet::new(), Vec::new())
        } else {
            let index = self.runtime.welcome_delivery_index()?;
            let tracked_ids = index
                .tracked_ids
                .into_iter()
                .map(|id| hex::encode(id.as_slice()))
                .collect::<HashSet<_>>();
            (
                index.outstanding,
                tracked_ids,
                storage.list_pending_welcome_deliveries()?,
            )
        };
        let outstanding_ids = outstanding
            .iter()
            .map(|(_, welcome)| hex::encode(welcome.id.as_slice()))
            .collect::<HashSet<_>>();

        for record in &existing {
            if tracked_ids.contains(&record.message_id_hex)
                && !outstanding_ids.contains(&record.message_id_hex)
            {
                storage.clear_pending_welcome_delivery(&record.message_id_hex)?;
            }
        }

        let existing_ids = existing
            .into_iter()
            .map(|record| record.message_id_hex)
            .collect::<HashSet<_>>();
        let recorded_at = self.wall_now_seconds();
        for (group_id, welcome) in outstanding {
            let TransportEnvelope::Welcome { recipient } = welcome.envelope else {
                continue;
            };
            let message_id_hex = hex::encode(welcome.id.as_slice());
            if existing_ids.contains(&message_id_hex) {
                continue;
            }
            storage.record_pending_welcome_delivery(
                &message_id_hex,
                &hex::encode(group_id.as_slice()),
                &hex::encode(recipient.as_slice()),
                recorded_at,
            )?;
        }
        Ok(())
    }

    /// Warm the encrypted-media epoch-secret cache around a subscription sync,
    /// recording the aggregate pass shape so idle steady-state passes are
    /// provably free of authoritative (`MlsGroup::load`) re-checks (mdk#1380).
    fn warm_encrypted_media_epoch_secrets(&mut self, phase: &'static str) {
        let stats = self.cache_current_encrypted_media_epoch_secrets();
        tracing::debug!(
            target: "marmot_app::media",
            method = "warm_encrypted_media_epoch_secrets",
            phase,
            groups_considered = stats.groups_considered,
            skipped_unchanged_epoch = stats.skipped_unchanged_epoch,
            skipped_terminal = stats.skipped_terminal,
            skipped_settled = stats.skipped_settled,
            authoritative_checks = stats.authoritative_checks,
            warmed = stats.warmed,
            failures = stats.failures,
            "encrypted media epoch-secret warm pass"
        );
    }

    /// Drain the Welcomes queued for re-delivery since the last drain, for the
    /// runtime worker to broadcast as `WelcomeDeliveryPending` events
    /// (mdk#352).
    /// A device group's Welcomes stay out of these events; the startup retry
    /// still redelivers them.
    pub(crate) fn take_pending_welcome_delivery_events(&mut self) -> Vec<PendingWelcomeDelivery> {
        std::mem::take(&mut self.pending_welcome_delivery_events)
            .into_iter()
            .filter(|pending| self.host_may_see_group_hex(&pending.group_id_hex))
            .collect()
    }

    /// Welcomes still awaiting re-delivery for this account (mdk#352), oldest
    /// first. Each entry's `message_id_hex` is the handle for
    /// [`AppClient::redeliver_welcome`].
    pub fn pending_welcome_deliveries(&self) -> Result<Vec<PendingWelcomeDelivery>, AppError> {
        self.reconcile_pending_welcome_delivery_index()?;
        Ok(self
            .app_storage()?
            .list_pending_welcome_deliveries()?
            .into_iter()
            .filter(|record| self.host_may_see_group_hex(&record.group_id_hex))
            .map(|record| PendingWelcomeDelivery {
                size_class: record.size_class,
                group_id_hex: record.group_id_hex,
                message_id_hex: record.message_id_hex,
                recipient_hex: record.recipient_hex,
                recorded_at: record.recorded_at,
            })
            .collect())
    }

    /// Whether each invite of this account reached the invited account's
    /// inbox relays (mdk#1706), one answer per group and invited account, for
    /// `group_id` or every group the host may see. Read from the durable
    /// records, so it answers after a restart and for a group that is not
    /// loaded. `RelayAccepted` means a relay stored the Welcome, not that the
    /// recipient received it or joined.
    pub fn invite_deliveries(
        &self,
        group_id: Option<&GroupId>,
    ) -> Result<Vec<crate::InviteDelivery>, AppError> {
        let resolved = group_id.map(|id| self.resolve_group_id(id)).transpose()?;
        let deliveries = self
            .runtime
            .welcome_delivery_outcomes(resolved.as_ref(), None)?
            .into_iter()
            .filter(|invite| {
                invite
                    .first()
                    .is_some_and(|device| self.host_may_see_group(&device.record.group_id))
            })
            .collect();
        Ok(crate::invite_deliveries::invite_deliveries(deliveries))
    }

    /// The invite answers that differ from the ones last announced, for the
    /// runtime worker to broadcast as `InviteDeliveryChanged` events. Only the
    /// accounts whose Welcomes a turn touched are read again, so a turn that
    /// touched none reads nothing. A read that fails drops the notice; the
    /// query still answers.
    pub(crate) fn take_invite_delivery_changes(&mut self) -> Vec<crate::InviteDelivery> {
        let mut changed = Vec::new();
        for (group_id, recipient) in self.runtime.take_welcome_delivery_changes() {
            if !self.host_may_see_group(&group_id) {
                continue;
            }
            let answer = self
                .runtime
                .welcome_delivery_outcomes(Some(&group_id), Some(&recipient))
                .map(crate::invite_deliveries::invite_deliveries);
            let answer = match answer {
                Ok(mut invites) => invites.pop(),
                Err(error) => {
                    tracing::warn!(
                        target: "marmot_app::client",
                        method = "take_invite_delivery_changes",
                        error_kind = crate::AppError::from(error).privacy_safe_kind(),
                        "invite delivery notice dropped"
                    );
                    continue;
                }
            };
            let Some(answer) = answer else { continue };
            let key = (group_id, recipient);
            if self.announced_invite_deliveries.get(&key) != Some(&answer) {
                self.announced_invite_deliveries.insert(key, answer.clone());
                changed.push(answer);
            }
        }
        changed
    }

    /// Re-publish a welcome that a confirmed create/invite failed to deliver,
    /// from the copy the engine stored at wrap time — no re-commit (mdk#352).
    /// Clears the pending record only once the welcome is accepted; a repeated
    /// failure leaves it queued for a later retry. Rejects Welcomes belonging
    /// to groups the host may not see (such as the internal device group).
    pub async fn redeliver_welcome(
        &mut self,
        message_id_hex: &str,
    ) -> Result<SendSummary, AppError> {
        let message_id = cgka_traits::MessageId::new(hex::decode(message_id_hex)?);
        self.require_host_visible_welcome(&message_id)?;
        self.redeliver_welcome_internal(message_id_hex).await
    }

    /// Internal redelivery seam for device-pairing link maintenance, which owns
    /// the device group's own founding/linking Welcome retries.
    pub(super) async fn redeliver_welcome_internal(
        &mut self,
        message_id_hex: &str,
    ) -> Result<SendSummary, AppError> {
        let observed = self.app.inner.product_analytics.observed(
            crate::ProductFamily::Welcome,
            "retry",
            crate::ProductUnit::Attempt,
        );
        observed
            .run_async(
                boxed(move || async move {
                    let message_id = cgka_traits::MessageId::new(hex::decode(message_id_hex)?);
                    let effects = self.runtime.redeliver_welcome(&message_id).await?;
                    self.note_welcome_delivery_failures(&effects);
                    // Only clear the durable pending record once every "still undelivered"
                    // signal agrees the welcome landed: no PublishFailure, no structured
                    // WelcomeDeliveryFailure, and a report that met its ack threshold.
                    // These are kept in lockstep by `publish_one` today, but asserting all
                    // three means a future refactor cannot drift one signal and clear the
                    // queue while the welcome is still unreachable (the #375 class of bug).
                    let delivered = effects.failures.is_empty()
                        && effects.welcome_failures.is_empty()
                        && effects
                            .reports
                            .last()
                            .is_some_and(|report| report.met_required_acks());
                    if !delivered {
                        return Err(if effects.failures.is_empty() {
                            AppError::Publish(
                                "welcome re-delivery did not reach the recipient".into(),
                            )
                        } else {
                            publish_failure_error(&effects.failures)
                        });
                    }
                    let storage = self.account_storage()?;
                    self.clear_confirmed_welcome_intent(&storage.app_storage(), message_id_hex)?;
                    Ok(send_summary_from_effects(&effects))
                }),
                marmot_observability::confirmed_or_failure,
            )
            .await
    }

    fn require_host_visible_welcome(
        &self,
        message_id: &cgka_traits::MessageId,
    ) -> Result<(), AppError> {
        use cgka_traits::EngineError;
        use cgka_traits::storage::{MessageStorage as _, StorageError};
        use marmot_session::{AccountError, SessionError};

        // Match `AccountDeviceRuntime::redeliver_welcome`'s engine-wrapped
        // storage error so missing and hidden device-group Welcomes remain
        // indistinguishable and preserve the host/CLI `as_engine_error()`
        // contract.
        let engine_storage_error = |error: StorageError| {
            AppError::Account(AccountError::Session(SessionError::Engine(
                EngineError::Storage(error),
            )))
        };
        let record = self
            .account_storage()?
            .get_message(message_id)
            .map_err(engine_storage_error)?;
        if !self.host_may_see_group(&record.group_id) {
            return Err(engine_storage_error(StorageError::NotFound));
        }
        Ok(())
    }
}

fn staged_commit_id<'a>(
    prepared: &'a marmot_session::PreparedSessionCommit,
    missing: &'static str,
) -> Result<&'a MessageId, AppError> {
    prepared
        .effects()
        .publish
        .iter()
        .find_map(|work| match work {
            PublishWork::GroupEvolution { msg, .. } => Some(&msg.id),
            _ => None,
        })
        .ok_or_else(|| {
            marmot_session::SessionError::from(EngineError::Backend(missing.into())).into()
        })
}

fn maintenance_run_summary_from_account(
    summary: cgka_traits::MaintenanceRunSummary,
) -> crate::MaintenanceRunSummary {
    crate::MaintenanceRunSummary {
        published: summary.published,
        message_ids: summary
            .message_ids
            .into_iter()
            .map(|id| hex::encode(id.as_slice()))
            .collect(),
        deferred: summary.deferred,
        ambiguous_exposure: summary.ambiguous_exposure,
        failures: summary.failures,
    }
}

fn preferred_initial_group_image_component(
    constructable: &GroupCapabilities,
    has_source_url: bool,
) -> Option<u16> {
    if constructable
        .app_components
        .contains(GROUP_BLOSSOM_IMAGE_COMPONENT_ID)
    {
        Some(GROUP_BLOSSOM_IMAGE_COMPONENT_ID)
    } else if has_source_url
        && constructable
            .app_components
            .contains(GROUP_AVATAR_URL_COMPONENT_ID)
    {
        Some(GROUP_AVATAR_URL_COMPONENT_ID)
    } else {
        None
    }
}

fn require_initial_group_component_support(
    constructable: &GroupCapabilities,
    app_components: &[AppComponentData],
) -> Result<(), AppError> {
    let required = AppComponentSet::new(
        app_components
            .iter()
            .map(|component| component.component_id),
    );
    if required
        .missing_from(&constructable.app_components)
        .is_empty()
    {
        return Ok(());
    }
    Err(AppError::Account(AccountError::Engine(
        EngineError::MissingRequiredCapabilities {
            required: Box::new(GroupCapabilities {
                app_components: required,
                ..GroupCapabilities::default()
            }),
            had: Box::new(constructable.clone()),
        },
    )))
}

/// Whether the local account (`local_account_id_hex`) is absent from a group's
/// engine roster — the backfill's suppression decision. MLS member ids in this
/// design are the Nostr account pubkey hex, so an account is "still a member"
/// iff some roster entry's hex id matches the local id (case-insensitively).
/// An empty roster is treated as absent. Kept pure and named so
/// [`AppClient::backfill_self_membership_once`] is unit-testable without an
/// engine harness.
fn local_account_removed_from_roster(
    members: &[cgka_traits::group::Member],
    local_account_id_hex: &str,
) -> bool {
    !members
        .iter()
        .any(|member| hex::encode(member.id.as_slice()).eq_ignore_ascii_case(local_account_id_hex))
}

fn validate_stamped_poll_response(
    poll_event: &MarmotInnerEvent,
    response_created_at: u64,
    option_ids: &[String],
) -> Result<(), AppError> {
    let poll = cgka_traits::parse_poll(poll_event).map_err(|_| {
        AppError::InvalidAppMessagePayload(
            "poll response requires a valid locally accepted poll in this group".into(),
        )
    })?;
    cgka_traits::validate_poll_response(
        &poll,
        poll_event.created_at,
        response_created_at,
        option_ids,
    )
    .map_err(|error| match error {
        cgka_traits::PollError::InvalidDeadline => AppError::InvalidAppMessagePayload(
            "poll is closed at the response event timestamp".into(),
        ),
        _ => AppError::InvalidAppMessagePayload(error.to_string()),
    })
}

#[cfg(test)]
mod post_canonical_create_tests {
    use super::{
        preferred_initial_group_image_component, recover_post_canonical_result,
        require_initial_group_component_support,
    };
    use crate::AppError;
    use cgka_traits::app_components::{
        AppComponentData, GROUP_AVATAR_URL_COMPONENT_ID, GROUP_BLOSSOM_IMAGE_COMPONENT_ID,
        GROUP_MESSAGE_RETENTION_COMPONENT_ID,
    };
    use cgka_traits::capabilities::GroupCapabilities;

    #[test]
    fn founding_image_prefers_blossom_then_url_then_none() {
        let mut capabilities = GroupCapabilities::default();
        capabilities
            .app_components
            .insert(GROUP_AVATAR_URL_COMPONENT_ID);
        capabilities
            .app_components
            .insert(GROUP_BLOSSOM_IMAGE_COMPONENT_ID);
        assert_eq!(
            preferred_initial_group_image_component(&capabilities, true),
            Some(GROUP_BLOSSOM_IMAGE_COMPONENT_ID)
        );

        capabilities
            .app_components
            .ids
            .remove(&GROUP_BLOSSOM_IMAGE_COMPONENT_ID);
        assert_eq!(
            preferred_initial_group_image_component(&capabilities, true),
            Some(GROUP_AVATAR_URL_COMPONENT_ID)
        );
        assert_eq!(
            preferred_initial_group_image_component(&capabilities, false),
            None
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn founding_required_components_are_preflighted_against_every_member() {
        use crate::tests::{
            client_on_app_relay_plane, founding_suite, fresh_key_package_for_account_in_suite,
            fresh_key_package_with_components_in_suite, member_resolution_fixture,
            package_publication_with_metadata,
        };
        let (_dir, app, accounts, fetcher) = member_resolution_fixture(2, false).await;
        app.account_home().create_account("alice").unwrap();
        let packages = [
            fresh_key_package_for_account_in_suite(&app, &accounts[0], founding_suite()),
            fresh_key_package_with_components_in_suite(
                &app,
                &accounts[1],
                app.supported_app_component_ids()
                    .into_iter()
                    .filter(|id| *id != GROUP_MESSAGE_RETENTION_COMPONENT_ID)
                    .collect(),
                founding_suite(),
            ),
        ];
        {
            let mut events = fetcher.events.lock().unwrap();
            events.retain(|event| event.kind != crate::KIND_MARMOT_KEY_PACKAGE);
            for (account, package) in accounts.iter().zip(&packages) {
                events.push(
                    package_publication_with_metadata(
                        hex::decode(&account.account_id_hex).unwrap(),
                        package.clone(),
                        format!("{}-slot", account.label),
                        "wss://shared.example",
                        cgka_engine::key_package::key_package_metadata(package).unwrap(),
                    )
                    .to_event()
                    .unwrap(),
                );
            }
        }
        let mut alice = client_on_app_relay_plane(&app, "alice").await;
        let retention = AppComponentData {
            component_id: GROUP_MESSAGE_RETENTION_COMPONENT_ID,
            data: 300u64.to_be_bytes().to_vec(),
        };
        let capabilities = alice.runtime.constructable_capabilities(&packages).unwrap();
        let error = require_initial_group_component_support(
            &capabilities,
            std::slice::from_ref(&retention),
        )
        .expect_err("unsupported retention must fail before founding side effects");
        assert!(matches!(
            error,
            AppError::Account(marmot_session::AccountError::Engine(
                cgka_traits::EngineError::MissingRequiredCapabilities { ref required, .. }
            )) if required
                .app_components
                .contains(GROUP_MESSAGE_RETENTION_COMPONENT_ID)
        ));

        let supported = alice
            .runtime
            .constructable_capabilities(&packages[..1])
            .unwrap();
        require_initial_group_component_support(&supported, &[retention]).unwrap();

        let members = [
            accounts[0].account_id_hex.as_str(),
            accounts[1].account_id_hex.as_str(),
        ];
        let options = crate::AppCreateGroupOptions {
            member_resolution: nostr_directory::MemberResolutionPolicy::Atomic,
            disappearing_message_secs: 300,
            ..Default::default()
        };
        let refusal = alice
            .create_group_with_options("retention", &members, options)
            .await
            .unwrap_err();
        assert!(
            matches!(&refusal, AppError::IncompatibleKeyPackage(error) if matches!(error.as_ref(), cgka_traits::EngineError::MissingRequiredCapabilities { required, had }
            if required.app_components.contains(GROUP_MESSAGE_RETENTION_COMPONENT_ID) && !had.app_components.contains(GROUP_MESSAGE_RETENTION_COMPONENT_ID))),
            "{refusal:?}"
        );
        assert!(alice.runtime.live_group_ids().unwrap().is_empty());
        let group = alice
            .create_group("no retention", &members)
            .await
            .unwrap()
            .operation
            .unwrap();
        assert_eq!(alice.members(&group).unwrap().len(), 3);
    }

    #[test]
    fn post_canonical_failures_default_instead_of_escaping() {
        let recovered: Vec<String> = recover_post_canonical_result(
            "test_post_canonical_failure",
            Err(AppError::Publish("injected failure".into())),
        );
        assert!(recovered.is_empty());

        let successful: u8 = recover_post_canonical_result("test_post_canonical_success", Ok(7));
        assert_eq!(successful, 7);
    }
}

#[cfg(test)]
mod app_component_gate_tests {
    use super::validate_app_component;
    use crate::AppError;
    use cgka_traits::app_components::{
        APP_COMPONENT_DATA_MAX_LEN, APP_OWNED_APP_COMPONENT_ID_START,
        PROTOCOL_OWNED_APP_COMPONENT_IDS,
    };

    fn rejected(component_id: u16, data: &[u8]) -> bool {
        matches!(
            validate_app_component(component_id, data),
            Err(AppError::InvalidAppComponent(_))
        )
    }

    #[test]
    fn only_the_application_range_is_writable() {
        for id in PROTOCOL_OWNED_APP_COMPONENT_IDS
            .iter()
            .copied()
            .chain([0, 1, 2, 0x7fff, 0x8000])
        {
            assert!(rejected(id, &[]), "{id:#06x} must be refused");
        }
        for id in [APP_OWNED_APP_COMPONENT_ID_START, 0xf301, 0xffff] {
            assert!(validate_app_component(id, &[1, 2, 3]).is_ok());
        }
    }

    #[test]
    fn withdrawn_and_unassigned_protocol_ids_are_refused() {
        // 0x800a, withdrawn from the registry (marmot#427), is refused exactly
        // like 0xefff, which the registry never assigned, and like 0x800d.
        // Such ids were writable while the gate admitted "private-use minus
        // today's protocol list".
        assert!(rejected(0x800a, &[]));
        assert!(rejected(0xefff, &[]));
        assert!(rejected(0x800d, &[]));
    }

    #[test]
    fn payload_length_is_bounded() {
        let id = APP_OWNED_APP_COMPONENT_ID_START;
        assert!(validate_app_component(id, &vec![0u8; APP_COMPONENT_DATA_MAX_LEN]).is_ok());
        assert!(rejected(id, &vec![0u8; APP_COMPONENT_DATA_MAX_LEN + 1]));
    }
}

#[cfg(test)]
mod fixture {
    use super::{AppClient, GroupId, MarmotApp};
    use crate::tests::ScriptedPushRelayClient;
    use marmot_account::{AccountHome, AccountSummary};
    use std::sync::Arc;

    pub(super) fn app(
        dir: &tempfile::TempDir,
        url: &str,
    ) -> (MarmotApp, Arc<ScriptedPushRelayClient>, AccountSummary) {
        let account = AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let app = MarmotApp::with_relay(dir.path(), url).with_test_relay_client(relay.clone());
        (app, relay, account)
    }

    pub(super) async fn group(client: &mut AppClient, name: &str) -> GroupId {
        client
            .create_group(name, &[])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members")
    }

    pub(super) fn session_connection(app: &MarmotApp, writes: bool) -> rusqlite::Connection {
        let path = app.account_storage_path("alice");
        let keys = app.account_home().load_signing_keys("alice").unwrap();
        let key = app
            .sqlcipher_key("alice", &keys, &path, crate::SqlcipherDatabaseKind::Session)
            .unwrap();
        if writes {
            storage_sqlite::expect_uncounted_writes_for_test(&path);
        }
        let conn = rusqlite::Connection::open(path).unwrap();
        storage_sqlite::open_hardened_sqlcipher(
            &conn,
            &key,
            storage_sqlite::SqlCipherHardening::cipher_only(),
        )
        .unwrap();
        conn
    }
}

#[cfg(test)]
mod self_membership_backfill_tests {
    use super::{SelfMembership, fixture, local_account_removed_from_roster};
    use cgka_traits::MemberId;
    use cgka_traits::group::Member;
    use cgka_traits::storage::GroupStorage;

    fn member(id_hex: &str) -> Member {
        Member {
            id: MemberId::new(hex::decode(id_hex).unwrap()),
            credential: Vec::new(),
        }
    }

    /// A roster containing the local account preserves the member classification.
    #[test]
    fn local_account_in_roster_is_not_removed() {
        let roster = vec![member("aa"), member("bb")];
        // Local account ("aa") is still a member: must not be flagged removed.
        assert!(!local_account_removed_from_roster(&roster, "aa"));
        // Case-insensitive id match (uppercase local id).
        assert!(!local_account_removed_from_roster(&roster, "AA"));
    }

    /// A non-empty roster without the local account classifies a legacy row as removed.
    #[test]
    fn local_account_absent_from_roster_is_removed() {
        // Roster has only peers; the local account ("aa") was removed/left.
        let roster = vec![member("bb"), member("cc")];
        assert!(local_account_removed_from_roster(&roster, "aa"));
    }

    /// An empty authoritative roster classifies a legacy row as removed.
    #[test]
    fn empty_roster_is_treated_as_removed() {
        assert!(local_account_removed_from_roster(&[], "aa"));
    }

    /// A projected roster from `PendingPublish` cannot complete or mutate the backfill.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pending_publish_defers_self_membership_backfill() {
        let dir = tempfile::tempdir().unwrap();
        let (app, _, _) = fixture::app(&dir, "wss://relay.example");
        let mut client = app.client("alice").await.unwrap();
        let group_id = fixture::group(&mut client, "pending group").await;
        let group_id_hex = hex::encode(group_id.as_slice());
        let storage = app.account_storage("alice").unwrap();
        storage
            .app_storage()
            .reset_direct_conversation_members_backfill(crate::SELF_MEMBERSHIP_BACKFILL_MARKER)
            .unwrap();

        client
            .runtime
            .session_mut()
            .send(cgka_traits::engine::SendIntent::SelfUpdate {
                group_id: group_id.clone(),
            })
            .await
            .unwrap();
        assert!(matches!(
            client.runtime.epoch_state(&group_id),
            Some(cgka_traits::EpochState::PendingPublish(_))
        ));

        // Model a projected post-merge roster that temporarily omits the local
        // account. Publication failure would restore this engine record, but it
        // cannot repair an app-local membership row or a completed marker.
        let mut projected = storage.get_group(&group_id).unwrap();
        projected.members.clear();
        storage.put_group(&projected).unwrap();

        client.backfill_self_membership_once().unwrap();

        assert_eq!(
            app.stored_group_self_membership("alice", &group_id_hex)
                .unwrap(),
            Some(SelfMembership::Member),
            "pending projection must not persist a departure",
        );
        assert!(
            !app.account_import_marker("alice", crate::SELF_MEMBERSHIP_BACKFILL_MARKER)
                .unwrap(),
            "pending projection must leave the marker unset for retry",
        );
    }

    /// A removed copy whose account stays on the roster backfills as
    /// `DeviceRemoved`: another device of the account keeps a leaf after this
    /// device's own leaf is gone, which is not a removal of the account
    /// (mdk#2628 D62). A removed copy without the account backfills as
    /// `Removed`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn removed_copy_with_its_account_on_the_roster_backfills_device_removed() {
        let dir = tempfile::tempdir().unwrap();
        let (app, _, _) = fixture::app(&dir, "wss://relay.example");
        let mut client = app.client("alice").await.unwrap();
        let removed = fixture::group(&mut client, "removed device").await;
        let removed_account = fixture::group(&mut client, "removed account").await;
        let live = fixture::group(&mut client, "live device").await;
        let storage = app.account_storage("alice").unwrap();
        storage
            .app_storage()
            .reset_direct_conversation_members_backfill(crate::SELF_MEMBERSHIP_BACKFILL_MARKER)
            .unwrap();
        let mut record = storage.get_group(&removed).unwrap();
        record.removed = true;
        assert!(
            record
                .members
                .iter()
                .any(|member| member.id == client.runtime.self_id())
        );
        storage.put_group(&record).unwrap();
        let mut record = storage.get_group(&removed_account).unwrap();
        record.removed = true;
        record.members.clear();
        storage.put_group(&record).unwrap();

        client.backfill_self_membership_once().unwrap();

        for (group_id, membership) in [
            (&removed, SelfMembership::DeviceRemoved),
            (&removed_account, SelfMembership::Removed),
            (&live, SelfMembership::Member),
        ] {
            assert_eq!(
                app.stored_group_self_membership("alice", &hex::encode(group_id.as_slice()))
                    .unwrap(),
                Some(membership)
            );
        }
        assert!(
            app.account_import_marker("alice", crate::SELF_MEMBERSHIP_BACKFILL_MARKER)
                .unwrap()
        );
    }

    /// Ordinary roster reads must preserve membership even when live members are incomplete.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn incomplete_ordinary_roster_read_never_persists_a_removal() {
        let dir = tempfile::tempdir().unwrap();
        let (app, _, _) = fixture::app(&dir, "wss://relay.example");
        let mut client = app.client("alice").await.unwrap();
        let group_id = fixture::group(&mut client, "large group").await;
        let group_id_hex = hex::encode(group_id.as_slice());
        let storage = app.account_storage("alice").unwrap();
        let mut incomplete = storage.get_group(&group_id).unwrap();
        incomplete.members.clear();
        storage.put_group(&incomplete).unwrap();

        let roster = client.group_roster_session(&group_id).unwrap();

        assert!(
            roster.members.is_empty(),
            "fixture must omit the local account"
        );
        assert_eq!(roster.group_record.self_membership, SelfMembership::Member);
        assert_eq!(
            app.stored_group_self_membership("alice", &group_id_hex)
                .unwrap(),
            Some(SelfMembership::Member),
            "ordinary reads must not turn an established conversation into a departure",
        );
    }
}

#[cfg(test)]
mod poll_send_validation_tests {
    use super::{MarmotInnerEvent, validate_stamped_poll_response};
    use crate::AppError;

    #[test]
    fn stamped_poll_response_must_not_cross_the_deadline() {
        let poll_event = MarmotInnerEvent {
            id: "11".repeat(32),
            pubkey: "22".repeat(32),
            created_at: 100,
            kind: cgka_traits::MARMOT_APP_EVENT_KIND_POLL,
            tags: cgka_traits::poll_tags(
                100,
                "Tea?",
                &["Yes".into(), "No".into()],
                cgka_traits::PollType::SingleChoice,
                Some(110),
            )
            .unwrap(),
            content: "Tea?".into(),
        };
        let selection = ["0".into()];

        for selections in [&selection[..], &[]] {
            validate_stamped_poll_response(&poll_event, 110, selections).unwrap();
            let error = validate_stamped_poll_response(&poll_event, 111, selections).unwrap_err();
            assert!(matches!(
                error,
                AppError::InvalidAppMessagePayload(message)
                    if message == "poll is closed at the response event timestamp"
            ));
        }
    }
}

#[cfg(test)]
mod group_image_download_http_tests {
    use super::{
        AppGroupImageInput, BlossomHttpTransport, GroupImageDownloadHttp,
        PreparedGroupImageUploadHttp,
    };
    use crate::AppError;

    #[test]
    fn group_image_download_http_preserves_zeroizing_on_error_and_redacts_debug() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<GroupImageDownloadHttp>();
        assert_zeroize_on_drop::<PreparedGroupImageUploadHttp>();

        let hash_hex = "11".repeat(32);
        let key_hex = "de".repeat(32);
        let nonce_hex = "22".repeat(12);
        let upload_key_hex = "ad".repeat(32);
        let mut input = AppGroupImageInput {
            image_hash_hex: hash_hex.clone(),
            image_key_hex: key_hex.clone(),
            image_nonce_hex: nonce_hex.clone(),
            image_upload_key_hex: upload_key_hex,
            media_type: Some("image/png".to_owned()),
        };

        let err = GroupImageDownloadHttp::try_from_input(
            &mut input,
            || Err(AppError::BlobStore("no group-image server".into())),
            BlossomHttpTransport::new(false),
        )
        .expect_err("endpoint resolution failure must fail preparation");
        assert!(matches!(err, AppError::BlobStore(_)));
        assert_eq!(
            input.image_key_hex, key_hex,
            "endpoint failure must leave key material inside the zeroizing AppGroupImageInput"
        );

        let download = GroupImageDownloadHttp::try_from_input(
            &mut input,
            || Ok("https://blossom.example".to_owned()),
            BlossomHttpTransport::new(false),
        )
        .expect("configured endpoint must produce download request");
        assert!(input.image_key_hex.is_empty());
        assert_eq!(download.image_key_hex.as_str(), key_hex);

        let rendered = format!("{download:?}");
        assert!(rendered.contains(&hash_hex));
        assert!(rendered.contains("<redacted>"));
        assert!(
            !rendered.contains(&key_hex),
            "GroupImageDownloadHttp Debug must not expose image_key_hex: {rendered}"
        );
    }
}

/// End a [`AppClient::maintenance_step`] observation, if one was started.
fn finish_maintenance_step(
    step: Option<marmot_observability::Observation>,
    outcome: marmot_observability::Outcome,
) {
    if let Some(step) = step {
        step.finish(outcome);
    }
}

#[cfg(test)]
pub(crate) fn leave_group_with_audit_context_future_size() -> usize {
    future_size(|| {
        dummy_for_future_size::<&mut AppClient>().leave_group_with_audit_context(
            dummy_for_future_size(),
            dummy_for_future_size(),
            AccountLeaveReason::User,
        )
    })
}
