//! Durable user intent and coalesced transfer metadata, in the existing job store.
use super::*;
use crate::SqliteAppStorage;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentDownloadPolicy {
    pub automatic: bool,
    pub retained_bytes: u64,
    pub disk_reserve: u64,
    pub transfer_limit: u64,
}
impl AttachmentDownloadPolicy {
    pub fn validate(&self) -> StorageResult<()> {
        if self.retained_bytes < self.transfer_limit
            || self.retained_bytes > i64::MAX as u64
            || self.disk_reserve
                > (i64::MAX as u64).saturating_sub(4 * MAX_RETAINED_ATTACHMENT_BYTES as u64)
            || self.transfer_limit == 0
            || self.transfer_limit > MAX_RETAINED_ATTACHMENT_BYTES as u64
        {
            return Err(invalid("invalid attachment download policy"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttachmentTransferState {
    NotRequested,
    Queued,
    Downloading,
    VerifyingCiphertext,
    Decrypting,
    VerifyingPlaintext,
    Ready,
    RetryScheduled,
    Failed,
    Cancelled,
    Paused,
    Removed,
    PolicyBlocked,
    PreviouslyAcquiredUnavailable,
    CompletedUnretained,
    RetryExhausted,
    /// Free disk cannot cover the publication reserve for this body. Retained
    /// ciphertext checkpoints stay; the worker readmits the job once space is
    /// available, and explicit Retry readmits it at once.
    StorageBlocked,
    /// The account's "Keep media" setting removed the body because the
    /// message is older than its window (mdk#2314 step 10). Download again
    /// is allowed, as for `Removed`.
    CleanedBySetting,
}
/// Free space beyond a parked job's recorded target before it is readmitted,
/// so measurement noise cannot flip a row between parked and queued each tick.
pub const STORAGE_READMIT_MARGIN_BYTES: u64 = 4 * ATTACHMENT_CHECKPOINT_BYTES as u64;
/// A parked row `q` readmission may requeue: parked for disk space, not
/// cancelled, allowed by the automatic switch (`?1`), its recorded headroom
/// within `?2`, and admitted per `?3`/`?4` (see [`ReadmitAdmission`]).
const READMITTABLE: &str = "state=4 AND storage_blocked_headroom IS NOT NULL AND cancelled=0
    AND (explicit_request=1 OR ?1) AND storage_blocked_headroom<=?2
    AND coalesce((SELECT p.received>=?4 FROM attachment_partial p WHERE p.token=q.token),?3)";

/// Which parked jobs worker admission would let start at the current free
/// space, as one threshold on their recorded checkpoint: worker admission
/// lowers its need as a checkpoint grows, so it admits exactly the jobs with
/// at least `checkpointed_at_least` recorded bytes, and jobs without a
/// checkpoint only when `uncheckpointed`. The caller derives it from its
/// admission rule; readmission filters by it before limiting its page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadmitAdmission {
    pub checkpointed_at_least: u64,
    pub uncheckpointed: bool,
}

impl ReadmitAdmission {
    /// No parked job fits.
    pub const NONE: Self = Self {
        checkpointed_at_least: u64::MAX,
        uncheckpointed: false,
    };

    /// Whether a job with `recorded` checkpoint bytes (or none) is admitted.
    pub fn admits(&self, recorded: Option<u64>) -> bool {
        match recorded {
            Some(recorded) => recorded >= self.checkpointed_at_least,
            None => self.uncheckpointed,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentTransferStatus {
    pub reference: Option<AttachmentAssetRef>,
    /// Source MIME for automatic policy evaluation; None for explicit requests.
    pub automatic_media_type: Option<String>,
    pub state: AttachmentTransferState,
    /// Typed reason when `state == AttachmentTransferState::PolicyBlocked`; `None` otherwise.
    pub policy_block_reason: Option<crate::PolicyBlockReason>,
    /// Changes on claim and later HTTP-body restarts (including locator fallback).
    pub attempt: u64,
    pub received: u64,
    pub total: Option<u64>,
    pub retry_at: Option<u64>,
}

/// One consistent metadata frame plus the next local visibility deadline.
#[derive(Clone, Debug)]
pub struct AttachmentTransferFrame {
    pub store_epoch: Vec<u8>,
    pub rows: Vec<Option<AttachmentTransferStatus>>,
    /// Authenticated sender pubkey per target slot (parallel to `rows`), for
    /// policy evaluation in `marmot-app`. Never exposed directly in FFI status DTOs.
    pub row_senders: Vec<Option<String>>,
    pub next_expiry: Option<u64>,
}

/// Eligible `UntrustedHost`-parked rows that switching to `AllowSenderLocators`
/// (or startup healing while already on `AllowSenderLocators`) may re-admit.
const RESUMABLE_UNTRUSTED_HOST: &str = "untrusted_host_blocked=1 AND state=4 AND cancelled=0
    AND explicit_request=0 AND body_completed=0
    AND storage_blocked_headroom IS NULL AND size_blocked_max IS NULL
    AND (automatic_history=0 OR (acquisition_attempts<4 AND network_attempts<64))";

/// How long after its message an attachment may still reach a trusted server:
/// a sender copies a large file there after sending (mdk#5255), and a server
/// may repeat an earlier "not found" for a few minutes.
const TRUSTED_COPY_WINDOW_SECONDS: u64 = 300;
/// The shortest and longest wait between two looks for that copy. A wait is as
/// long as the message is old, so looks thin out without being counted.
const TRUSTED_COPY_MIN_DELAY_SECONDS: u64 = 15;
const TRUSTED_COPY_MAX_DELAY_SECONDS: u64 = 120;

struct PolicyBlockSettlement {
    automatic_requeue_allowed: bool,
    explicit_requeue_allowed: bool,
    park_size_blocked_max: Option<i64>,
    park_untrusted_host_blocked: bool,
    /// Look again shortly, while the message is new, before parking for good.
    await_trusted_copy: bool,
    /// Refund an in-flight delayed mirror lookup (`untrusted_host_blocked = 1`
    /// while `state = 1`) before deciding requeue vs park, so a mid-flight tap
    /// or window-expiry miss never spends an acquisition attempt.
    refund_delayed_mirror_lookup: bool,
}

/// Outcome of checking and charging one attachment network attempt inside a
/// single SQLite transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttachmentNetworkAdmission {
    /// Network attempt admitted and charged.
    Admitted,
    /// Refused strictly because automatic permission was revoked (paused or
    /// disabled) while lease, cancellation, receipt, and the 64-request cap
    /// were still eligible.
    PermissionPaused,
    /// Refused for any other reason (exhausted network cap, cancelled,
    /// superseded lease, or completed body).
    Refused,
}

impl SqliteAppStorage {
    /// Pause automatic network work without invalidating verified publication.
    /// A live claim stays charged until its interrupted owner settles; promotion
    /// before settlement cannot refund a still-running attempt. A row waiting for
    /// a copy on a trusted server is left as it is: pausing it would make a tap
    /// wait for its next look, which only starts once admission allows it.
    pub fn pause_automatic_attachments(&self, now: u64) -> StorageResult<()> {
        self.lock()?
            .execute(
                "UPDATE attachment_acquisition SET
            retry_not_before=CASE WHEN state=1 THEN ?1+15 ELSE COALESCE(due,retry_not_before) END,
            due=CASE WHEN state=1 THEN due ELSE NULL END,
            state=CASE WHEN state=1 THEN 1 ELSE 5 END,permission_paused=1
            WHERE state IN (0,1,2) AND NOT (state=2 AND untrusted_host_blocked=1)
            AND explicit_request=0 AND permission_paused=0 AND body_completed=0",
                [u64_to_i64(now)?],
            )
            .storage()?;
        Ok(())
    }

    /// Park an unclaimed candidate without a timer or consuming a retry. A later
    /// permission update readmits it while preserving its existing backoff.
    /// Returns `true` when this call committed a park transition.
    pub fn park_attachment_permission(
        &self,
        reference: &AttachmentAssetRef,
    ) -> StorageResult<bool> {
        let conn = self.lock()?;
        if !matches_store(&conn, reference)? {
            return Ok(false);
        }
        let updated = conn
            .execute(
                "UPDATE attachment_acquisition SET permission_paused=1,
            retry_not_before=CASE WHEN state=2 AND untrusted_host_blocked=1
                THEN retry_not_before ELSE COALESCE(due,retry_not_before) END,
            state=5,due=NULL
            WHERE token=?1 AND state IN (0,2) AND explicit_request=0",
                [&reference.token],
            )
            .storage()?;
        Ok(updated > 0)
    }

    /// Readmit at most one bounded page of permission-paused jobs. This does not
    /// reset budgets or deadlines and does not create demand for unseen sources.
    pub fn resume_permitted_attachments(
        &self,
        now: u64,
        allowed_categories: [bool; 4],
    ) -> StorageResult<usize> {
        self.resume_permitted_attachments_with_policy(now, allowed_categories, false, "", true)
    }

    /// Readmit at most one bounded page of permission-paused jobs that satisfy
    /// category, sender-audience (`TrustedOnly`), and host-endpoint eligibility,
    /// so blocked rows stay parked at `state = 5` without readmit/re-park churn
    /// or starvation of permitted jobs.
    pub fn resume_permitted_attachments_with_policy(
        &self,
        now: u64,
        allowed_categories: [bool; 4],
        trusted_only: bool,
        own_account_id_hex: &str,
        host_allowed: bool,
    ) -> StorageResult<usize> {
        if !host_allowed || !allowed_categories.into_iter().any(|allowed| allowed) {
            return Ok(0);
        }
        // The common worker tick stays read-only. A concurrent pause after this
        // check is picked up by the next tick; the transaction reselects rows.
        let paused: bool = self.lock()?.query_row(
            "SELECT EXISTS(SELECT 1 FROM attachment_acquisition WHERE permission_paused=1 AND state=5)",
            [], |row| row.get(0),
        ).storage()?;
        if !paused {
            return Ok(0);
        }
        let own_lower = own_account_id_hex.to_ascii_lowercase();
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let mut tokens = Vec::new();
            for (category, allowed) in allowed_categories.into_iter().enumerate() {
                if !allowed {
                    continue;
                }
                let remaining = (ATTACHMENT_ACQUISITION_BATCH_LIMIT - tokens.len()) as i64;
                if remaining <= 0 {
                    break;
                }
                if trusted_only {
                    let mut stmt = conn
                        .prepare(
                            "SELECT q.token FROM attachment_acquisition q
                             JOIN attachment_history h
                               ON h.group_id_hex = q.group_id_hex
                              AND h.message_id_hex = q.message_id_hex
                              AND h.attachment_index = q.attachment_index
                             WHERE q.permission_paused=1 AND q.state=5 AND q.permission_category=?1
                               AND h.sender <> ''
                               AND (lower(h.sender) = ?3
                                 OR EXISTS(SELECT 1 FROM trusted_fetch_senders t WHERE t.public_key = lower(h.sender)))
                             ORDER BY q.token LIMIT ?2",
                        )
                        .storage()?;
                    let selected = stmt
                        .query_map(params![category as i64, remaining, &own_lower], |r| {
                            r.get::<_, Vec<u8>>(0)
                        })
                        .storage()?;
                    tokens.extend(selected.collect::<Result<Vec<_>, _>>().storage()?);
                } else {
                    let mut stmt = conn
                        .prepare(
                            "SELECT token FROM attachment_acquisition
                             WHERE permission_paused=1 AND state=5 AND permission_category=?1
                             ORDER BY token LIMIT ?2",
                        )
                        .storage()?;
                    let selected = stmt
                        .query_map(params![category as i64, remaining], |r| {
                            r.get::<_, Vec<u8>>(0)
                        })
                        .storage()?;
                    tokens.extend(selected.collect::<Result<Vec<_>, _>>().storage()?);
                }
            }
            let allow_sender = crate::AutoFetchHostPolicy::AllowSenderLocators as i64;
            for token in &tokens {
                conn.execute(
                    "UPDATE attachment_acquisition
                     SET state=CASE WHEN untrusted_host_blocked!=0
                                    AND NOT EXISTS(SELECT 1 FROM automatic_fetch_policy WHERE id=1 AND host_policy=?3)
                               THEN 2 ELSE 0 END,
                         untrusted_host_blocked=CASE WHEN EXISTS(SELECT 1 FROM automatic_fetch_policy WHERE id=1 AND host_policy=?3)
                               THEN 0 ELSE untrusted_host_blocked END,
                         due=max(?2,retry_not_before),
                         permission_paused=0
                     WHERE token=?1",
                    params![token, u64_to_i64(now)?, allow_sender],
                )
                .storage()?;
            }
            Ok(tokens.len())
        })
    }
    /// Opaque store incarnation for runtime-only permission scoping. Never log it.
    pub fn attachment_store_identity(&self) -> StorageResult<Vec<u8>> {
        let conn = self.lock()?;
        epoch(&conn)
    }

    /// Opt a restored job into host-managed history without resetting its state.
    /// Native workers never call this; adopting hosts do so before claiming work.
    pub fn enable_attachment_automatic_history(
        &self,
        reference: &AttachmentAssetRef,
    ) -> StorageResult<()> {
        let conn = self.lock()?;
        if matches_store(&conn, reference)? {
            conn.execute("UPDATE attachment_acquisition SET automatic_history=1 WHERE token=?1 AND automatic_history=0", [&reference.token]).storage()?;
        }
        Ok(())
    }

    /// Charge every outbound HTTP attempt, including range restarts and locator
    /// fallback. This counter never resets on checkpoints or worker recovery.
    pub fn begin_attachment_network_attempt(
        &self,
        job: &AttachmentAcquisition,
        now: u64,
    ) -> StorageResult<bool> {
        Ok(self.begin_attachment_network_attempt_outcome(job, now)?
            == AttachmentNetworkAdmission::Admitted)
    }

    /// Check eligibility and charge one network attempt in a single SQLite
    /// transaction, distinguishing automatic permission revocation from a
    /// genuinely exhausted network cap or stale/cancelled lease.
    pub fn begin_attachment_network_attempt_outcome(
        &self,
        job: &AttachmentAcquisition,
        now: u64,
    ) -> StorageResult<AttachmentNetworkAdmission> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            if !partial::valid_publication_attempt(&conn, job, now)? {
                return Ok(AttachmentNetworkAdmission::Refused);
            }
            let admitted = conn
                .execute(
                    &format!(
                        "UPDATE attachment_acquisition AS q SET network_attempts=min(network_attempts+automatic_history,2147483647)
                         WHERE token=?1 AND (automatic_history=0 OR body_completed=0) AND cancelled=0
                           AND (automatic_history=0 OR network_attempts<64) AND permission_paused=0
                           AND (explicit_request=1 OR COALESCE((SELECT automatic FROM attachment_download_policy WHERE id=1),1)=1)
                           AND {}",
                        super::outgoing::STAGED_UPLOAD_MATCH
                    ),
                    [&job.reference.token],
                )
                .storage()?
                == 1;
            if admitted {
                return Ok(AttachmentNetworkAdmission::Admitted);
            }
            let paused_by_permission: bool = conn
                .query_row(
                    &format!(
                        "SELECT EXISTS(SELECT 1 FROM attachment_acquisition AS q
                         WHERE token=?1 AND (automatic_history=0 OR body_completed=0) AND cancelled=0
                           AND (automatic_history=0 OR network_attempts<64)
                           AND (permission_paused=1 OR (explicit_request=0 AND COALESCE((SELECT automatic FROM attachment_download_policy WHERE id=1),1)=0))
                           AND {})",
                        super::outgoing::STAGED_UPLOAD_MATCH
                    ),
                    [&job.reference.token],
                    |r| r.get(0),
                )
                .storage()?;
            Ok(if paused_by_permission {
                AttachmentNetworkAdmission::PermissionPaused
            } else {
                AttachmentNetworkAdmission::Refused
            })
        })
    }

    /// Record a verified body receipt before publication. A crash or retention
    /// failure after this point cannot turn an opted-in completed body into demand.
    pub fn mark_attachment_body_completed(
        &self,
        job: &AttachmentAcquisition,
        now: u64,
    ) -> StorageResult<bool> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            if !partial::valid_publication_attempt(&conn, job, now)? {
                return Ok(false);
            }
            Ok(conn
                .execute(
                    "UPDATE attachment_acquisition SET body_completed=1 WHERE token=?1",
                    [&job.reference.token],
                )
                .storage()?
                == 1)
        })
    }

    /// Moves queued automatic work to the front of the automatic queue, most
    /// recently requested first, so what a screen shows downloads before
    /// background backlog. Explicit work keeps its tap time and stays ahead.
    /// Only the ordering changes: state, backoff and budgets are untouched.
    ///
    /// Work that already leads every other queued automatic row is left as
    /// it is, so a screen repeating its request writes and wakes nothing.
    /// Otherwise it takes the later of now and one past the highest other
    /// queued automatic priority: clock seconds alone would tie a fling's
    /// requests. Returns whether the order changed, so the caller wakes the
    /// worker only then.
    fn prioritize_queued_automatic(
        &self,
        status: Option<&AttachmentTransferStatus>,
        now: u64,
    ) -> StorageResult<bool> {
        let Some(reference) = status
            .filter(|s| s.state == AttachmentTransferState::Queued)
            .and_then(|s| s.reference.as_ref())
        else {
            return Ok(false);
        };
        let conn = self.lock()?;
        let Some((own, highest_other)) = conn
            .query_row(
                "SELECT q.priority_at,(SELECT max(o.priority_at) FROM attachment_acquisition AS o
                    WHERE o.token<>q.token AND o.explicit_request=0 AND o.cancelled=0
                    AND o.due IS NOT NULL)
                FROM attachment_acquisition AS q
                WHERE q.token=?1 AND q.explicit_request=0 AND q.cancelled=0 AND q.due IS NOT NULL",
                [&reference.token],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Option<i64>>(1)?)),
            )
            .optional()
            .storage()?
        else {
            return Ok(false);
        };
        let Some(highest_other) = highest_other.filter(|other| own <= *other) else {
            return Ok(false);
        };
        let target = u64_to_i64(now)?.max(highest_other.saturating_add(1));
        conn.execute(
            "UPDATE attachment_acquisition SET priority_at=?2 WHERE token=?1",
            params![reference.token, target],
        )
        .storage()?;
        Ok(true)
    }

    /// Policy, source validation, idempotent demand and returned status share a
    /// transaction. The caller holds its runtime permission fence for this call.
    /// A request for queued work also moves it ahead of other automatic work.
    /// Returns the status, whether this request queued the work, and whether
    /// it moved queued work ahead (the order changed).
    pub fn request_automatic_attachment(
        &self,
        group: &str,
        selected: &crate::AttachmentHistoryEntry,
        digest: [u8; 32],
        now: u64,
        policy: (&AttachmentDownloadPolicy, bool),
    ) -> StorageResult<(Option<AttachmentTransferStatus>, bool, bool)> {
        let block_reason = (!policy.1).then_some(crate::PolicyBlockReason::NetworkOrCategory);
        self.request_automatic_attachment_with_reason(
            group,
            selected,
            digest,
            now,
            policy.0,
            block_reason,
        )
    }

    fn selected_attachment_hop(
        &self,
        group: &str,
        selected: &crate::AttachmentHistoryEntry,
        index: u32,
        now: u64,
    ) -> StorageResult<Option<String>> {
        // Rows stay keyed by the ReInit hop the message was sent in.
        let group = self.attachment_message_hop(group, &selected.message_id_hex)?;
        let current = self.attachment_control_entry(
            &group,
            &selected.message_id_hex,
            &selected.source_message_id_hex,
            index,
            now,
        )?;
        Ok(current
            .is_some_and(|entry| {
                entry.slot == selected.slot && entry.source_epoch == selected.source_epoch
            })
            .then_some(group))
    }

    /// Like [`Self::request_automatic_attachment`], carrying a typed
    /// [`crate::PolicyBlockReason`] when runtime/account automatic fetch policy
    /// denies admission.
    pub fn request_automatic_attachment_with_reason(
        &self,
        group: &str,
        selected: &crate::AttachmentHistoryEntry,
        digest: [u8; 32],
        now: u64,
        download_policy: &AttachmentDownloadPolicy,
        block_reason: Option<crate::PolicyBlockReason>,
    ) -> StorageResult<(Option<AttachmentTransferStatus>, bool, bool)> {
        let group = canonical_group_id_hex(group);
        let group = group.as_ref();
        let index = u32::try_from(selected.attachment_index)
            .map_err(|_| invalid("invalid attachment index"))?;
        self.connection.with_transaction(|| {
            let Some(group) = self.selected_attachment_hop(group, selected, index, now)? else {
                return Ok((None, false, false));
            };
            let group = group.as_str();
            self.lock()?.execute("UPDATE attachment_acquisition SET automatic_history=1
                WHERE group_id_hex=?1 AND message_id_hex=?2 AND source_message_id_hex=?3 AND attachment_index=?4 AND automatic_history=0",
                params![group,selected.message_id_hex,selected.source_message_id_hex,index]).storage()?;
            let durable_automatic = self.attachment_download_policy(download_policy)?.automatic;
            let effective_block_reason = if !durable_automatic {
                Some(crate::PolicyBlockReason::Disabled)
            } else {
                block_reason
            };
            let automatic = effective_block_reason.is_none();
            let status = self.attachment_transfer_status(
                group,
                &selected.message_id_hex,
                &selected.source_message_id_hex,
                index,
                now,
                automatic,
            )?;
            if self.attachment_source_has_upload(group,&selected.message_id_hex,selected.attachment_index)? {
                return Ok((status, false, false));
            }
            // Existing state (including cancellation, loss of bytes and retry
            // deadlines) wins over demand and is never reset by a screen render.
            // A render only moves queued work ahead of other automatic work.
            if status.as_ref().is_none_or(|s| {
                !matches!(
                    s.state,
                    AttachmentTransferState::NotRequested | AttachmentTransferState::Paused
                )
            }) {
                let reprioritized = self.prioritize_queued_automatic(status.as_ref(), now)?;
                return Ok((status, false, reprioritized));
            }
            if let Some(reference) = status.as_ref().and_then(|s| s.reference.as_ref()) {
                let paused: bool = self.lock()?.query_row("SELECT permission_paused FROM attachment_acquisition WHERE token=?1", [&reference.token], |r| r.get(0)).storage()?;
                if paused { return Ok((status, false, false)); }
            }
            if let Some(reason) = effective_block_reason {
                return Ok((
                    status.map(|mut s| {
                        if s.state == AttachmentTransferState::NotRequested {
                            s.state = AttachmentTransferState::PolicyBlocked;
                            s.policy_block_reason = Some(reason);
                        }
                        s
                    }),
                    false,
                    false,
                ));
            }
            match self.request_automatic_acquisition(group, selected, digest, now)? {
                AttachmentDemand::Requested(reference) => {
                    self.lock()?.execute("UPDATE attachment_acquisition SET automatic_history=1 WHERE token=?1", [&reference.token]).storage()?;
                    let status = self.attachment_transfer_status(
                        group,
                        &selected.message_id_hex,
                        &selected.source_message_id_hex,
                        index,
                        now,
                        automatic,
                    )?;
                    let reprioritized = self.prioritize_queued_automatic(status.as_ref(), now)?;
                    Ok((status, true, reprioritized))
                },
                // Past the "Keep media" window: report the slot as cleaned.
                AttachmentDemand::Suppressed => Ok((
                    self.attachment_transfer_status(
                        group,
                        &selected.message_id_hex,
                        &selected.source_message_id_hex,
                        index,
                        now,
                        automatic,
                    )?,
                    false,
                    false,
                )),
                AttachmentDemand::Unavailable => Ok((None, false, false)),
            }
        })
    }

    /// Capture store identity and all bounded source slots under one read transaction.
    pub fn attachment_transfer_snapshot(
        &self,
        group: &str,
        targets: &[(&str, &str, u32)],
        now: u64,
        automatic: bool,
    ) -> StorageResult<AttachmentTransferFrame> {
        if targets.len() > 64 {
            return Err(invalid("too many attachment targets"));
        }
        self.connection.with_deferred_read(|conn| {
            let identity = epoch(conn)?;
            let mut next_expiry = None;
            let mut rows = Vec::with_capacity(targets.len());
            let mut row_senders = Vec::with_capacity(targets.len());
            for target in targets {
                let (status, sender) = transfer_status_with_sender(
                    conn,
                    &identity,
                    group,
                    *target,
                    now,
                    automatic,
                    &mut next_expiry,
                )?;
                rows.push(status);
                row_senders.push(sender);
            }
            Ok(AttachmentTransferFrame {
                store_epoch: identity,
                rows,
                row_senders,
                next_expiry,
            })
        })
    }

    pub fn attachment_download_policy(
        &self,
        fallback: &AttachmentDownloadPolicy,
    ) -> StorageResult<AttachmentDownloadPolicy> {
        fallback.validate()?;
        self.lock()?.query_row("SELECT automatic,retained_bytes,disk_reserve,transfer_limit FROM attachment_download_policy WHERE id=1",[],|r| Ok(AttachmentDownloadPolicy {
            automatic:r.get(0)?,retained_bytes:nonnegative(r,1)?,disk_reserve:nonnegative(r,2)?,transfer_limit:nonnegative(r,3)?,
        })).optional().storage().map(|p| p.unwrap_or_else(||fallback.clone()))
    }

    /// Persist policy and invalidate active automatic leases atomically. Explicit
    /// requests and ready assets are unaffected. Verified bodies may still publish.
    pub fn set_attachment_download_policy(
        &self,
        policy: &AttachmentDownloadPolicy,
        now: u64,
    ) -> StorageResult<()> {
        policy.validate()?;
        self.connection.with_transaction(|| {
            let conn=self.lock()?;
            let unchanged:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM attachment_download_policy WHERE id=1 AND automatic=?1 AND retained_bytes=?2 AND disk_reserve=?3 AND transfer_limit=?4)",params![policy.automatic,u64_to_i64(policy.retained_bytes)?,u64_to_i64(policy.disk_reserve)?,u64_to_i64(policy.transfer_limit)?],|r|r.get(0)).storage()?;
            if unchanged {return Ok(());}
            conn.execute("INSERT INTO attachment_download_policy VALUES(1,?1,?2,?3,?4)
                ON CONFLICT(id) DO UPDATE SET automatic=excluded.automatic,retained_bytes=excluded.retained_bytes,
                disk_reserve=excluded.disk_reserve,transfer_limit=excluded.transfer_limit",
                params![policy.automatic,u64_to_i64(policy.retained_bytes)?,u64_to_i64(policy.disk_reserve)?,u64_to_i64(policy.transfer_limit)?]).storage()?;
            // All active automatic work re-enters admission when a policy changes.
            drop(conn);
            self.pause_automatic_attachments(now)?;
            let conn = self.lock()?;
            conn.execute(
                "UPDATE attachment_acquisition SET state=0,due=max(?1,retry_not_before),size_blocked_max=NULL,permission_paused=0,untrusted_host_blocked=0
                WHERE cancelled=0 AND explicit_request=0 AND body_completed=0 AND storage_blocked_headroom IS NULL
                AND state=4 AND size_blocked_max IS NOT NULL AND size_blocked_max>=0 AND size_blocked_max<?2
                AND (automatic_history=0 OR (acquisition_attempts<4 AND network_attempts<64))",
                params![u64_to_i64(now)?, u64_to_i64(policy.transfer_limit)?],
            )
            .storage()?;
            Ok(())
        })
    }

    pub fn cancel_attachment_acquisition(
        &self,
        reference: &AttachmentAssetRef,
    ) -> StorageResult<bool> {
        let conn = self.lock()?;
        if !matches_store(&conn, reference)? {
            return Ok(false);
        }
        // Cancelling clears the storage-park marker and streak, so the kept
        // prefix expires and is pruned like any other cancelled checkpoint.
        Ok(conn.execute("UPDATE attachment_acquisition SET cancelled=1,state=4,due=NULL,attempt=NULL,explicit_request=0,untrusted_host_blocked=0,storage_blocked_headroom=NULL,storage_park_count=0,storage_readmitted=0
            WHERE token=?1 AND state<>3",[&reference.token]).storage()?==1)
    }

    /// Upgrade live demand without resetting retry budgets, backoff or an active
    /// lease. Permission-paused work, automatic untrusted-host blocks and
    /// automatic size-cap blocks (below `MAX_RETAINED_FILE_ATTACHMENT_BYTES`)
    /// may be readmitted, at their existing backoff deadline. An untrusted-host
    /// block does not wait for its next look at the trusted servers.
    /// Hard-ceiling size failures, storage blocks, cancellation, removal,
    /// completed bodies and exhausted budgets require a deliberate recovery
    /// action instead.
    pub fn promote_attachment_demand(
        &self,
        reference: &AttachmentAssetRef,
        now: u64,
    ) -> StorageResult<bool> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            if !matches_store(&conn, reference)? {
                return Ok(false);
            }
            Ok(conn
                .execute(
                    &format!(
                        "UPDATE attachment_acquisition AS q SET
                    explicit_request=1,priority_at=?2,keep_from=?2,permission_paused=0,untrusted_host_blocked=CASE WHEN state=1 THEN untrusted_host_blocked ELSE 0 END,size_blocked_max=NULL,
                    state=CASE WHEN state IN (4,5) OR (state=2 AND untrusted_host_blocked=1) THEN 0 ELSE state END,
                    due=CASE WHEN state IN (4,5) OR (state=2 AND untrusted_host_blocked=1) THEN max(?2,retry_not_before) ELSE due END
                    WHERE token=?1 AND explicit_request=0 AND cancelled=0
                    AND (
                        (state IN (0,1,2) AND size_blocked_max IS NULL)
                        OR (state=5 AND permission_paused=1 AND size_blocked_max IS NULL)
                        OR (state=4 AND storage_blocked_headroom IS NULL AND (
                            (untrusted_host_blocked=1 AND size_blocked_max IS NULL)
                            OR (size_blocked_max IS NOT NULL AND size_blocked_max>=0 AND size_blocked_max<?3)
                        ))
                    )
                    AND body_completed=0
                    AND (state=1 OR automatic_history=0 OR (acquisition_attempts<4 AND network_attempts<64))
                    AND {SOURCE_MATCH} AND {ACCEPTED}
                    AND (expires_at IS NULL OR expires_at>?2)
                    AND NOT EXISTS(SELECT 1 FROM attachment_removal_suppression r
                        WHERE r.group_id_hex=q.group_id_hex AND r.message_id_hex=q.message_id_hex
                        AND r.attachment_index=q.attachment_index)"
                    ),
                    params![
                        reference.token,
                        u64_to_i64(now)?,
                        MAX_RETAINED_FILE_ATTACHMENT_BYTES as i64
                    ],
                )
                .storage()?
                == 1)
        })
    }

    /// Source validation, initial admission and explicit promotion share one
    /// transaction. Existing demand bypasses ordinary readmission, preserving
    /// backoff and terminal suppression. Ready bytes remain local-only.
    pub fn request_explicit_attachment(
        &self,
        group: &str,
        selected: &crate::AttachmentHistoryEntry,
        digest: [u8; 32],
        now: u64,
    ) -> StorageResult<AttachmentDemand> {
        let group = canonical_group_id_hex(group);
        let group = group.as_ref();
        let index = u32::try_from(selected.attachment_index)
            .map_err(|_| invalid("invalid attachment index"))?;
        self.connection.with_transaction(|| {
            let Some(group) = self.selected_attachment_hop(group, selected, index, now)? else {
                return Ok(AttachmentDemand::Unavailable);
            };
            let group = group.as_str();
            let conn = self.lock()?;
            let suppressed: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM attachment_removal_suppression
                    WHERE group_id_hex=?1 AND message_id_hex=?2 AND attachment_index=?3)",
                    params![group, selected.message_id_hex, index],
                    |row| row.get(0),
                )
                .storage()?;
            if suppressed {
                return Ok(AttachmentDemand::Suppressed);
            }
            let reference = conn
                .query_row(
                    "SELECT token FROM attachment_acquisition WHERE group_id_hex=?1
                    AND message_id_hex=?2 AND attachment_index=?3",
                    params![group, selected.message_id_hex, index],
                    |row| row.get(0),
                )
                .optional()
                .storage()?
                .map(|token| {
                    Ok::<_, StorageError>(AttachmentAssetRef {
                        store_epoch: epoch(&conn)?,
                        token,
                    })
                })
                .transpose()?;
            drop(conn);
            let demand = match reference {
                Some(reference) => AttachmentDemand::Requested(reference),
                None => self.request_attachment_acquisition(group, selected, digest, now)?,
            };
            if let AttachmentDemand::Requested(reference) = &demand {
                self.promote_attachment_demand(reference, now)?;
            }
            Ok(demand)
        })
    }

    /// Explicit retry also admits a queued automatic job while automatic work is disabled.
    /// Retrying a storage-parked job refreshes its prefix's idle expiry, so a
    /// park longer than a day still resumes from the kept checkpoint.
    pub fn explicitly_retry_attachment(
        &self,
        reference: &AttachmentAssetRef,
        now: u64,
    ) -> StorageResult<bool> {
        self.connection.with_transaction(|| {
            let conn=self.lock()?;
            if !matches_store(&conn,reference)? {return Ok(false);}
            let parked = partial::storage_parked(&conn, &reference.token)?;
            let retried = conn.execute(&format!("UPDATE attachment_acquisition AS q SET cancelled=0,state=CASE WHEN state=1 THEN 1 ELSE 0 END,due=CASE WHEN state=1 THEN due ELSE ?2 END,attempt=CASE WHEN state=1 THEN attempt ELSE NULL END,explicit_request=1,keep_from=?2,size_blocked_max=NULL,untrusted_host_blocked=CASE WHEN state=1 THEN untrusted_host_blocked ELSE 0 END,storage_blocked_headroom=NULL,storage_park_count=0,storage_readmitted=0,permission_paused=0,retry_not_before=0,preparation_deferrals=0,acquisition_attempts=CASE WHEN state=1 THEN acquisition_attempts ELSE 0 END,network_attempts=CASE WHEN state=1 THEN network_attempts ELSE 0 END,body_completed=CASE WHEN state=1 THEN body_completed ELSE 0 END
                WHERE token=?1 AND (state IN(0,1,2,4,5) OR (state=3 AND NOT {RETAINED_BODY})) AND {SOURCE_MATCH} AND {ACCEPTED} AND (expires_at IS NULL OR expires_at>?2)"),
                params![reference.token,u64_to_i64(now)?]).storage()?==1;
            if retried && parked {
                partial::refresh_partial_expiry(&conn, &reference.token, now)?;
            }
            Ok(retried)
        })
    }

    pub fn remove_attachment_reference(
        &self,
        reference: &AttachmentAssetRef,
    ) -> StorageResult<bool> {
        Ok(self
            .remove_attachment_reference_releasing(reference)?
            .is_some())
    }

    /// [`Self::remove_attachment_reference`], also returning the media files
    /// the removal released (their keys are gone), so the caller can unlink
    /// them at once instead of waiting for the sweep. `None` when nothing was
    /// removed.
    pub fn remove_attachment_reference_releasing(
        &self,
        reference: &AttachmentAssetRef,
    ) -> StorageResult<Option<Vec<media_store::FileId>>> {
        self.connection.with_transaction(|| {
            let conn=self.lock()?;
            if !matches_store(&conn,reference)? {return Ok(None);}
            let source=conn.query_row("SELECT group_id_hex,message_id_hex,attachment_index FROM attachment_acquisition WHERE token=?1",[&reference.token],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,u32>(2)?))).optional().storage()?;
            match source {
                Some((g,m,i)) => super::storage_usage::remove_slot(&conn,&g,&m,i,super::storage_usage::RemovalReason::ByYou),
                None => Ok(None),
            }
        })
    }

    /// No network permission is conveyed by a due candidate. Claim checks again.
    pub fn attachment_transfer_candidates(
        &self,
        now: u64,
        limit: usize,
        automatic: bool,
    ) -> StorageResult<Vec<AttachmentAssetRef>> {
        if limit == 0 || limit > ATTACHMENT_ACQUISITION_BATCH_LIMIT {
            return Err(invalid("invalid attachment candidate limit"));
        }
        let conn = self.lock()?;
        // Seek only due work before ordering eligible candidates by priority. The
        // explicit-only index also skips paused automatic work. Future backoff
        // and live leases must not be visited on every worker wakeup.
        let (index, explicit_filter) = if automatic {
            ("attachment_acquisition_due", "")
        } else {
            ("attachment_acquisition_priority", " AND explicit_request=1")
        };
        let sql = format!(
            "SELECT token FROM attachment_acquisition AS q INDEXED BY {index}
            WHERE due IS NOT NULL AND due<=?1 AND cancelled=0{explicit_filter} AND {}
            ORDER BY explicit_request DESC,priority_at DESC,due,token LIMIT ?2",
            super::outgoing::STAGED_UPLOAD_MATCH
        );
        due_references(&conn, &sql, now, limit)
    }

    pub fn attachment_request_is_explicit(
        &self,
        reference: &AttachmentAssetRef,
    ) -> StorageResult<bool> {
        let conn = self.lock()?;
        if !matches_store(&conn, reference)? {
            return Ok(false);
        }
        conn.query_row("SELECT COALESCE((SELECT explicit_request FROM attachment_acquisition WHERE token=?1),0)",[&reference.token],|r|r.get(0)).storage()
    }

    /// Whether an automatic attachment row is currently waiting on a delayed
    /// trusted-mirror lookup (`state = 2, untrusted_host_blocked = 1`) rather
    /// than terminally parked in `state = 4`.
    pub fn attachment_request_is_awaiting_trusted_copy(
        &self,
        reference: &AttachmentAssetRef,
    ) -> StorageResult<bool> {
        let conn = self.lock()?;
        if !matches_store(&conn, reference)? {
            return Ok(false);
        }
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM attachment_acquisition
             WHERE token=?1 AND state=2 AND untrusted_host_blocked=1 AND explicit_request=0)",
            [&reference.token],
            |r| r.get(0),
        )
        .storage()
    }

    pub fn attachment_transfer_is_active(
        &self,
        job: &AttachmentAcquisition,
        now: u64,
    ) -> StorageResult<bool> {
        let conn = self.lock()?;
        partial::valid_attempt(&conn, job, now)
    }

    /// Whether this claimed attempt still owns an active, uncompleted row in
    /// `state=1` after `publication_superseded` refused reuse (for example when
    /// `permission_paused=1`, including when a concurrent tap or retry cleared
    /// `permission_paused` right after the refusal, or when source/lease/expiry
    /// fences tripped while the row still awaits `fail_attachment_acquisition`).
    pub fn attachment_attempt_still_owned_uncompleted(
        &self,
        job: &AttachmentAcquisition,
    ) -> StorageResult<bool> {
        let conn = self.lock()?;
        if !matches_store(&conn, &job.reference)? {
            return Ok(false);
        }
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM attachment_acquisition
             WHERE token=?1 AND state=1 AND attempt=?2 AND body_completed=0)",
            params![job.reference.token, job.attempt],
            |r| r.get(0),
        )
        .storage()
    }

    fn settle_policy_blocked_attachment(
        &self,
        job: &AttachmentAcquisition,
        now: u64,
        policy: impl FnOnce(&rusqlite::Connection, bool) -> StorageResult<PolicyBlockSettlement>,
    ) -> StorageResult<AttachmentAcquisitionSettlement> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            if !matches_store(&conn, &job.reference)? {
                return Ok(AttachmentAcquisitionSettlement::LostLease);
            }
            let Some((
                explicit_request,
                automatic_history,
                permission_paused,
                untrusted_host_blocked,
                body_completed,
                attempts,
                acquisition_attempts,
                network_attempts,
                sent_at,
            )) = conn
                .query_row(
                    "SELECT explicit_request,automatic_history,permission_paused,untrusted_host_blocked,body_completed,attempts,acquisition_attempts,network_attempts,
                     (SELECT recorded_at FROM app_events e WHERE e.group_id_hex=q.group_id_hex AND e.message_id_hex=q.message_id_hex)
                     FROM attachment_acquisition q WHERE token=?1 AND state=1 AND attempt=?2",
                    params![job.reference.token, job.attempt],
                    |r| {
                        Ok((
                            r.get::<_, bool>(0)?,
                            r.get::<_, bool>(1)?,
                            r.get::<_, bool>(2)?,
                            r.get::<_, bool>(3)?,
                            r.get::<_, bool>(4)?,
                            nonnegative(r, 5)?,
                            nonnegative(r, 6)?,
                            nonnegative(r, 7)?,
                            r.get::<_, Option<i64>>(8)?
                                .and_then(|value| u64::try_from(value).ok()),
                        ))
                    },
                )
                .optional()
                .storage()?
            else {
                return Ok(AttachmentAcquisitionSettlement::LostLease);
            };
            let settlement = policy(&conn, explicit_request)?;
            let refund_delayed_lookup =
                settlement.refund_delayed_mirror_lookup && untrusted_host_blocked && !body_completed;
            let refund_permission_pause = !refund_delayed_lookup
                && !explicit_request
                && settlement.automatic_requeue_allowed
                && permission_paused
                && !body_completed
                && automatic_history
                && network_attempts < 64
                && acquisition_attempts.saturating_sub(1) < 4;
            let effective_acquisitions = if refund_delayed_lookup {
                acquisition_attempts.saturating_sub(u64::from(automatic_history))
            } else if refund_permission_pause {
                acquisition_attempts.saturating_sub(1)
            } else {
                acquisition_attempts
            };
            let effective_attempts = if refund_delayed_lookup {
                attempts.saturating_sub(1)
            } else {
                attempts
            };
            let budget_remains =
                !automatic_history || (effective_acquisitions < 4 && network_attempts < 64);
            let requeue = !body_completed
                && budget_remains
                && if explicit_request {
                    settlement.explicit_requeue_allowed
                } else {
                    settlement.automatic_requeue_allowed
                };
            // `sent_at` is the sender's clock, which may also be ahead. If the
            // event row was already pruned while the download was in flight,
            // fall through to normal settlement instead of failing the write.
            let age = sent_at.map(|at| now.abs_diff(at));
            let await_copy = settlement.await_trusted_copy
                && !body_completed
                && !(automatic_history && network_attempts >= 64)
                && age.is_some_and(|age| age < TRUSTED_COPY_WINDOW_SECONDS);
            let outcome = if await_copy {
                // Finding no copy yet spends no acquisition and is no failure, so
                // a later failure still gets the first backoff. If permission
                // was revoked while the lookup was in flight, park in state 5
                // with `permission_paused=1` instead of arming a live wake.
                let delay = age
                    .unwrap_or(0)
                    .clamp(TRUSTED_COPY_MIN_DELAY_SECONDS, TRUSTED_COPY_MAX_DELAY_SECONDS);
                let next_due = u64_to_i64(now.saturating_add(delay))?;
                if permission_paused {
                    // Leave `retry_not_before` untouched (matching
                    // `park_attachment_permission`) so an explicit tap or
                    // policy switch does not wait behind the automatic mirror
                    // delay.
                    conn.execute(
                        "UPDATE attachment_acquisition SET
                        acquisition_attempts=max(0,acquisition_attempts-automatic_history),
                        attempts=max(0,attempts-1),
                        state=5,
                        due=NULL,
                        attempt=NULL,
                        permission_paused=1,
                        untrusted_host_blocked=1,
                        size_blocked_max=NULL
                        WHERE token=?1 AND state=1 AND attempt=?2",
                        params![job.reference.token, job.attempt],
                    )
                    .storage()?;
                    AttachmentAcquisitionSettlement::PermissionPaused
                } else {
                    conn.execute(
                        "UPDATE attachment_acquisition SET
                        acquisition_attempts=max(0,acquisition_attempts-automatic_history),
                        attempts=max(0,attempts-1),
                        state=2,
                        due=max(?3,retry_not_before),
                        attempt=NULL,
                        permission_paused=0,
                        untrusted_host_blocked=1,
                        size_blocked_max=NULL
                        WHERE token=?1 AND state=1 AND attempt=?2",
                        params![job.reference.token, job.attempt, next_due],
                    )
                    .storage()?;
                    AttachmentAcquisitionSettlement::RetryScheduled
                }
            } else if requeue {
                conn.execute(
                    "UPDATE attachment_acquisition SET
                    acquisition_attempts=?3,
                    attempts=?4,
                    state=0,
                    due=max(?5,retry_not_before),
                    attempt=NULL,
                    permission_paused=0,
                    untrusted_host_blocked=0,
                    size_blocked_max=NULL
                    WHERE token=?1 AND state=1 AND attempt=?2",
                    params![
                        job.reference.token,
                        job.attempt,
                        u64_to_i64(effective_acquisitions)?,
                        u64_to_i64(effective_attempts)?,
                        u64_to_i64(now)?,
                    ],
                )
                .storage()?;
                AttachmentAcquisitionSettlement::Requeued
            } else {
                // Refund a delayed mirror lookup even when the waiting window
                // closes, while leaving ordinary (non-delayed) claims charged.
                conn.execute(
                    "UPDATE attachment_acquisition SET
                    acquisition_attempts=?3,
                    attempts=?4,
                    state=4,
                    due=NULL,
                    attempt=NULL,
                    permission_paused=0,
                    untrusted_host_blocked=?5,
                    size_blocked_max=?6
                    WHERE token=?1 AND state=1 AND attempt=?2",
                    params![
                        job.reference.token,
                        job.attempt,
                        u64_to_i64(effective_acquisitions)?,
                        u64_to_i64(effective_attempts)?,
                        settlement.park_untrusted_host_blocked,
                        settlement.park_size_blocked_max,
                    ],
                )
                .storage()?;
                if settlement.park_size_blocked_max.is_some()
                    || settlement.park_untrusted_host_blocked
                {
                    AttachmentAcquisitionSettlement::Blocked
                } else {
                    AttachmentAcquisitionSettlement::TerminalFailure
                }
            };
            Ok(outcome)
        })
    }

    /// Settle a live acquisition attempt that exceeded its transfer size bound
    /// `max` (clamped at [`MAX_RETAINED_FILE_ATTACHMENT_BYTES`]).
    ///
    /// Requeues at `max(now, retry_not_before)` when `body_completed = 0` and
    /// retry budget remains (after refunding a policy-paused
    /// `permission_paused = 1` claim on an automatic mid-flight cap raise) and
    /// either the row was promoted to an explicit request mid-flight (with
    /// `max < MAX_RETAINED_FILE_ATTACHMENT_BYTES`) or an automatic row already
    /// has a persisted `transfer_limit` raised above `max`; otherwise parks the
    /// row in state 4 (`due = NULL`).
    pub fn block_attachment_size_policy(
        &self,
        job: &AttachmentAcquisition,
        max: u64,
        now: u64,
    ) -> StorageResult<AttachmentAcquisitionSettlement> {
        let recorded_max = max.min(MAX_RETAINED_FILE_ATTACHMENT_BYTES);
        self.settle_policy_blocked_attachment(job, now, |conn, explicit_request| {
            let current_transfer_limit: Option<i64> = conn
                .query_row(
                    "SELECT transfer_limit FROM attachment_download_policy WHERE id=1",
                    [],
                    |r| r.get(0),
                )
                .optional()
                .storage()?;
            let automatic_cap_raised = current_transfer_limit
                .is_some_and(|limit| u64::try_from(limit).is_ok_and(|limit| recorded_max < limit));
            let below_hard_ceiling = recorded_max < MAX_RETAINED_FILE_ATTACHMENT_BYTES;
            // An explicit-promoted row hitting a sub-ceiling automatic cap
            // only lands here when its budget is spent or body is completed;
            // leave size_blocked_max NULL so projection stays RetryExhausted
            // or CompletedUnretained rather than hard-ceiling Failed.
            let park_size_blocked_max = if explicit_request && below_hard_ceiling {
                None
            } else {
                Some(u64_to_i64(recorded_max)?)
            };
            Ok(PolicyBlockSettlement {
                automatic_requeue_allowed: automatic_cap_raised,
                explicit_requeue_allowed: below_hard_ceiling,
                park_size_blocked_max,
                park_untrusted_host_blocked: false,
                await_trusted_copy: false,
                refund_delayed_mirror_lookup: false,
            })
        })
    }

    /// Settle a live acquisition attempt whose blob was not found on any
    /// trusted deployment endpoint while untrusted group/sender locators exist.
    ///
    /// Requeues at `max(now, retry_not_before)` when `body_completed = 0` and
    /// retry budget remains (after refunding a policy-paused
    /// `permission_paused = 1` claim on an automatic mid-flight switch to
    /// `AllowSenderLocators`) and either the row was promoted to an explicit
    /// request mid-flight or the persisted host policy already allows sender
    /// locators. An automatic row of a new message under `TrustedServersOnly`
    /// looks again a few times (state 2, `untrusted_host_blocked = 1`), since
    /// the sender may still be copying the file to a trusted server; meanwhile
    /// it shows and can be tapped as if parked. Otherwise parks the row in
    /// state 4 (`due = NULL`, `permission_paused = 0`), marking
    /// `untrusted_host_blocked = 1` only for automatic rows under
    /// `TrustedServersOnly`. Exhausted automatic-history
    /// rows remain parked as `RetryExhausted` until deliberate explicit retry.
    pub fn block_attachment_untrusted_host(
        &self,
        job: &AttachmentAcquisition,
        now: u64,
    ) -> StorageResult<AttachmentAcquisitionSettlement> {
        self.block_attachment_untrusted_host_with_wait(job, now, true)
    }

    /// Like [`Self::block_attachment_untrusted_host`], but only enters the
    /// bounded mirror-wait loop when `allow_mirror_wait` is true (i.e. trusted
    /// servers reported missing blobs such as HTTP 404 rather than terminal
    /// integrity or protocol failures).
    pub fn block_attachment_untrusted_host_with_wait(
        &self,
        job: &AttachmentAcquisition,
        now: u64,
        allow_mirror_wait: bool,
    ) -> StorageResult<AttachmentAcquisitionSettlement> {
        self.settle_policy_blocked_attachment(job, now, |conn, explicit_request| {
            let current_host_policy: Option<i64> = conn
                .query_row(
                    "SELECT host_policy FROM automatic_fetch_policy WHERE id=1",
                    [],
                    |r| r.get(0),
                )
                .optional()
                .storage()?;
            let allow_sender_locators =
                current_host_policy == Some(crate::AutoFetchHostPolicy::AllowSenderLocators as i64);
            // Only automatic rows settled under TrustedServersOnly carry
            // untrusted_host_blocked = 1; explicit-promoted or already-allowed
            // rows only land here when budget is spent or body is completed.
            Ok(PolicyBlockSettlement {
                automatic_requeue_allowed: allow_sender_locators,
                explicit_requeue_allowed: true,
                park_size_blocked_max: None,
                park_untrusted_host_blocked: !(explicit_request || allow_sender_locators),
                await_trusted_copy: allow_mirror_wait
                    && !(explicit_request || allow_sender_locators),
                refund_delayed_mirror_lookup: allow_mirror_wait,
            })
        })
    }

    /// Park the rows still looking for a copy on a trusted server, so that
    /// [`Self::resume_untrusted_host_attachments`] re-admits them at once
    /// instead of at their next look, and clear stale delayed-mirror markers on
    /// permission-paused or storage-parked rows now that sender locators are
    /// allowed.
    pub(crate) fn park_attachments_awaiting_copy(&self) -> StorageResult<()> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE attachment_acquisition SET state=4,due=NULL
             WHERE state=2 AND untrusted_host_blocked=1 AND explicit_request=0",
            [],
        )
        .storage()?;
        conn.execute(
            "UPDATE attachment_acquisition SET untrusted_host_blocked=0
             WHERE untrusted_host_blocked=1 AND explicit_request=0
               AND (state=5 OR (state=4 AND storage_blocked_headroom IS NOT NULL))",
            [],
        )
        .storage()?;
        Ok(())
    }

    /// Re-admit automatic rows parked for `UntrustedHost` after the account
    /// switches to `AutoFetchHostPolicy::AllowSenderLocators`, skipping
    /// cancelled, explicit, completed, storage-blocked, size-blocked, and
    /// budget-exhausted automatic-history rows.
    pub fn resume_untrusted_host_attachments(&self, now: u64) -> StorageResult<usize> {
        let conn = self.lock()?;
        conn.execute(
            &format!(
                "UPDATE attachment_acquisition SET
                untrusted_host_blocked=0,state=0,due=max(?1,retry_not_before),permission_paused=0
                WHERE {RESUMABLE_UNTRUSTED_HOST}"
            ),
            [u64_to_i64(now)?],
        )
        .storage()
    }

    /// Re-admit eligible `UntrustedHost`-parked rows in a single autocommit
    /// statement only when the persisted host policy is already
    /// `AutoFetchHostPolicy::AllowSenderLocators`.
    pub fn resume_untrusted_host_attachments_if_allowed(&self, now: u64) -> StorageResult<usize> {
        let conn = self.lock()?;
        conn.execute(
            &format!(
                "UPDATE attachment_acquisition SET
                untrusted_host_blocked=0,state=0,due=max(?1,retry_not_before),permission_paused=0
                WHERE {RESUMABLE_UNTRUSTED_HOST}
                AND EXISTS(SELECT 1 FROM automatic_fetch_policy WHERE id=1 AND host_policy=?2)"
            ),
            params![
                u64_to_i64(now)?,
                crate::AutoFetchHostPolicy::AllowSenderLocators as i64,
            ],
        )
        .storage()
    }

    /// Park a live attempt whose publication disk reserve the device cannot
    /// cover. `headroom` is the free space beyond the policy reserve the next
    /// attempt needs: the check that failed plus this attempt's own staging and
    /// checkpoint bytes, which the worker's free-space frame does not see.
    ///
    /// Partial ciphertext keeps its reservation and gets a fresh idle expiry,
    /// the claim that parked is refunded to the automatic-history budget and
    /// to the claim streak that drives network-failure backoff, and a receipt
    /// recorded before a full database refused publication is withdrawn,
    /// since no body was retained. A permission-paused attempt parks under its
    /// permission owner (state 5) without a storage target or park streak.
    ///
    /// The write changes fixed-size columns of one existing row and the
    /// parked-row index, so it rarely needs a new database page. If even it
    /// fails, the error is returned and the attempt's lease recovers the job:
    /// the next attempt parks again at its first capacity check.
    pub fn block_attachment_storage(
        &self,
        job: &AttachmentAcquisition,
        headroom: u64,
        now: u64,
    ) -> StorageResult<AttachmentAcquisitionSettlement> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            if !matches_store(&conn, &job.reference)? {
                return Ok(AttachmentAcquisitionSettlement::LostLease);
            }
            let allow_sender = crate::AutoFetchHostPolicy::AllowSenderLocators as i64;
            let state: Option<u8> = conn
                .query_row(
                    "UPDATE attachment_acquisition SET
                    storage_blocked_headroom=CASE WHEN permission_paused=1 THEN NULL ELSE ?3 END,
                    state=CASE WHEN permission_paused=1 THEN 5 ELSE 4 END,due=NULL,attempt=NULL,
                    untrusted_host_blocked=CASE WHEN explicit_request=0
                        AND NOT EXISTS(SELECT 1 FROM automatic_fetch_policy WHERE id=1 AND host_policy=?4)
                        THEN untrusted_host_blocked ELSE 0 END,
                    storage_park_count=CASE WHEN permission_paused=1 THEN storage_park_count
                        ELSE min(storage_park_count+1,2147483647) END,
                    attempts=max(0,attempts-1),
                    acquisition_attempts=max(0,acquisition_attempts-automatic_history),body_completed=0
                    WHERE token=?1 AND state=1 AND attempt=?2
                    RETURNING state",
                    params![
                        job.reference.token,
                        job.attempt,
                        u64_to_i64(headroom)?,
                        allow_sender
                    ],
                    |r| r.get(0),
                )
                .optional()
                .storage()?;
            let Some(state) = state else {
                return Ok(AttachmentAcquisitionSettlement::LostLease);
            };
            conn.execute(
                "UPDATE attachment_partial SET expires_at=?2 WHERE token=?1",
                params![
                    job.reference.token,
                    u64_to_i64(now.saturating_add(super::partial::PARTIAL_TTL_SECONDS))?
                ],
            )
            .storage()?;
            Ok(match state {
                5 => AttachmentAcquisitionSettlement::PermissionPaused,
                4 => AttachmentAcquisitionSettlement::Blocked,
                _ => return Err(invalid("invalid attachment settlement state")),
            })
        })
    }

    /// Park a due job that worker admission refused for disk space, rather
    /// than retrying it on a timer. `headroom` is the free space beyond the
    /// policy reserve the job's attempt needs, so readmission releases it
    /// once the device can fund that, and the job shows as storage-blocked
    /// meanwhile. Covers a readmitted job that lost its space to other work
    /// before it was admitted. No attempt was claimed, so attempts and
    /// budgets are untouched; the park streak grows as for any park, and a
    /// checkpoint gets a fresh idle expiry. Returns whether the job parked.
    pub fn park_attachment_admission(
        &self,
        reference: &AttachmentAssetRef,
        headroom: u64,
        now: u64,
    ) -> StorageResult<bool> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            if !matches_store(&conn, reference)? {
                return Ok(false);
            }
            let parked = conn
                .execute(
                    "UPDATE attachment_acquisition SET state=4,storage_blocked_headroom=?3,
                    due=NULL,attempt=NULL,storage_park_count=min(storage_park_count+1,2147483647)
                    WHERE token=?1 AND due<=?2 AND state IN (0,2) AND cancelled=0
                    AND permission_paused=0",
                    params![reference.token, u64_to_i64(now)?, u64_to_i64(headroom)?],
                )
                .storage()?
                == 1;
            if parked {
                conn.execute(
                    "UPDATE attachment_partial SET expires_at=?2 WHERE token=?1",
                    params![
                        reference.token,
                        u64_to_i64(now.saturating_add(super::partial::PARTIAL_TTL_SECONDS))?
                    ],
                )
                .storage()?;
            }
            Ok(parked)
        })
    }

    /// Readmit, from at most one bounded page of storage-parked jobs, those
    /// that free space can fund together, in the order the worker starts
    /// them (explicit first, then priority). Each is charged the larger of
    /// its recorded headroom and what admission needs for its checkpoint now
    /// (`need`: a pruned prefix or a raised limit can make that larger), and
    /// is readmitted while its charge fits what is left of `free`, beyond the
    /// policy reserve and a fixed margin, after the charges readmitted before
    /// it. The first job that does not fit ends the batch, so a later one
    /// cannot take the space an earlier one is waiting for. Jobs left out
    /// stay parked with their targets.
    ///
    /// What is left starts below `free` by the need of every job whose
    /// writes may not show in `free` yet: each job in flight, and each queued
    /// or retrying job that readmission released (`storage_readmitted`, kept
    /// through checkpoint progress and retries until it finishes or the user
    /// retries, cancels or resets it), the queued ones only if they can run
    /// (automatic ones while automatic acquisition is enabled). Other
    /// retrying jobs reserve nothing: the worker's admission check parks one
    /// that no longer fits. A need shrinks as its checkpoint grows, so bytes
    /// already written are not counted again.
    ///
    /// The page is filtered by what fits `free` and `admission` (worker
    /// admission at `free`) before it is limited, so rows that cannot fit at
    /// all cannot hide later ones that can. The margin keeps measurement
    /// noise from flipping a row every tick, and a job that parked more than
    /// once waits out its park streak (15 s doubling to an hour) before it is
    /// due again, so free space that oscillates around a target cannot drive
    /// a hot loop. Checkpoints get a fresh idle expiry; cancelled work,
    /// size-policy blocks and, while automatic acquisition is disabled,
    /// automatic rows stay parked. Nothing is written when no row fits.
    pub fn readmit_storage_blocked_attachments(
        &self,
        now: u64,
        disk_reserve: u64,
        free: u64,
        automatic: bool,
        admission: ReadmitAdmission,
        need: impl Fn(Option<u64>) -> u64,
    ) -> StorageResult<usize> {
        let floor = disk_reserve.saturating_add(STORAGE_READMIT_MARGIN_BYTES);
        let Some(headroom) = free.checked_sub(floor) else {
            return Ok(0);
        };
        let headroom = u64_to_i64(headroom.min(i64::MAX as u64))?;
        let checkpointed = u64_to_i64(admission.checkpointed_at_least.min(i64::MAX as u64))?;
        let params = params![
            automatic,
            headroom,
            admission.uncheckpointed,
            checkpointed,
            ATTACHMENT_ACQUISITION_BATCH_LIMIT as i64
        ];
        // The common tick is a read-only index probe for a row that fits.
        let fits: bool = self
            .lock()?
            .query_row(
                &format!("SELECT EXISTS(SELECT 1 FROM attachment_acquisition q WHERE {READMITTABLE} LIMIT ?5)"),
                params,
                |row| row.get(0),
            )
            .storage()?;
        if !fits {
            return Ok(0);
        }
        let recorded = |received: Option<i64>| received.and_then(|r| u64::try_from(r).ok());
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let pending: u64 = conn
                .prepare(
                    "SELECT (SELECT p.received FROM attachment_partial p WHERE p.token=q.token)
                    FROM attachment_acquisition q WHERE cancelled=0 AND (state=1
                        OR (state IN (0,2) AND storage_readmitted=1
                            AND (explicit_request=1 OR ?1)))",
                )
                .storage()?
                .query_map([automatic], |row| row.get::<_, Option<i64>>(0))
                .storage()?
                .map(|received| received.map(|received| need(recorded(received))))
                .try_fold(0u64, |sum, charge| charge.map(|charge| sum.saturating_add(charge)))
                .storage()?;
            let page: Vec<(Vec<u8>, i64, Option<i64>)> = conn
                .prepare(&format!(
                    "SELECT token,storage_blocked_headroom,
                        (SELECT p.received FROM attachment_partial p WHERE p.token=q.token)
                    FROM attachment_acquisition q WHERE {READMITTABLE}
                    ORDER BY explicit_request DESC,priority_at DESC,token LIMIT ?5"
                ))
                .storage()?
                .query_map(params, |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                .storage()?
                .collect::<Result<_, _>>()
                .storage()?;
            // Free space left beyond the floor for the next job.
            let mut available = free.saturating_sub(floor).saturating_sub(pending);
            let mut readmitted = 0;
            let allow_sender = crate::AutoFetchHostPolicy::AllowSenderLocators as i64;
            for (token, target, received) in page {
                let charge = u64::try_from(target)
                    .unwrap_or(u64::MAX)
                    .max(need(recorded(received)));
                if charge > available {
                    break;
                }
                available -= charge;
                conn.execute(
                    "UPDATE attachment_acquisition
                     SET state=CASE WHEN untrusted_host_blocked!=0
                                    AND NOT EXISTS(SELECT 1 FROM automatic_fetch_policy WHERE id=1 AND host_policy=?3)
                               THEN 2 ELSE 0 END,
                         untrusted_host_blocked=CASE WHEN EXISTS(SELECT 1 FROM automatic_fetch_policy WHERE id=1 AND host_policy=?3)
                               THEN 0 ELSE untrusted_host_blocked END,
                         storage_blocked_headroom=NULL,
                         storage_readmitted=1,
                         due=?2+CASE WHEN storage_park_count<=1 THEN 0 ELSE min(15*(1<<min(storage_park_count-2,8)),3600) END
                     WHERE token=?1",
                    params![token, u64_to_i64(now)?, allow_sender],
                )
                .storage()?;
                conn.execute(
                    "UPDATE attachment_partial SET expires_at=?2 WHERE token=?1",
                    params![
                        token,
                        u64_to_i64(now.saturating_add(super::partial::PARTIAL_TTL_SECONDS))?
                    ],
                )
                .storage()?;
                readmitted += 1;
            }
            Ok(readmitted)
        })
    }

    /// Called at most four times/second for bytes; phase changes bypass coalescing.
    /// Restart explicitly advances the generation so hosts never merge old counters.
    pub fn update_attachment_progress(
        &self,
        job: &AttachmentAcquisition,
        now: u64,
        phase: u8,
        received: u64,
        total: Option<u64>,
        restart: bool,
    ) -> StorageResult<bool> {
        if phase > 4
            || received > MAX_RETAINED_FILE_ATTACHMENT_BYTES
            || total.is_some_and(|t| t < received || t > MAX_RETAINED_FILE_ATTACHMENT_BYTES)
        {
            return Err(invalid("invalid attachment progress"));
        }
        self.connection.with_transaction(|| {
            let conn=self.lock()?;
            if !partial::valid_attempt(&conn,job,now)? {return Ok(false);}
            Ok(conn.execute("UPDATE attachment_acquisition SET progress_epoch=progress_epoch+CASE WHEN ?2 AND progress_phase<>0 THEN 1 ELSE 0 END,progress_received=?3,progress_total=?4,progress_phase=?5
                WHERE token=?1 AND (?2 OR progress_received<=?3)",params![job.reference.token,restart,u64_to_i64(received)?,total.map(u64_to_i64).transpose()?,phase]).storage()?==1)
        })
    }

    /// Source-bound metadata; missing/hidden/expired sources return None. A batch
    /// consumer must still revalidate each local-byte read.
    pub fn attachment_transfer_status(
        &self,
        group: &str,
        message: &str,
        source: &str,
        index: u32,
        now: u64,
        automatic: bool,
    ) -> StorageResult<Option<AttachmentTransferStatus>> {
        self.connection.with_deferred_read(|conn| {
            transfer_status(
                conn,
                &epoch(conn)?,
                group,
                (message, source, index),
                now,
                automatic,
                &mut None,
            )
        })
    }
}

impl SqliteAppStorage {
    /// Resolve a live acquisition slot; presentation-only emoji metadata is unnecessary here.
    pub fn attachment_control_entry(
        &self,
        group: &str,
        message: &str,
        source: &str,
        index: u32,
        now: u64,
    ) -> StorageResult<Option<crate::AttachmentHistoryEntry>> {
        let conn = self.lock()?;
        let group = crate::app::reinit_lineage::message_hop_or_group_hex_tx(&conn, group, message)?;
        conn.query_row("SELECT h.source_epoch,h.sender,h.timeline_at,h.received_at,h.slot_json FROM attachment_history h
            JOIN app_events a USING(group_id_hex,message_id_hex) JOIN account_groups g USING(group_id_hex)
            WHERE h.group_id_hex=?1 AND h.message_id_hex=?2 AND h.source_message_id_hex=?3 AND h.attachment_index=?4
            AND h.visible=1 AND g.pending_confirmation=0 AND length(CAST(h.slot_json AS BLOB))<=16384
            AND (a.retention_expires_at IS NULL OR a.retention_expires_at>?5)",params![group.as_str(),message,source,index,u64_to_i64(now)?],|r| {
                let slot:String=r.get(4)?;
                Ok(crate::AttachmentHistoryEntry { reaction_artwork: false, emoji_tags: Vec::new(),message_id_hex:message.into(),source_message_id_hex:source.into(),attachment_index:index as usize,
                    source_epoch:r.get::<_,Option<i64>>(0)?.map(|v|v as u64),sender:r.get(1)?,timeline_at:nonnegative(r,2)?,received_at:nonnegative(r,3)?,
                    slot:serde_json::from_str(&slot).unwrap_or(serde_json::Value::Null)})
            }).optional().storage()
    }

    pub fn update_attachment_phase(
        &self,
        job: &AttachmentAcquisition,
        now: u64,
        phase: u8,
    ) -> StorageResult<bool> {
        if !(2..=4).contains(&phase) {
            return Err(invalid("invalid attachment phase"));
        }
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            if !partial::valid_attempt(&conn, job, now)? {
                return Ok(false);
            }
            conn.execute(
                "UPDATE attachment_acquisition SET progress_phase=?2 WHERE token=?1",
                params![job.reference.token, phase],
            )
            .storage()?;
            Ok(true)
        })
    }
}

fn transfer_status(
    conn: &rusqlite::Connection,
    identity: &[u8],
    group: &str,
    target: (&str, &str, u32),
    now: u64,
    automatic: bool,
    next_expiry: &mut Option<u64>,
) -> StorageResult<Option<AttachmentTransferStatus>> {
    Ok(transfer_status_with_sender(conn, identity, group, target, now, automatic, next_expiry)?.0)
}

fn transfer_status_with_sender(
    conn: &rusqlite::Connection,
    identity: &[u8],
    group: &str,
    target: (&str, &str, u32),
    now: u64,
    automatic: bool,
    next_expiry: &mut Option<u64>,
) -> StorageResult<(Option<AttachmentTransferStatus>, Option<String>)> {
    let (message, source, index) = target;
    let group = crate::app::reinit_lineage::message_hop_or_group_hex_tx(conn, group, message)?;
    let group = group.as_str();
    let source_row: Option<(Option<i64>,String,String)> = conn.query_row("SELECT a.retention_expires_at,CASE WHEN length(CAST(h.slot_json AS BLOB))<=16384 THEN h.slot_json ELSE '[]' END,h.sender
        FROM attachment_history h JOIN app_events a USING(group_id_hex,message_id_hex)
        WHERE h.group_id_hex=?1 AND h.message_id_hex=?2 AND h.source_message_id_hex=?3 AND h.attachment_index=?4 AND h.visible=1
        AND (a.retention_expires_at IS NULL OR a.retention_expires_at>?5)",params![group,message,source,index,u64_to_i64(now)?],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().storage()?;
    let Some((expiry, slot, sender)) = source_row else {
        return Ok((None, None));
    };
    if let Some(expiry) = expiry {
        let expiry = expiry as u64;
        *next_expiry = Some(next_expiry.map_or(expiry, |old| old.min(expiry)));
    }

    let removed:Option<i64>=conn.query_row("SELECT reason FROM attachment_removal_suppression WHERE group_id_hex=?1 AND message_id_hex=?2 AND attachment_index=?3",params![group,message,index],|r|r.get(0)).optional().storage()?;
    let status=conn.query_row(&format!("SELECT token,state,cancelled,explicit_request,size_blocked_max,progress_epoch,progress_received,progress_total,progress_phase,due,body_completed,network_attempts,{RETAINED_BODY},acquisition_attempts,automatic_history,permission_paused,storage_blocked_headroom,untrusted_host_blocked
                FROM attachment_acquisition q WHERE group_id_hex=?1 AND message_id_hex=?2 AND source_message_id_hex=?3 AND attachment_index=?4 AND {SOURCE_MATCH}"),params![group,message,source,index],|r| {
                let stored_state = r.get::<_,u8>(1)?;
                let cancelled = r.get::<_,bool>(2)?;
                let explicit = r.get::<_,bool>(3)?;
                let size_blocked_max = r.get::<_,Option<i64>>(4)?;
                let automatic_size_blocked = stored_state == 4
                    && !explicit
                    && size_blocked_max.is_some_and(|max| {
                        u64::try_from(max)
                            .is_ok_and(|max| max < MAX_RETAINED_FILE_ATTACHMENT_BYTES)
                    });
                let hard_size_blocked =
                    stored_state == 4 && size_blocked_max.is_some() && !automatic_size_blocked;
                let storage_blocked = r.get::<_,Option<i64>>(16)?.is_some();
                let untrusted_host_blocked = r.get::<_,bool>(17)?;
                let phase = r.get::<_,u8>(8)?;
                let state = match stored_state {
                    3 if !r.get::<_,bool>(12)? => AttachmentTransferState::PreviouslyAcquiredUnavailable,
                    3 => AttachmentTransferState::Ready,
                    _ if cancelled => AttachmentTransferState::Cancelled,
                    4 if storage_blocked => AttachmentTransferState::StorageBlocked,
                    _ if r.get::<_,bool>(14)? && r.get::<_,bool>(10)? && stored_state!=1 => AttachmentTransferState::CompletedUnretained,
                    4 if hard_size_blocked => AttachmentTransferState::Failed,
                    _ if r.get::<_,bool>(14)? && (nonnegative(r,11)? >= 64 || nonnegative(r,13)? >= 4) && stored_state!=1 => AttachmentTransferState::RetryExhausted,
                    4 if automatic_size_blocked => AttachmentTransferState::PolicyBlocked,
                    4 if !explicit && untrusted_host_blocked => AttachmentTransferState::PolicyBlocked,
                    _ if r.get::<_,bool>(15)? && !r.get::<_,bool>(10)? => AttachmentTransferState::Paused,
                    4 => AttachmentTransferState::Failed,
                    _ if !automatic && !explicit => AttachmentTransferState::Paused,
                    2 if !explicit && untrusted_host_blocked => AttachmentTransferState::PolicyBlocked,
                    0 => AttachmentTransferState::Queued,
                    1 => match phase {
                        2 => AttachmentTransferState::VerifyingCiphertext,
                        3 => AttachmentTransferState::Decrypting,
                        4 => AttachmentTransferState::VerifyingPlaintext,
                        _ => AttachmentTransferState::Downloading,
                    },
                    2 => AttachmentTransferState::RetryScheduled,
                    5 => AttachmentTransferState::Paused,
                    _ => AttachmentTransferState::Failed,
                };
                let policy_block_reason = if state == AttachmentTransferState::PolicyBlocked {
                    Some(if automatic_size_blocked {
                        crate::PolicyBlockReason::SizeLimit
                    } else {
                        crate::PolicyBlockReason::UntrustedHost
                    })
                } else {
                    None
                };
                Ok((
                    r.get::<_,Vec<u8>>(0)?, state, policy_block_reason, nonnegative(r,5)?, nonnegative(r,6)?,
                    r.get::<_,Option<i64>>(7)?.map(|v|v as u64),
                    r.get::<_,Option<i64>>(9)?.map(|v|v as u64),explicit,
                ))
            }).optional().storage()?;
    let status_out = match status {
        Some((token, state, policy_block_reason, attempt, received, total, retry_at, explicit)) => {
            AttachmentTransferStatus {
                reference: Some(AttachmentAssetRef {
                    store_epoch: identity.to_vec(),
                    token,
                }),
                automatic_media_type: (!explicit).then(|| slot_media_type(&slot)),
                state,
                policy_block_reason,
                attempt,
                received,
                total,
                retry_at: if state == AttachmentTransferState::RetryScheduled {
                    retry_at
                } else {
                    None
                },
            }
        }
        None => AttachmentTransferStatus {
            reference: None,
            automatic_media_type: Some(slot_media_type(&slot)),
            state: match removed {
                Some(reason) if reason == super::storage_usage::RemovalReason::BySetting as i64 => {
                    AttachmentTransferState::CleanedBySetting
                }
                Some(_) => AttachmentTransferState::Removed,
                None => AttachmentTransferState::NotRequested,
            },
            policy_block_reason: None,
            attempt: 0,
            received: 0,
            total: None,
            retry_at: None,
        },
    };
    Ok((Some(status_out), Some(sender)))
}

/// Read only the MIME field needed for policy; the acquisition parser remains
/// authoritative for source validity and cryptographic descriptors.
pub(super) fn slot_media_type(slot: &str) -> String {
    serde_json::from_str::<Vec<String>>(slot)
        .ok()
        .and_then(|fields| {
            fields
                .into_iter()
                .find_map(|field| field.strip_prefix("m ").map(str::to_owned))
        })
        .unwrap_or_default()
}
