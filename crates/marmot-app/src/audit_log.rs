//! Forensic audit-log feature: settings, the host-supplied source metadata,
//! per-account-device JSONL recorders, file enumeration, and audit-log path
//! validation.
//!
//! The audit log is an opt-in, privacy-safe forensic measure recorded per
//! account-device at `<account_dir>/audit-<engine_id>-v5.jsonl`. This module owns
//! the audit DTOs, the stable domain-separated hash identity derivation, the
//! audit files, and the `MarmotApp` methods that drive recording, enumeration
//! and validation. Recorded v5 rows leave the device only through the runtime's
//! OTLP delivery (`runtime/audit_tracker.rs`); older local files stay listable
//! and deletable until retention expires them.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use cgka_traits::MemberId;
use marmot_account::AccountSummary;
use rand::Rng as _;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::MarmotApp;
use crate::conversions::{audit_log_settings_from_storage, audit_log_settings_to_storage};
use crate::error::AppError;

mod legacy_cleanup;
pub(crate) use legacy_cleanup::cleanup_legacy_audit_logs;
mod retention;
pub use retention::{
    AUDIT_LOG_DEFAULT_MAX_BYTES_PER_ACCOUNT, AUDIT_LOG_MAX_AGE_DAYS,
    AUDIT_LOG_MIN_MAX_BYTES_PER_ACCOUNT, AuditLogRetention,
};
pub(crate) use retention::{AuditRetentionWorker, cleanup_expired_audit_logs};

pub(crate) type AuditRecorderSlot =
    std::sync::Arc<std::sync::Mutex<Option<marmot_forensics::WeakRecorder>>>;

#[derive(Debug, Default)]
struct AuditConsentState {
    /// Monotonic counter incremented on every opt-out (`enabled: false`). Never
    /// decrements, so a disable followed by a re-enable during reconnect still
    /// invalidates any reconnect buffer captured before the opt-out.
    opt_out_generation: u64,
    /// Monotonic sequence bumped whenever a write starts or finishes so a stale
    /// `audit_log_settings()` read that overlapped a write cannot overwrite the
    /// cached switch.
    write_seq: u64,
    /// Number of `set_audit_log_settings` calls currently in flight.
    in_flight_writes: usize,
    /// Last authoritative persisted switch observed in this process.
    enabled: bool,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct AuditConsentReadToken {
    write_seq: u64,
    clean: bool,
}

pub(crate) struct AuditConsentWriteGuard<'a> {
    tracker: &'a AuditConsentTracker,
    committed: bool,
}

impl AuditConsentWriteGuard<'_> {
    pub(crate) fn commit(mut self, enabled: bool) {
        let mut state = self
            .tracker
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.in_flight_writes = state.in_flight_writes.saturating_sub(1);
        state.write_seq = state.write_seq.wrapping_add(1);
        state.enabled = enabled;
        self.committed = true;
    }
}

impl Drop for AuditConsentWriteGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let mut state = self
                .tracker
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.in_flight_writes = state.in_flight_writes.saturating_sub(1);
            state.write_seq = state.write_seq.wrapping_add(1);
        }
    }
}

/// Process-local consent tracker pairing persisted `audit_log_settings` writes
/// with a monotonic `opt_out_generation`.
///
/// Serializes settings writes without holding its state mutex across SQLite
/// I/O, prevents stale reads from overwriting a newer opt-out, and lets
/// [`crate::media::audit::MediaAuditSink`] invalidate buffered reconnect rows
/// across an off-then-on toggle.
#[derive(Debug, Default)]
pub(crate) struct AuditConsentTracker {
    write_serialize: std::sync::Mutex<()>,
    state: std::sync::Mutex<AuditConsentState>,
}

impl AuditConsentTracker {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Standalone tracker for direct `SharedRecorder` wrappers without a
    /// [`MarmotApp`]-scoped reconnect lifecycle.
    pub(crate) fn enabled_standalone() -> Self {
        Self {
            write_serialize: std::sync::Mutex::new(()),
            state: std::sync::Mutex::new(AuditConsentState {
                opt_out_generation: 0,
                write_seq: 0,
                in_flight_writes: 0,
                enabled: true,
            }),
        }
    }

    pub(crate) fn snapshot(&self) -> (u64, bool) {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (state.opt_out_generation, state.enabled)
    }

    pub(crate) fn is_valid_for_generation(&self, generation: u64) -> bool {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.enabled && state.opt_out_generation == generation
    }

    pub(crate) fn begin_read(&self) -> AuditConsentReadToken {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        AuditConsentReadToken {
            write_seq: state.write_seq,
            clean: state.in_flight_writes == 0,
        }
    }

    pub(crate) fn finish_read(&self, token: AuditConsentReadToken, enabled: bool) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if token.clean && state.in_flight_writes == 0 && state.write_seq == token.write_seq {
            if state.enabled && !enabled {
                state.opt_out_generation = state.opt_out_generation.wrapping_add(1);
            }
            state.enabled = enabled;
        }
    }

    pub(crate) fn lock_write(&self) -> std::sync::MutexGuard<'_, ()> {
        self.write_serialize
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn begin_write(&self, enabled: bool) -> AuditConsentWriteGuard<'_> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.write_seq = state.write_seq.wrapping_add(1);
        state.in_flight_writes = state.in_flight_writes.saturating_add(1);
        if !enabled {
            state.opt_out_generation = state.opt_out_generation.wrapping_add(1);
            state.enabled = false;
        }
        AuditConsentWriteGuard {
            tracker: self,
            committed: false,
        }
    }
}

const AUDIT_DEVICE_ID_FILE: &str = "audit-device-id";
/// Always-on, append-only per-account key-reveal audit log (mdk#543).
/// The name matches the `audit-*.jsonl` glob so it is enumerable via
/// [`MarmotApp::audit_log_files`].
const KEY_REVEAL_AUDIT_FILE: &str = "audit-key-reveal.jsonl";
pub(crate) const AUDIT_ID_BYTES: usize = 16;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditLogFile {
    pub account_ref: String,
    pub path: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub modified_at_ms: Option<u64>,
}

/// Host-supplied provenance recorded in each new recorder's `source_context`
/// row. Not persisted: hosts set it at startup, before account sessions open.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditLogSource {
    /// System model identifier (for example `iPhone17,3`); never a
    /// user-assigned device name, hostname, or serial number.
    pub hardware_model: Option<String>,
    pub platform: Option<String>,
    pub app_version: Option<String>,
}

impl AuditLogSource {
    /// Trim every field; a blank field becomes `None`.
    pub(crate) fn normalize(self) -> Self {
        Self {
            hardware_model: marmot_observability::trim_optional(self.hardware_model),
            platform: marmot_observability::trim_optional(self.platform),
            app_version: marmot_observability::trim_optional(self.app_version),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditLogTrackerUpdateResult {
    /// Whether audit logging is enabled.
    pub enabled: bool,
    /// v5 OTLP delivery, present when a dedicated sender is configured.
    pub v5: Option<AuditOtlpTrackerResult>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditOtlpTrackerResult {
    pub accepted_batches: u64,
    pub pending_accounts: u64,
    pub blocked_accounts: u64,
    pub idle_accounts: u64,
    pub skipped_reason: Option<String>,
}

/// Why the most recent v5 delivery attempt for an account failed.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditDeliveryFailureKind {
    /// The local delivery cursor outgrew its size limit.
    StateOverLimit,
    /// The process ran out of file descriptors.
    TooManyOpenFiles,
    /// Another local file-system failure.
    LocalIo,
    /// A local source journal is blocked, for example by a truncated file.
    LocalBlocked,
    /// The receiver refused the configuration (`401`, `403`, `404`), returned
    /// another unexpected status or an invalid success response, or the
    /// sender refused the batch before dialing. Automatic delivery pauses
    /// until the host changes the configuration or retries manually.
    ReceiverBlocked,
    /// The receiver rejected a batch's content (`400`, `413`, `422`).
    /// Delivery continues past it, so these rows are lost to the receiver.
    ReceiverRejected,
    /// The receiver was throttled, unavailable, or possibly stored part of
    /// the batch (`409`, `429`, `5xx`); the same range is retried.
    ReceiverRetryable,
    /// No usable response: connection failure, timeout, or a lost reply.
    NoResponse,
    /// Any other runtime failure.
    Internal,
}

impl AuditDeliveryFailureKind {
    /// Privacy-safe category for logs.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StateOverLimit => "state_over_limit",
            Self::TooManyOpenFiles => "too_many_open_files",
            Self::LocalIo => "local_io",
            Self::LocalBlocked => "local_blocked",
            Self::ReceiverBlocked => "receiver_blocked",
            Self::ReceiverRejected => "receiver_rejected",
            Self::ReceiverRetryable => "receiver_retryable",
            Self::NoResponse => "no_response",
            Self::Internal => "internal",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditDeliveryFailure {
    pub kind: AuditDeliveryFailureKind,
    /// The receiver's HTTP status, when it answered.
    pub http_status: Option<u16>,
    pub at_ms: u64,
}

/// Undelivered local v5 audit data, as of `observed_at_ms`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditDeliveryBacklog {
    pub undelivered_bytes: u64,
    pub undelivered_segments: u64,
    /// Recorded delivery gaps (data the receiver will never get).
    pub gaps: u64,
    /// Recorder wall time of the oldest undelivered record, when readable.
    pub oldest_undelivered_at_ms: Option<u64>,
    /// When delivery last measured this backlog. It is not refreshed while
    /// local delivery cannot open its state or automatic delivery is paused.
    pub observed_at_ms: u64,
}

/// Per-account v5 OTLP audit delivery status, persisted across restarts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditDeliveryStatus {
    pub account_ref: String,
    /// Whether the host has configured a v5 audit OTLP destination.
    pub destination_configured: bool,
    /// Last delivery attempt that delivered a batch or found nothing left to deliver.
    pub last_success_at_ms: Option<u64>,
    pub last_failure: Option<AuditDeliveryFailure>,
    /// Failed delivery attempts since the last success.
    pub consecutive_failures: u64,
    /// Batches the receiver rejected, in total.
    pub rejected_batches: u64,
    /// Automatic delivery is paused for the configured destination after a
    /// [`AuditDeliveryFailureKind::ReceiverBlocked`] failure. A changed
    /// configuration or a manual tracker update lifts it.
    pub paused: bool,
    pub backlog: Option<AuditDeliveryBacklog>,
}

fn audit_v5_producer() -> marmot_forensics::v5::Producer {
    use marmot_forensics::v5::{BuildProfile, Platform, Producer, Revision};
    let platform = if cfg!(target_os = "ios") {
        Platform::Ios
    } else if cfg!(target_os = "macos") {
        Platform::Macos
    } else if cfg!(target_os = "android") {
        Platform::Android
    } else if cfg!(target_os = "linux") {
        Platform::Linux
    } else if cfg!(target_os = "windows") {
        Platform::Windows
    } else if cfg!(target_arch = "wasm32") {
        Platform::Wasm
    } else {
        Platform::Other
    };
    Producer {
        // Distribution builds may supply their exact source revision. Without
        // one, record unknown rather than inventing a SHA-shaped value.
        mdk_revision: option_env!("MDK_GIT_REVISION")
            .and_then(|revision| Revision::try_from(revision.to_owned()).ok()),
        build_profile: if cfg!(debug_assertions) {
            BuildProfile::Debug
        } else {
            BuildProfile::Release
        },
        platform,
        host_build: None,
    }
}

/// Outcome of deleting a single audit log file.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditLogDeleteOutcome {
    /// `true` when a live recorder owned the file and was rotated, so a fresh
    /// file is already being recorded; `false` when the file was simply removed
    /// because no live recorder was writing it (account session closed, or
    /// audit logging off).
    pub still_recording: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct AuditLogSettings {
    pub enabled: bool,
}

/// One always-on key-reveal audit record (mdk#543). Privacy-safe: it
/// carries only a deterministic account hash, never key material, the nsec, the
/// raw pubkey, or the npub.
///
/// `caller_context` identifies the surface that initiated the reveal (issue
/// #543 requires timestamp + caller context for each reveal). It is a static,
/// privacy-safe module/surface label (e.g. `marmot_uniffi::Marmot::reveal_nsec`)
/// supplied by the caller — never a user identifier, account id, or key
/// material.
#[derive(Serialize)]
struct KeyRevealAuditEntry<'a> {
    schema_version: &'a str,
    wall_time_ms: u64,
    account_ref: String,
    action: &'a str,
    format: &'a str,
    caller_context: &'a str,
}

pub(crate) fn audit_account_ref_hex(account_id: &MemberId) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"marmot-audit-account-ref/v1");
    hasher.update(account_id.as_slice());
    let digest = hasher.finalize();
    hex::encode(&digest[..AUDIT_ID_BYTES])
}

fn audit_engine_id_hex(account_id: &MemberId, device_id_hex: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"marmot-audit-engine-id/v2");
    hasher.update(account_id.as_slice());
    hasher.update(device_id_hex.as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..AUDIT_ID_BYTES])
}

fn parse_audit_device_id_hex(value: &str) -> Result<String, AppError> {
    let value = value.trim();
    let bytes = hex::decode(value).map_err(|_| {
        AppError::InvalidAuditLogFile("audit device id must be hex encoded".to_owned())
    })?;
    if bytes.len() != AUDIT_ID_BYTES {
        return Err(AppError::InvalidAuditLogFile(format!(
            "audit device id must be {AUDIT_ID_BYTES} bytes"
        )));
    }
    Ok(value.to_owned())
}

fn generate_audit_device_id_hex() -> String {
    let mut bytes = [0u8; AUDIT_ID_BYTES];
    UnwrapErr(SysRng).fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn audit_device_id_hex(account_dir: &Path) -> Result<String, AppError> {
    let path = account_dir.join(AUDIT_DEVICE_ID_FILE);
    match fs::read_to_string(&path) {
        Ok(value) => {
            // Remediate ids written by older builds at umask-default modes;
            // new ids below are created 0600 from the start.
            fs_private::tighten_existing_private_file(&path)?;
            return parse_audit_device_id_hex(&value);
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }

    let device_id = generate_audit_device_id_hex();
    match fs_private::create_new_private(&path) {
        Ok(mut file) => {
            file.write_all(device_id.as_bytes())?;
            file.write_all(b"\n")?;
            Ok(device_id)
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            parse_audit_device_id_hex(&fs::read_to_string(&path)?)
        }
        Err(err) => Err(err.into()),
    }
}

fn audit_log_file_name(path: &Path) -> Option<std::borrow::Cow<'_, str>> {
    let name = path.file_name()?.to_string_lossy();
    (name.starts_with("audit-") && name.ends_with(".jsonl")).then_some(name)
}

/// Milliseconds since the Unix epoch, truncated; `None` before the epoch.
pub(crate) fn system_time_ms(time: SystemTime) -> Option<u64> {
    time.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
}

impl MarmotApp {
    pub(crate) fn audit_recorder_slot(&self, label: &str) -> AuditRecorderSlot {
        let mut recorders = self
            .inner
            .audit_recorders
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        recorders.retain(|_, slot| {
            std::sync::Arc::strong_count(slot) > 1
                || slot.try_lock().map_or(true, |state| {
                    state.as_ref().is_some_and(|weak| weak.upgrade().is_some())
                })
        });
        recorders.entry(label.to_owned()).or_default().clone()
    }

    pub fn audit_log_settings(&self) -> Result<AuditLogSettings, AppError> {
        let read_token = self.inner.audit_consent.begin_read();
        let settings =
            audit_log_settings_from_storage(self.shared_storage()?.audit_log_settings()?);
        self.inner
            .audit_consent
            .finish_read(read_token, settings.enabled);
        Ok(settings)
    }

    pub fn set_audit_log_settings(
        &self,
        settings: AuditLogSettings,
    ) -> Result<AuditLogSettings, AppError> {
        // A disable, clear, or later re-enable must invalidate an old HTTP
        // result even when the persisted switch ends up enabled again.
        let _mutation = self.inner.audit_export_lifecycle.mutate_all();
        // Open shared storage before acquiring `write_serialize` so the write
        // lock never nests around `storage_lifecycle` admission.
        let storage = self.shared_storage()?;
        let _write_lock = self.inner.audit_consent.lock_write();
        let in_flight = self.inner.audit_consent.begin_write(settings.enabled);
        storage.set_audit_log_settings(&audit_log_settings_to_storage(settings.clone()))?;
        in_flight.commit(settings.enabled);
        Ok(settings)
    }

    pub(crate) fn audit_consent_tracker(&self) -> std::sync::Arc<AuditConsentTracker> {
        std::sync::Arc::clone(&self.inner.audit_consent)
    }

    pub(crate) fn audit_consent_valid_for_generation(&self, generation: u64) -> bool {
        self.inner.audit_consent.is_valid_for_generation(generation)
    }

    pub(crate) fn audit_delivery_active_path(&self, label: &str) -> Result<PathBuf, AppError> {
        let account_dir = self.account_home().try_account_dir(label)?;
        let device_id = audit_device_id_hex(&account_dir)?;
        let engine_id = audit_engine_id_hex(&self.member_id(label)?, &device_id);
        Ok(marmot_forensics::default_v5_jsonl_path(
            account_dir,
            &engine_id,
        ))
    }

    pub(crate) fn audit_log_source(&self) -> AuditLogSource {
        self.inner
            .audit_log_source
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Store the source metadata later recorder opens record, normalized.
    pub(crate) fn set_audit_log_source(
        &self,
        source: AuditLogSource,
    ) -> Result<AuditLogSource, AppError> {
        let source = source.normalize();
        *self
            .inner
            .audit_log_source
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = source.clone();
        Ok(source)
    }

    fn audit_source_context_for_recorder(
        &self,
        device_id_hex: &str,
        account_id: &MemberId,
    ) -> marmot_forensics::AuditSourceContext {
        let source = self.audit_log_source();
        marmot_forensics::AuditSourceContext {
            device_id: Some(device_id_hex.to_owned()),
            hardware_model: source.hardware_model,
            platform: source.platform,
            app_version: source.app_version,
            local_member_ref: Some(marmot_forensics::member_ref_hex(account_id.as_slice())),
            ..Default::default()
        }
    }

    pub fn audit_log_files(&self) -> Result<Vec<AuditLogFile>, AppError> {
        let mut files = Vec::new();
        for account in self.account_home().accounts()? {
            let account_dir = self.account_dir(&account.label);
            if !account_dir.exists() {
                continue;
            }
            for entry in fs::read_dir(account_dir)? {
                let entry = entry?;
                let path = entry.path();
                let Some(file_name) = audit_log_file_name(&path) else {
                    continue;
                };
                let metadata = entry.metadata()?;
                if !metadata.is_file() {
                    continue;
                }
                files.push(AuditLogFile {
                    account_ref: account.label.clone(),
                    path: path.to_string_lossy().into_owned(),
                    file_name: file_name.into_owned(),
                    size_bytes: metadata.len(),
                    modified_at_ms: metadata.modified().ok().and_then(system_time_ms),
                });
            }
        }
        files.sort_by(|left, right| {
            left.account_ref
                .cmp(&right.account_ref)
                .then_with(|| left.file_name.cmp(&right.file_name))
        });
        Ok(files)
    }

    /// Open the file-backed forensic recorder for `label`, or `None` if it
    /// could not be prepared.
    ///
    /// Best-effort and privacy-safe: every failure is logged and swallowed so
    /// callers can continue without audit logging, matching how the recorder is
    /// treated everywhere else. Shared by `open_account` (session construction)
    /// and the live audit-toggle path ([`build_audit_recorder`]).
    pub(crate) fn open_audit_recorder(
        &self,
        label: &str,
        account_id: &MemberId,
    ) -> Option<Box<dyn marmot_forensics::ForensicRecorder>> {
        let account_dir = self.account_dir(label);
        let device_id_hex = match audit_device_id_hex(&account_dir) {
            Ok(device_id_hex) => device_id_hex,
            Err(e) => {
                tracing::warn!(
                    target: "marmot_app",
                    method = "open_audit_recorder",
                    error_kind = e.privacy_safe_kind(),
                    "failed to prepare forensic audit identity; continuing without it"
                );
                return None;
            }
        };
        let account_ref_hex = audit_account_ref_hex(account_id);
        let engine_id_hex = audit_engine_id_hex(account_id, &device_id_hex);
        // Canonicalize the directory so the recorder stores the same path that
        // `delete_audit_log_file` derives (it canonicalizes its input). A
        // non-canonical app root — relative, or reached through a symlinked
        // prefix like macOS `/var` -> `/private/var` — would otherwise make the
        // live-recorder match fail, so a delete would remove the visible file
        // while the recorder kept appending to the orphaned inode.
        let account_dir = fs::canonicalize(&account_dir).unwrap_or(account_dir);
        // Start a distinct v5 file. Exclusive-root startup retires v1-v3 files;
        // historical v4 files stay listable and deletable until retention
        // expires them.
        let audit_path = marmot_forensics::default_v5_jsonl_path(&account_dir, &engine_id_hex);
        match marmot_forensics::JsonlRecorder::open_v5_with_account_ref(
            &audit_path,
            engine_id_hex,
            Some(account_ref_hex),
            audit_v5_producer(),
        ) {
            Ok(recorder) => {
                // Emit a source_context row identifying the producing account and
                // the host-supplied device/client metadata (`AuditLogSource`).
                // JsonlRecorder repeats the latest explicit source row in each
                // size-rotated segment; metadata remains in the validated body.
                use marmot_forensics::ForensicRecorder as _;
                let source = self.audit_source_context_for_recorder(&device_id_hex, account_id);
                recorder.record(marmot_forensics::AuditRecord::new(
                    None,
                    marmot_forensics::AuditEventKind::SourceContext { source },
                ));
                Some(Box::new(recorder))
            }
            Err(e) => {
                tracing::warn!(
                    target: "marmot_app",
                    method = "open_audit_recorder",
                    error_kind = %e.kind(),
                    "failed to open forensic audit log; continuing without it"
                );
                None
            }
        }
    }

    /// Build the recorder to install on a live session for the given audit
    /// switch value: a file-backed recorder when `enabled` (and openable), or a
    /// [`marmot_forensics::NoopRecorder`] when off or on failure.
    ///
    /// Used to apply an audit-setting change to an already-running session
    /// in place, without reopening it.
    pub(crate) fn build_audit_recorder(
        &self,
        label: &str,
        enabled: bool,
    ) -> Box<dyn marmot_forensics::ForensicRecorder> {
        if !enabled {
            return Box::new(marmot_forensics::NoopRecorder);
        }
        let account_id = match self.member_id(label) {
            Ok(account_id) => account_id,
            Err(e) => {
                tracing::warn!(
                    target: "marmot_app",
                    method = "build_audit_recorder",
                    error_kind = e.privacy_safe_kind(),
                    "failed to resolve account identity for audit logging; continuing without it"
                );
                return Box::new(marmot_forensics::NoopRecorder);
            }
        };
        self.open_audit_recorder(label, &account_id)
            .unwrap_or_else(|| Box::new(marmot_forensics::NoopRecorder))
    }

    fn validate_audit_log_path(&self, path: &str) -> Result<PathBuf, AppError> {
        let invalid = |reason: &str| AppError::InvalidAuditLogFile(reason.to_owned());
        let path = path.trim();
        if path.is_empty() {
            return Err(invalid("audit log path is empty"));
        }
        let path = Path::new(path);
        if audit_log_file_name(path).is_none() {
            return Err(invalid("audit log file must be named audit-*.jsonl"));
        }
        // Refuse a symlinked final component. `canonicalize` below resolves it
        // to its target, so without this an `audit-*.jsonl` symlink could make
        // us delete an unrelated file that merely sits under the app
        // root — e.g. the shared storage database.
        if fs::symlink_metadata(path)?.file_type().is_symlink() {
            return Err(invalid("audit log file must not be a symlink"));
        }
        let path = fs::canonicalize(path)?;
        let root = fs::canonicalize(&self.inner.root)?;
        if !path.starts_with(&root) {
            return Err(invalid("audit log file must be inside the app root"));
        }
        // The resolved target must itself be an audit log file: defense in
        // depth against a symlinked parent component redirecting us elsewhere.
        if audit_log_file_name(&path).is_none() {
            return Err(invalid(
                "resolved audit log file must be named audit-*.jsonl",
            ));
        }
        Ok(path)
    }

    /// Validate `path` as an audit log file and resolve which local account
    /// owns it.
    ///
    /// Returns the canonical path plus the owning account's `account_id_hex`
    /// (the audit file lives directly in that account's directory). The owner
    /// is `None` for a valid-but-unclaimed file, e.g. one left behind by a
    /// since-removed account.
    pub(crate) fn resolve_audit_log_path(
        &self,
        path: &str,
    ) -> Result<(PathBuf, Option<String>), AppError> {
        let path = self.validate_audit_log_path(path)?;
        let mut owner_account_id_hex = None;
        for account in self.account_home().accounts()? {
            let Ok(dir) = fs::canonicalize(self.account_dir(&account.label)) else {
                continue;
            };
            if path.parent() == Some(dir.as_path()) {
                owner_account_id_hex = Some(account.account_id_hex);
                break;
            }
        }
        Ok((path, owner_account_id_hex))
    }

    /// Remove an audit log file from disk.
    ///
    /// Safe only when no live recorder holds the file open; a caller with a
    /// running account worker must rotate the live recorder instead (see
    /// `AppClient::rotate_audit_log_if_active`) so the held handle is never
    /// orphaned. A missing file is treated as success.
    pub(crate) fn remove_audit_log_file(&self, path: &Path) -> Result<(), AppError> {
        // This lower-level entry point is also used outside the runtime's
        // async deletion path. Fence the owning account even when its file
        // is already missing; fall back to a global fence if ownership is
        // uncertain.
        let owner = path
            .parent()
            .and_then(|parent| fs::canonicalize(parent).ok())
            .and_then(|parent| {
                self.account_home()
                    .accounts()
                    .ok()?
                    .into_iter()
                    .find_map(|account| {
                        (fs::canonicalize(self.account_dir(&account.label))
                            .ok()
                            .as_deref()
                            == Some(parent.as_path()))
                        .then_some(account.account_id_hex)
                    })
            });
        let _mutation = match owner {
            Some(account) => self.inner.audit_export_lifecycle.mutate_account(&account),
            None => self.inner.audit_export_lifecycle.mutate_all(),
        };
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        }
    }

    /// Export the account's raw private key as an `nsec1...` bech32 string for
    /// in-app backup display (mdk#543). Logs an always-on reveal record
    /// to the per-account audit log and flips the NIP-49 KEY_SECURITY_BYTE to
    /// 0x00. Never caches or logs the key material itself.
    ///
    /// `caller_context` is a static, privacy-safe surface label identifying who
    /// initiated the reveal (e.g. `marmot_uniffi::Marmot::reveal_nsec`); it is
    /// recorded in the audit entry so users can see which surface requested the
    /// export. It must never carry a user identifier, account id, or key
    /// material.
    pub fn reveal_nsec(
        &self,
        account_ref: &str,
        caller_context: &str,
    ) -> Result<Zeroizing<String>, AppError> {
        // Resolve to confirm the account exists before doing anything else.
        let account = self.account_home().account(account_ref)?;
        let nsec = self.account_home().reveal_nsec(account_ref)?;
        // Best-effort, always-on audit record. A failure to append the audit
        // line must NOT lose the user their key, but SHOULD surface as an error
        // because the audit trail is a stated requirement — so propagate IO
        // errors here. (The key-security byte is already persisted by
        // account_home().reveal_nsec above.)
        self.append_key_reveal_audit(&account, caller_context)?;
        Ok(nsec)
    }

    /// Export the account's private key as a password-encrypted NIP-49
    /// `ncryptsec1...` backup string (mdk#544). Logs an always-on
    /// encrypted-export record to the per-account audit log without downgrading
    /// the account's KEY_SECURITY_BYTE.
    pub fn export_encrypted_secret_key(
        &self,
        account_ref: &str,
        passphrase: &str,
        caller_context: &str,
    ) -> Result<String, AppError> {
        // Resolve first so the audit entry uses the canonical account label and
        // a valid account id, while the account-home method still owns keystore
        // validation and active-local-signing checks.
        let account = self.account_home().account(account_ref)?;
        let encrypted = self
            .account_home()
            .export_encrypted_secret_key(account_ref, passphrase)?;
        self.append_key_export_audit(
            &account,
            "export_encrypted_secret_key",
            "ncryptsec1_bech32",
            caller_context,
        )?;
        Ok(encrypted)
    }

    /// Append an always-on, privacy-safe reveal record to the per-account
    /// `audit-key-reveal.jsonl` file (mdk#543).
    ///
    /// The record carries only a deterministic account hash (matching the
    /// forensic audit log's derivation), the reveal action/format, and the
    /// caller-context surface label; it never contains key material, the nsec,
    /// the raw pubkey, or the npub.
    fn append_key_reveal_audit(
        &self,
        account: &AccountSummary,
        caller_context: &str,
    ) -> Result<(), AppError> {
        self.append_key_export_audit(account, "reveal_nsec", "nsec1_bech32", caller_context)
    }

    fn append_key_export_audit(
        &self,
        account: &AccountSummary,
        action: &str,
        format: &str,
        caller_context: &str,
    ) -> Result<(), AppError> {
        let account_id = MemberId::new(hex::decode(&account.account_id_hex)?);
        let entry = KeyRevealAuditEntry {
            schema_version: "marmot-key-reveal-audit/v1",
            wall_time_ms: system_time_ms(SystemTime::now()).unwrap_or(0),
            account_ref: audit_account_ref_hex(&account_id),
            action,
            format,
            caller_context,
        };
        let path = self.account_dir(&account.label).join(KEY_REVEAL_AUDIT_FILE);
        let mut bytes = serde_json::to_vec(&entry)?;
        bytes.push(b'\n');
        let mut file = fs_private::open_private_append(&path)?;
        file.write_all(&bytes)?;
        Ok(())
    }
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "test fixtures create files, directories and sockets under temporary directories"
)]
mod tests {
    use super::*;

    use marmot_account::AccountHome;

    use crate::MarmotApp;

    fn alice_app() -> (tempfile::TempDir, MarmotApp, marmot_account::AccountSummary) {
        let dir = tempfile::tempdir().unwrap();
        let account = AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        (dir, app, account)
    }

    fn security(app: &MarmotApp, account_id: &str) -> u8 {
        app.account_home().key_security_byte(account_id).unwrap()
    }

    #[test]
    fn audit_engine_id_is_stable_hash_not_raw_account_prefix() {
        let account_id = MemberId::new(vec![0xab; 32]);

        let engine_id = audit_engine_id_hex(&account_id, "01".repeat(16).as_str());

        assert_eq!(engine_id.len(), 32);
        assert_eq!(
            engine_id,
            audit_engine_id_hex(&account_id, "01".repeat(16).as_str())
        );
        assert_ne!(engine_id, hex::encode(&account_id.as_slice()[..16]));
    }

    #[test]
    fn audit_identity_hashes_separate_account_and_device_scope() {
        let account_id = MemberId::new(vec![0xab; 32]);
        let first_device = "01".repeat(16);
        let second_device = "02".repeat(16);

        let account_ref = audit_account_ref_hex(&account_id);
        let member_ref = marmot_forensics::member_ref_hex(account_id.as_slice());
        let other = MemberId::new(vec![0xcd; 32]);
        let first_engine = audit_engine_id_hex(&account_id, &first_device);
        let second_engine = audit_engine_id_hex(&account_id, &second_device);

        assert_eq!(account_ref, "c27882eb80e58cbc3c5daddd0b0ab806");
        assert_eq!(member_ref, "58cedb13787381c2bd910fa2ec7a1c64");
        assert_ne!(account_ref, hex::encode(&account_id.as_slice()[..16]));
        assert_ne!(account_ref, member_ref);
        assert_ne!(
            member_ref,
            marmot_forensics::member_ref_hex(other.as_slice())
        );
        assert_eq!(
            marmot_forensics::member_ref_hex(other.as_slice()),
            "006db2679a7e3260a8eaba11ab3bbb1c"
        );
        assert_ne!(first_engine, second_engine);
    }

    #[test]
    fn audit_device_id_is_generated_once_per_account_dir() {
        let dir = tempfile::tempdir().unwrap();

        let first = audit_device_id_hex(dir.path()).unwrap();
        let second = audit_device_id_hex(dir.path()).unwrap();

        assert_eq!(first.len(), 32);
        assert_eq!(first, second);
        assert_eq!(
            std::fs::read_to_string(dir.path().join(AUDIT_DEVICE_ID_FILE))
                .unwrap()
                .trim(),
            first
        );
    }

    #[test]
    fn audit_log_settings_persist_in_shared_storage() {
        let dir = tempfile::tempdir().unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");

        let default = app.audit_log_settings().unwrap();
        assert_eq!(default, AuditLogSettings::default());

        // The on/off switch persists through shared storage.
        let settings = AuditLogSettings { enabled: true };
        let stored = app.set_audit_log_settings(settings.clone()).unwrap();
        assert_eq!(stored, settings);

        let reopened = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        assert_eq!(reopened.audit_log_settings().unwrap(), stored);
    }

    #[test]
    fn overlapping_audit_log_settings_read_cannot_overwrite_opt_out_or_generation() {
        let dir = tempfile::tempdir().unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        let tracker = app.audit_consent_tracker();

        app.set_audit_log_settings(AuditLogSettings { enabled: true })
            .unwrap();
        let (gen_before, enabled_before) = tracker.snapshot();
        assert!(enabled_before);

        // Simulate a reader that started before a concurrent disable and read
        // `enabled = true` from SQLite before pausing.
        let stale_read = tracker.begin_read();

        // Another thread disables audit logging and persists `false`.
        app.set_audit_log_settings(AuditLogSettings { enabled: false })
            .unwrap();
        let (gen_after_opt_out, enabled_after_opt_out) = tracker.snapshot();
        assert!(!enabled_after_opt_out);
        assert_ne!(gen_after_opt_out, gen_before);

        // The paused reader finishes with its stale `true`: it must not
        // overwrite the newer opt-out or restore the old consent generation.
        tracker.finish_read(stale_read, true);
        assert_eq!(tracker.snapshot(), (gen_after_opt_out, false));
        assert!(!tracker.is_valid_for_generation(gen_before));
        assert!(!tracker.is_valid_for_generation(gen_after_opt_out));

        // A read that started while a write was in flight is likewise ignored.
        {
            let _write_lock = tracker.lock_write();
            let in_flight = tracker.begin_write(false);
            let overlapping_in_flight_read = tracker.begin_read();
            in_flight.commit(false);
            tracker.finish_read(overlapping_in_flight_read, true);
        }
        assert!(!tracker.snapshot().1);

        // After terminal storage closure, the tracker still fails closed for
        // the invalidated generation and storage reads fail closed.
        app.close_storage().unwrap();
        assert!(app.audit_log_settings().is_err());
        assert!(!app.audit_consent_valid_for_generation(gen_before));
        assert!(!tracker.snapshot().1);
    }

    #[test]
    fn resolve_audit_log_path_maps_file_to_owning_account() {
        let (_dir, app, account) = alice_app();

        let audit_path = app.account_dir("alice").join("audit-deadbeef.jsonl");
        std::fs::write(&audit_path, b"{}\n").unwrap();

        let (resolved, owner) = app
            .resolve_audit_log_path(&audit_path.to_string_lossy())
            .unwrap();
        assert_eq!(resolved, std::fs::canonicalize(&audit_path).unwrap());
        assert_eq!(owner.as_deref(), Some(account.account_id_hex.as_str()));
    }

    #[test]
    fn resolve_audit_log_path_has_no_owner_outside_account_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");

        let account = app.account_home().create_account("alice").unwrap();
        let owned = app.account_dir("alice").join("audit-orphan.jsonl");
        std::fs::write(&owned, b"{}\n").unwrap();
        assert_eq!(
            app.resolve_audit_log_path(&owned.to_string_lossy())
                .unwrap()
                .1,
            Some(account.account_id_hex)
        );

        // A valid audit file directly under the app root belongs to no account.
        let orphan = dir.path().join("audit-orphan.jsonl");
        std::fs::write(&orphan, b"{}\n").unwrap();

        let (_, owner) = app
            .resolve_audit_log_path(&orphan.to_string_lossy())
            .unwrap();
        assert_eq!(owner, None);
    }

    #[test]
    fn remove_audit_log_file_deletes_and_is_idempotent() {
        let (_dir, app, _) = alice_app();

        let audit_path = app.account_dir("alice").join("audit-deadbeef.jsonl");
        std::fs::write(&audit_path, b"{}\n").unwrap();
        assert!(audit_path.exists());

        app.remove_audit_log_file(&audit_path).unwrap();
        assert!(!audit_path.exists());
        // A missing file is treated as success.
        app.remove_audit_log_file(&audit_path).unwrap();
    }

    #[test]
    fn build_audit_recorder_reflects_enabled_flag() {
        let (_dir, app, _) = alice_app();

        // Off -> no-op recorder with no file backing.
        assert!(
            app.build_audit_recorder("alice", false)
                .audit_log_path()
                .is_none()
        );

        // On -> file-backed recorder; the backing file is created in the
        // account directory so the live session records to it immediately.
        let recorder = app.build_audit_recorder("alice", true);
        let path = recorder
            .audit_log_path()
            .expect("file-backed recorder when enabled");
        assert!(path.exists());
        // The recorder stores the canonical path (see below); compare against
        // the canonical account dir.
        let canonical = fs::canonicalize(app.account_dir("alice")).unwrap();
        assert_eq!(path.parent(), Some(canonical.as_path()));
    }

    #[test]
    fn audit_recorder_source_context_excludes_names_and_keeps_system_metadata() {
        let (_dir, app, _) = alice_app();
        let stored = app
            .set_audit_log_source(AuditLogSource {
                hardware_model: Some(" iPhone17,3 ".to_owned()),
                platform: Some("ios".to_owned()),
                app_version: Some("2026.6.8".to_owned()),
            })
            .unwrap();
        assert_eq!(stored.hardware_model.as_deref(), Some("iPhone17,3"));

        let recorder = app.build_audit_recorder("alice", true);
        let path = recorder
            .audit_log_path()
            .expect("file-backed recorder when enabled");
        let contents = std::fs::read_to_string(path).unwrap();
        let source_line = contents.lines().find_map(|line| {
            let event: serde_json::Value = serde_json::from_str(line).ok()?;
            (event["event"]["type"] == "source_context").then(|| line.to_owned())
        });
        let first_line = source_line.expect("source_context row");
        let event: serde_json::Value = serde_json::from_str(&first_line).unwrap();
        assert_eq!(event["event"]["type"], "source_context");
        let source = &event["event"]["source"];
        assert!(source.get("account_label").is_none());
        assert!(source.get("device_label").is_none());
        assert!(source.get("device_name").is_none());
        assert_eq!(source["hardware_model"], "iPhone17,3");
        assert_eq!(source["platform"], "ios");
        assert_eq!(source["app_version"], "2026.6.8");
        assert!(
            source["device_ref"]
                .as_str()
                .is_some_and(|value| !value.is_empty())
        );
        let account_id = app.member_id("alice").unwrap();
        assert_eq!(
            source["local_member_ref"],
            marmot_forensics::member_ref_hex(account_id.as_slice())
        );
        assert_eq!(
            event["source_ref"],
            audit_engine_id_hex(
                &account_id,
                &audit_device_id_hex(&app.account_dir("alice")).unwrap()
            )
        );
        assert!(event.get("account_ref").is_none());
        assert!(!first_line.contains(&hex::encode(account_id.as_slice())));
        assert!(!first_line.contains("alice"));
    }

    #[test]
    fn size_rotated_audit_segments_keep_configured_source_in_validated_body() {
        let (_dir, app, _) = alice_app();
        app.set_audit_log_source(AuditLogSource {
            hardware_model: Some("iPhone17,3".into()),
            platform: Some("ios".into()),
            app_version: Some("2026.9.18".into()),
        })
        .unwrap();
        let recorder = app.build_audit_recorder("alice", true);
        let path = recorder.audit_log_path().unwrap();
        let initial = source_context_event(&path);
        for _ in 0..8000 {
            recorder.record(marmot_forensics::AuditRecord::new(
                None,
                marmot_forensics::AuditEventKind::SendEntry {
                    intent_kind: "app_message".into(),
                },
            ));
        }
        let files = app.audit_log_files().unwrap();
        assert!(files.len() >= 3);
        for file in files {
            let source = source_context_event(Path::new(&file.path));
            assert_eq!(source["event"]["source"], initial["event"]["source"]);
            for field in ["source_ref", "session_id"] {
                assert_eq!(source[field], initial[field]);
            }
            let body = fs::read(&file.path).unwrap();
            assert!(body.ends_with(b"\n"), "segments hold only complete rows");
            for line in body
                .split(|byte| *byte == b'\n')
                .filter(|line| !line.is_empty())
            {
                marmot_forensics::v5::Record::from_json(line).unwrap();
            }
        }
    }

    #[test]
    fn two_device_directories_share_member_ref_and_differ_in_engine_id() {
        let (_dir, app, _) = alice_app();
        let account_id = app.member_id("alice").unwrap();
        let expected_member = marmot_forensics::member_ref_hex(account_id.as_slice());

        let first = app.build_audit_recorder("alice", true);
        let first_path = first.audit_log_path().expect("first recorder");
        let first_source = source_context_event(&first_path);
        drop(first);
        fs::remove_file(app.account_dir("alice").join(AUDIT_DEVICE_ID_FILE)).unwrap();
        let second = app.build_audit_recorder("alice", true);
        let second_path = second.audit_log_path().expect("second recorder");
        let second_source = source_context_event(&second_path);
        assert_ne!(first_path, second_path);
        assert!(first_source.get("account_ref").is_none());
        assert!(second_source.get("account_ref").is_none());
        assert_eq!(
            first_source["event"]["source"]["local_member_ref"],
            expected_member
        );
        assert_eq!(
            second_source["event"]["source"]["local_member_ref"],
            expected_member
        );
        assert_ne!(first_source["source_ref"], second_source["source_ref"]);
        assert_ne!(
            first_source["event"]["source"]["device_ref"],
            second_source["event"]["source"]["device_ref"]
        );
    }

    #[test]
    fn recorder_rotate_replays_startup_source_and_disabled_stays_silent() {
        let (_dir, app, _) = alice_app();
        let account_id = app.member_id("alice").unwrap();
        let expected_member = marmot_forensics::member_ref_hex(account_id.as_slice());

        let recorder = app.build_audit_recorder("alice", true);
        let path = recorder.audit_log_path().expect("enabled recorder");
        let before = source_context_event(&path);
        recorder.rotate().unwrap();
        let after = source_context_event(&path);
        assert_eq!(
            after["event"]["source"]["local_member_ref"],
            expected_member
        );
        assert_eq!(after["source_ref"], before["source_ref"]);
        assert_ne!(after["session_id"], before["session_id"]);
        drop(recorder);
        let lines_before_disable = fs::read_to_string(&path).unwrap().lines().count();

        let disabled = app.build_audit_recorder("alice", false);
        assert!(disabled.audit_log_path().is_none());
        assert_eq!(
            fs::read_to_string(&path).unwrap().lines().count(),
            lines_before_disable
        );
    }

    fn source_context_event(path: &Path) -> serde_json::Value {
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|event| event["event"]["type"] == "source_context")
            .expect("source_context row")
    }

    #[test]
    fn file_timestamp_milliseconds_use_the_unix_epoch_and_truncate_submilliseconds() {
        use std::time::Duration;
        assert_eq!(system_time_ms(UNIX_EPOCH), Some(0));
        assert_eq!(system_time_ms(UNIX_EPOCH - Duration::from_nanos(1)), None);
        assert_eq!(
            system_time_ms(UNIX_EPOCH + Duration::from_nanos(1_234_567)),
            Some(1)
        );
    }

    #[test]
    fn audit_recorder_writes_a_new_v5_file_and_leaves_v4_files_untouched() {
        let (_dir, app, _) = alice_app();

        // Open the live recorder; the backing file is a versioned v5 file.
        let recorder = app.build_audit_recorder("alice", true);
        let v5_path = recorder
            .audit_log_path()
            .expect("file-backed recorder when enabled");
        let v5_name = v5_path.file_name().unwrap().to_string_lossy().into_owned();
        assert!(
            v5_name.ends_with("-v5.jsonl"),
            "v5 recorder must use a versioned filename, got {v5_name}"
        );

        // Earlier schema files are distinct and never read, migrated, or appended to.
        let [v1_path, v2_path, v3_path, v4_path] =
            [".jsonl", "-v2.jsonl", "-v3.jsonl", "-v4.jsonl"]
                .map(|suffix| v5_path.with_file_name(v5_name.replace("-v5.jsonl", suffix)));
        let schema =
            |version: u8| format!("{{\"schema_version\":\"marmot-forensics-audit/v{version}\"}}\n");
        fs::write(&v3_path, schema(3)).unwrap();
        assert_ne!(v1_path, v5_path);
        assert_ne!(v2_path, v5_path);
        fs::write(&v1_path, schema(1)).unwrap();
        fs::write(&v2_path, schema(2)).unwrap();
        let v4_bytes = schema(4);
        fs::write(&v4_path, &v4_bytes).unwrap();

        // Reopening appends only to v5; the v4 bytes stay intact.
        let reopened = app.build_audit_recorder("alice", true);
        assert_eq!(
            reopened.audit_log_path().as_deref(),
            Some(v5_path.as_path())
        );
        assert_eq!(fs::read(&v4_path).unwrap(), v4_bytes.as_bytes());
        for (path, version) in [(&v1_path, 1), (&v2_path, 2), (&v3_path, 3)] {
            assert_eq!(fs::read_to_string(path).unwrap(), schema(version));
        }

        // All generations coexist and are enumerable via the `audit-*.jsonl` glob.
        let listed: Vec<String> = app
            .audit_log_files()
            .unwrap()
            .into_iter()
            .map(|file| file.file_name)
            .collect();
        assert!(listed.iter().any(|name| name == &v5_name));
        for path in [&v4_path, &v2_path, &v1_path] {
            let file = path.file_name().unwrap().to_string_lossy();
            assert!(listed.iter().any(|name| name == file.as_ref()));
        }
    }

    #[test]
    fn live_recorder_path_matches_resolved_delete_path() {
        let (_dir, app, _) = alice_app();

        let recorder = app.build_audit_recorder("alice", true);
        let recorder_path = recorder
            .audit_log_path()
            .expect("file-backed recorder when enabled");

        // The live recorder must store the exact path that delete derives from
        // the host-supplied (dir-relative) path it gets back from
        // `audit_log_files`. If these differ — e.g. macOS `/var` vs
        // `/private/var` — the worker would not recognize the live recorder and
        // a delete would orphan its open append handle.
        let listed = app
            .audit_log_files()
            .unwrap()
            .into_iter()
            .find(|file| file.account_ref == "alice")
            .expect("audit file is listed");
        let (resolved, owner) = app.resolve_audit_log_path(&listed.path).unwrap();
        assert_eq!(resolved, recorder_path);
        let owner_id = app.account_home().account("alice").unwrap().account_id_hex;
        assert_eq!(owner, Some(owner_id));
    }

    #[test]
    fn reveal_nsec_round_trips_audits_and_marks_key_insecure() {
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        let nsec = "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99";
        let account = home.import_nostr_account(nsec).unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");

        // Default: NIP-49 status is unknown/untracked.
        assert_eq!(security(&app, &account.account_id_hex), 0x02);

        let revealed = app
            .reveal_nsec(&account.account_id_hex, "test::reveal_caller")
            .unwrap();
        assert_eq!(revealed.len(), 63);
        assert!(revealed.starts_with("nsec1"));
        assert_eq!(
            nostr::prelude::Keys::parse(revealed.as_str())
                .unwrap()
                .public_key()
                .to_hex(),
            account.account_id_hex
        );

        // The reveal flips the persisted KEY_SECURITY_BYTE to 0x00.
        assert_eq!(security(&app, &account.account_id_hex), 0x00);

        // An always-on audit line is appended with the reveal action and the
        // caller-context surface label (issue #543: timestamp + caller
        // context), but the file must never contain key material: not the
        // nsec, not the raw pubkey.
        let audit_path = app.account_dir(&account.label).join(KEY_REVEAL_AUDIT_FILE);
        assert!(audit_path.exists());
        let contents = std::fs::read_to_string(&audit_path).unwrap();
        assert!(contents.contains("\"action\":\"reveal_nsec\""));
        assert!(contents.contains("\"caller_context\":\"test::reveal_caller\""));
        assert!(!contents.contains(revealed.as_str()));
        assert!(!contents.contains(&account.account_id_hex));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&audit_path).unwrap().permissions().mode() & 0o777,
                0o600,
                "key-reveal audit file must be owner-only"
            );
        }
    }

    #[test]
    #[cfg(unix)]
    fn audit_device_id_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let device_id = audit_device_id_hex(dir.path()).unwrap();
        let path = dir.path().join(AUDIT_DEVICE_ID_FILE);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Re-read path returns the same id.
        assert_eq!(audit_device_id_hex(dir.path()).unwrap(), device_id);
    }

    #[test]
    #[cfg(unix)]
    fn pre_existing_permissive_audit_device_id_is_tightened_on_read() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(AUDIT_DEVICE_ID_FILE);
        let existing_id = generate_audit_device_id_hex();
        std::fs::write(&path, format!("{existing_id}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        assert_eq!(audit_device_id_hex(dir.path()).unwrap(), existing_id);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600,
            "ids from permissive builds must be tightened on read"
        );
    }

    #[test]
    fn export_encrypted_secret_key_audits_without_marking_key_insecure() {
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        let nsec = "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99";
        let account = home.import_nostr_account(nsec).unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");

        let encrypted = app
            .export_encrypted_secret_key(
                &account.account_id_hex,
                "test123",
                "test::encrypted_backup",
            )
            .unwrap();

        assert!(encrypted.starts_with("ncryptsec1"));
        assert_eq!(security(&app, &account.account_id_hex), 0x02);

        let audit_path = app.account_dir(&account.label).join(KEY_REVEAL_AUDIT_FILE);
        assert!(audit_path.exists());
        let contents = std::fs::read_to_string(&audit_path).unwrap();
        assert!(contents.contains("\"action\":\"export_encrypted_secret_key\""));
        assert!(contents.contains("\"format\":\"ncryptsec1_bech32\""));
        assert!(contents.contains("\"caller_context\":\"test::encrypted_backup\""));
        assert!(!contents.contains(&encrypted));
        assert!(!contents.contains(&account.account_id_hex));
    }

    #[cfg(unix)]
    #[test]
    fn validate_audit_log_path_rejects_symlinked_audit_file() {
        let (_dir, app, _) = alice_app();

        let target = app.account_dir("alice").join("audit-real.jsonl");
        std::fs::write(&target, b"do-not-delete").unwrap();
        assert_eq!(
            app.validate_audit_log_path(&target.to_string_lossy())
                .unwrap(),
            std::fs::canonicalize(&target).unwrap()
        );
        let link = app.account_dir("alice").join("audit-evil.jsonl");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(matches!(
            app.resolve_audit_log_path(&link.to_string_lossy()),
            Err(AppError::InvalidAuditLogFile(reason)) if reason == "audit log file must not be a symlink"
        ));
        assert_eq!(std::fs::read(target).unwrap(), b"do-not-delete");
    }
}
