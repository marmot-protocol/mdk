//! Small, opt-in local audit delivery boundary. No network or runtime activation.
//! Prepare and finish run under the account root lease. The owned batch can be
//! sent after releasing that lease. One attempt contains original, complete JSONL lines.

use crate::v5::Record as V5Record;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

mod retention;
pub use retention::{
    DeliveryCursorView, SourceDelivery, evict_delivered_source, expire_closed_source,
};

const MAX_BATCH_BYTES: usize = 64 * 1024;
const MAX_LINE_BYTES: usize = 64 * 1024;
const MAX_RECORDS: usize = 96;
// The recorder session id follows the schema, sequence, and wall clock fields.
// Include the full id even when two fresh heads share the same millisecond.
const FINGERPRINT_BYTES: usize = 192;
const MAX_STATE_BYTES: u64 = 1024 * 1024;
// Older gaps are counted, not kept, so loss evidence cannot grow the cursor
// without bound.
const MAX_GAPS: usize = 256;
// Version 2 stores idle sealed sources as compact `SealedEntry` rows.
const STATE_VERSION: u8 = 2;
// Hex characters of the head fingerprint a compact entry keeps: enough to
// catch a replaced file, small enough for thousands of retained segments.
const COMPACT_FINGERPRINT_HEX: usize = 16;
// The block reasons 0.15.0 recorded for a receiver verdict: a permanent
// rejection, and a `409`, which it read as partial acceptance. Both are
// cleared on load, whatever the cursor version: opening a 0.15.0 cursor
// rewrites it as version 2 before the journal is retried.
const LEGACY_REJECTION_BLOCK: &str = "permanent receiver rejection";
const LEGACY_PARTIAL_BLOCK: &str = "partial receiver acceptance";
/// The block reason `finish` records for `ReceiverResult::Partial`, distinct
/// from the 0.15.0 reason that load clears.
pub const PARTIAL_RECEIVER_BLOCK: &str = "partial receiver verdict";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryBatch {
    pub token: DeliveryToken,
    pub segment: String,
    pub bodies: Vec<Vec<u8>>,
}

/// Identifies the persisted attempt without holding a source or cursor handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryToken {
    destination: String,
    generation: u64,
    start: u64,
    end: u64,
    digest: String,
}

impl DeliveryToken {
    pub fn destination(&self) -> &str {
        &self.destination
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn start(&self) -> u64 {
        self.start
    }

    pub fn end(&self) -> u64 {
        self.end
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Preparation {
    Batch(DeliveryBatch),
    Step(DeliveryStep),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiverResult {
    Complete,
    Retryable,
    Permanent,
    Partial,
}

#[cfg(test)]
trait TestAuditReceiver {
    fn send(&mut self, batch: &DeliveryBatch) -> ReceiverResult;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryStep {
    Idle,
    WaitingForWriter,
    Accepted,
    Retryable,
    Stale,
    Blocked,
    Gap,
    /// The receiver rejected a multi-record batch. The next preparation
    /// re-sends a smaller prefix until the rejected record is isolated.
    Split,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum GapReason {
    TornTail,
    InvalidRecord,
    OversizedLine,
    ChangedPreparedRange,
    MissingSource,
    /// The receiver rejected this exact range as invalid input.
    ReceiverRejected,
    /// Retention deleted the source before this range was delivered.
    ExpiredUndelivered,
    /// The cursor reached its size limit; this sealed segment's undelivered
    /// extent is no longer tracked.
    CursorOverflow,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeliveryGap {
    pub generation: u64,
    pub segment: String,
    pub start: u64,
    pub end: Option<u64>,
    pub reason: GapReason,
}

/// Undelivered local work, as reported by [`LocalAuditDelivery::backlog`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeliveryBacklog {
    /// Unacknowledged bytes across present source files.
    pub undelivered_bytes: u64,
    /// Present source files with unacknowledged bytes.
    pub undelivered_segments: u64,
    /// Recorded delivery gaps.
    pub gaps: u64,
    /// Recorder wall time of the oldest undelivered record, when readable.
    pub oldest_undelivered_wall_time_ms: Option<u64>,
}

/// Local delivery failures a host can act on differently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalDeliveryFailure {
    /// The persisted cursor state exceeds its size limit.
    StateOverLimit,
    /// The process or system ran out of file descriptors.
    TooManyOpenFiles,
    /// Any other local I/O failure.
    Io,
}

const STATE_SIZE_LIMIT_MESSAGE: &str = "delivery cursor exceeds size limit";

/// Classify an error returned by [`LocalAuditDelivery`].
pub fn classify_local_failure(error: &io::Error) -> LocalDeliveryFailure {
    if error.kind() == io::ErrorKind::InvalidData
        && error
            .get_ref()
            .is_some_and(|inner| inner.to_string() == STATE_SIZE_LIMIT_MESSAGE)
    {
        return LocalDeliveryFailure::StateOverLimit;
    }
    #[cfg(unix)]
    let too_many_open_files = matches!(
        error.raw_os_error(),
        Some(libc::EMFILE) | Some(libc::ENFILE)
    );
    // ERROR_TOO_MANY_OPEN_FILES
    #[cfg(windows)]
    let too_many_open_files = error.raw_os_error() == Some(4);
    #[cfg(not(any(unix, windows)))]
    let too_many_open_files = false;
    if too_many_open_files {
        LocalDeliveryFailure::TooManyOpenFiles
    } else {
        LocalDeliveryFailure::Io
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Prepared {
    start: u64,
    end: u64,
    digest: String,
    /// Record count; 0 in a range prepared before counts were persisted.
    #[serde(default)]
    records: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Journal {
    generation: u64,
    segment: String,
    device: u64,
    inode: u64,
    fingerprint: String,
    fingerprint_len: u8,
    observed_len: u64,
    acknowledged: u64,
    prepared: Option<Prepared>,
    blocked: Option<String>,
    missing: bool,
    /// Record limit while isolating a record the receiver rejected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    split_records: Option<u16>,
    /// End of the last rejected range. The rejected record lies before it,
    /// so the limit ends once acknowledgement passes this offset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    split_until: Option<u64>,
    /// Source change time in nanoseconds when last opened; 0 unknown. See
    /// `change_time_ns`.
    #[serde(default, skip_serializing_if = "is_zero")]
    change_time: u64,
}

/// A sealed source with no work in flight: never read (`delivered` false) or
/// fully acknowledged. Stored as `[generation, segment index, device, inode,
/// length, delivered, change time, fingerprint prefix]` so retained history
/// costs well under a hundred bytes per file.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SealedEntry(u64, u32, u64, u64, u64, bool, u64, String);

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct State {
    version: u8,
    destination: String,
    /// Active recorder file name; compact entries derive segment names from it.
    /// Empty only in a version 1 file, which stored every name in full.
    #[serde(default)]
    source: String,
    next_generation: u64,
    journals: Vec<Journal>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sealed: Vec<SealedEntry>,
    gaps: Vec<DeliveryGap>,
    #[serde(default, skip_serializing_if = "is_zero")]
    dropped_gaps: u64,
    /// After a cursor overflow, untracked sealed segments at or below this
    /// index are not adopted again. Cleared once none of them remain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    overflow_floor: Option<u32>,
    /// Newest change time (ns) among the shed segments. A file at or below
    /// the floor index but changed later is a new incarnation.
    #[serde(default, skip_serializing_if = "is_zero")]
    overflow_floor_change_time: u64,
}

impl State {
    fn below_overflow_floor(&self, index: Option<u32>, change_time: u64) -> bool {
        self.overflow_floor
            .zip(index)
            .is_some_and(|(floor, index)| {
                index <= floor && change_time <= self.overflow_floor_change_time
            })
    }

    fn drop_retired(&mut self) -> bool {
        let named: std::collections::HashSet<_> =
            self.gaps.iter().map(|gap| gap.generation).collect();
        let before = self.journals.len();
        self.journals
            .retain(|journal| !journal.missing || named.contains(&journal.generation));
        before != self.journals.len()
    }

    fn cap_gaps(&mut self) {
        let excess = self.gaps.len().saturating_sub(MAX_GAPS);
        if excess > 0 {
            self.gaps.drain(..excess);
            self.dropped_gaps = self.dropped_gaps.saturating_add(excess as u64);
        }
    }
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

/// A single-account, single-destination delivery cursor over one recorder path.
/// Preparation and completion must be serialized under the account root lease.
/// No lease or source handle is retained in a returned batch. The source is never
/// deleted by this type; retention and explicit gap repair belong to the host.
pub struct LocalAuditDelivery {
    active: PathBuf,
    state_path: PathBuf,
    state: State,
    fenced: bool,
    state_limit: u64,
    /// Exact on-disk cursor bytes when `self.state` matches `state_path`, so
    /// `refresh` can skip redundant JSON decode and validation when no
    /// external writer modified the cursor.
    last_disk_bytes: Option<Vec<u8>>,
    /// Exact byte length of `encode_state(&self.state)` when known to match
    /// the current in-memory state.
    last_encoded_len: Option<u64>,
}

impl LocalAuditDelivery {
    fn from_state(active: PathBuf, state_path: PathBuf, state: State) -> Self {
        Self {
            active,
            state_path,
            state,
            fenced: false,
            state_limit: MAX_STATE_BYTES,
            last_disk_bytes: None,
            last_encoded_len: None,
        }
    }

    fn invalidate_cache(&mut self) {
        self.last_disk_bytes = None;
        self.last_encoded_len = None;
    }

    fn shed_target(&self) -> u64 {
        self.state_limit - self.state_limit / 8
    }

    fn fits_shed_target(&self) -> bool {
        let target = self.shed_target();
        self.last_encoded_len.is_some_and(|len| len <= target)
            || max_encoded_state_bytes(&self.state) <= target
    }

    pub fn open(
        active: impl AsRef<Path>,
        state_dir: impl AsRef<Path>,
        destination: &str,
    ) -> io::Result<Self> {
        if destination.is_empty() || destination.len() > 256 {
            return Err(invalid("invalid destination identity"));
        }
        let active = active.as_ref().to_path_buf();
        let name = active
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| invalid("invalid recorder path"))?;
        if !name.starts_with("audit-") || !name.ends_with(".jsonl") {
            return Err(invalid("unexpected recorder file name"));
        }
        #[cfg(unix)]
        fs_private::prepare_directory_path(
            state_dir.as_ref(),
            0o700,
            fs_private::ExistingDirectoryMode::Enforce,
        )?;
        #[cfg(not(unix))]
        fs_private::create_dir_all_private(state_dir.as_ref())?;
        let state_path = state_dir.as_ref().join("local-delivery.json");
        // Rename is the state commit point. A leftover staging file came from
        // an interrupted pre-commit write and can be discarded on restart.
        clear_staging(&state_path)?;
        let (state, last_disk_bytes) = if state_path.exists() {
            let raw = read_private_file(&state_path)?;
            let state = load_state_from_bytes(&raw, destination, name)?;
            (state, Some(raw))
        } else {
            (
                State {
                    version: STATE_VERSION,
                    destination: destination.into(),
                    source: name.into(),
                    next_generation: 1,
                    ..State::default()
                },
                None,
            )
        };
        let mut delivery = Self::from_state(active, state_path, state);
        delivery.last_disk_bytes = last_disk_bytes;
        delivery.discover()?;
        if !delivery.state_path.exists() {
            delivery.publish()?;
        }
        Ok(delivery)
    }

    /// Filesystem identity of the exact prepared generation; no path re-read
    /// that could accidentally identify a freshly rotated active file instead.
    pub fn prepared_source_identity(&self, token: &DeliveryToken) -> Option<(u64, u64)> {
        if token.destination != self.state.destination {
            return None;
        }
        self.state
            .journals
            .iter()
            .find(|journal| !journal.missing && journal.generation == token.generation)
            .map(|journal| (journal.device, journal.inode))
    }

    pub fn gaps(&self) -> &[DeliveryGap] {
        &self.state.gaps
    }

    pub fn blocked(&self) -> Vec<(u64, &str)> {
        self.state
            .journals
            .iter()
            .filter_map(|j| j.blocked.as_deref().map(|reason| (j.generation, reason)))
            .collect()
    }

    /// Undelivered work this cursor still owns, for host status. Read-only:
    /// it counts the unacknowledged extents of present journals and reads at
    /// most the first undelivered line of the oldest one. Journals are kept in
    /// generation order, so the first present journal with an extent is oldest.
    pub fn backlog(&self) -> DeliveryBacklog {
        let mut backlog = DeliveryBacklog {
            gaps: self.state.gaps.len() as u64,
            ..DeliveryBacklog::default()
        };
        let mut oldest = None;
        for (index, journal) in self.state.journals.iter().enumerate() {
            if journal.missing || journal.acknowledged >= journal.observed_len {
                continue;
            }
            backlog.undelivered_bytes += journal.observed_len - journal.acknowledged;
            backlog.undelivered_segments += 1;
            oldest.get_or_insert(index);
        }
        backlog.oldest_undelivered_wall_time_ms =
            oldest.and_then(|index| self.first_undelivered_wall_time_ms(index));
        backlog
    }

    /// The `wall_time_ms` of the journal's first unacknowledged line, or
    /// `None` when the source moved or that line is not yet a complete record.
    fn first_undelivered_wall_time_ms(&self, index: usize) -> Option<u64> {
        // v5 encodes the wall time as a decimal string, v4 as a number.
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum WallTimeMs {
            Number(u64),
            Text(String),
        }
        #[derive(Deserialize)]
        struct WallTime {
            wall_time_ms: WallTimeMs,
        }
        let (mut file, len) = self.open_journal(index).ok()?.ok()?;
        let start = self.state.journals[index].acknowledged;
        file.seek(SeekFrom::Start(start)).ok()?;
        let (line, _, complete, oversized) = BoundedLineReader::new(&mut file, start, len)
            .read_line()
            .ok()?;
        if !complete || oversized {
            return None;
        }
        match serde_json::from_slice::<WallTime>(&line).ok()?.wall_time_ms {
            WallTimeMs::Number(ms) => Some(ms),
            WallTimeMs::Text(ms) => ms.parse().ok(),
        }
    }

    pub fn prepare_once(&mut self) -> io::Result<Preparation> {
        self.prepare_inner::<fn()>(None, true)
    }

    fn prepare_inner<F: FnOnce()>(
        &mut self,
        after_discover: Option<F>,
        recheck_heads: bool,
    ) -> io::Result<Preparation> {
        if self.fenced {
            return Err(invalid("uncertain local state publication"));
        }
        self.refresh()?;
        if after_discover.is_none()
            && recheck_heads
            && let Some(prepared) = self.try_prepare_known_sealed()?
        {
            return Ok(prepared);
        }
        let old_gap_count = self.state.gaps.len();
        self.discover()?;
        if let Some(hook) = after_discover {
            hook();
        }
        if self.state.gaps.len() > old_gap_count {
            return Ok(Preparation::Step(DeliveryStep::Gap));
        }
        let mut source_moved = false;
        let active_name = self
            .active
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_owned);
        let last_writer = self.last_writer();
        for index in 0..self.state.journals.len() {
            let is_active = is_active_journal(
                &self.state.journals[index],
                active_name.as_deref(),
                last_writer,
            );
            let journal = &self.state.journals[index];
            if journal.missing
                || journal.blocked.is_some()
                // Discovery keeps a sealed journal's length current; one with
                // nothing left needs no open.
                || (journal.prepared.is_none()
                    && journal.acknowledged >= journal.observed_len
                    && !is_active)
            {
                continue;
            }
            let (file, len) = match self.open_journal(index)? {
                Ok(source) => source,
                Err(Unopened::Moved) => {
                    source_moved = true;
                    continue;
                }
                Err(Unopened::HeadChanged) => {
                    // Metadata matched, so discovery skipped this file, but
                    // its bytes changed (a rewrite within one change-time
                    // tick). Persist that discovery must read it before any
                    // later journal can end this pass, then rediscover once.
                    self.invalidate_cache();
                    self.state.journals[index].change_time = 0;
                    self.publish()?;
                    if recheck_heads {
                        return self.prepare_inner::<F>(None, false);
                    }
                    source_moved = true;
                    continue;
                }
            };
            if let Some(prepared) = self.prepare_from_open_journal(index, file, len, is_active)? {
                return Ok(prepared);
            }
        }
        if source_moved {
            Ok(Preparation::Step(DeliveryStep::Retryable))
        } else if self.state.journals.iter().any(|j| j.blocked.is_some()) {
            Ok(Preparation::Step(DeliveryStep::Blocked))
        } else {
            Ok(Preparation::Step(DeliveryStep::Idle))
        }
    }

    /// Fast path for `prepare_once` when an already-adopted sealed segment is
    /// next in generation order and still matches its recorded identity,
    /// length, change time and head fingerprint. Skips the redundant
    /// post-`open` directory scan (and per-batch directory rescans on a reused
    /// `LocalAuditDelivery`), falling back to full discovery on any mismatch
    /// or active-file work.
    fn try_prepare_known_sealed(&mut self) -> io::Result<Option<Preparation>> {
        if !self.fits_shed_target() {
            return Ok(None);
        }
        let active_name = self.active.file_name().and_then(|n| n.to_str());
        let last_writer = self.last_writer();
        for index in 0..self.state.journals.len() {
            let journal = &self.state.journals[index];
            if journal.missing || journal.blocked.is_some() {
                continue;
            }
            if is_active_journal(journal, active_name, last_writer) {
                if journal.prepared.is_some()
                    || journal.acknowledged < journal.observed_len
                    || journal.change_time == 0
                {
                    return Ok(None);
                }
                // An earlier fully-acknowledged active journal can be skipped
                // only after verifying it is unchanged on disk; any growth,
                // rotation, or rewrite falls back to full discovery.
                let Ok((_file, len, change_time)) = self.open_journal_with_change_time(index)?
                else {
                    return Ok(None);
                };
                if len != journal.observed_len || change_time != journal.change_time {
                    return Ok(None);
                }
                continue;
            }
            if journal.prepared.is_none() && journal.acknowledged >= journal.observed_len {
                continue;
            }
            if journal.change_time == 0 {
                return Ok(None);
            }
            let Ok((file, len, change_time)) = self.open_journal_with_change_time(index)? else {
                return Ok(None);
            };
            if len != journal.observed_len || change_time != journal.change_time {
                return Ok(None);
            }
            return self.prepare_from_open_journal(index, file, len, false);
        }
        Ok(None)
    }

    fn prepare_from_open_journal(
        &mut self,
        index: usize,
        mut file: File,
        len: u64,
        is_active: bool,
    ) -> io::Result<Option<Preparation>> {
        if len > self.state.journals[index].observed_len {
            self.invalidate_cache();
            self.state.journals[index].observed_len = len;
        }
        if let Some(prepared) = &self.state.journals[index].prepared {
            let (start, end) = (prepared.start, prepared.end);
            let truncated = len < end;
            if truncated {
                self.invalidate_cache();
                let journal = &mut self.state.journals[index];
                journal.observed_len = journal.observed_len.max(end);
            } else {
                let bytes = read_range(&mut file, start, end)?;
                if digest(&bytes) == prepared.digest {
                    let bodies = checked_bodies(&bytes)?;
                    return Ok(Some(Preparation::Batch(
                        self.batch(index, prepared, bodies),
                    )));
                }
            }
            sync_source(&file)?;
            if truncated {
                self.invalidate_cache();
                self.state.journals[index].blocked =
                    Some("source truncated after prepared attempt".into());
            }
            self.record_gap(index, start, end, GapReason::ChangedPreparedRange)?;
            return Ok(Some(Preparation::Step(DeliveryStep::Gap)));
        }
        let start = self.state.journals[index].acknowledged;
        if start >= len {
            return Ok(None);
        }
        file.seek(SeekFrom::Start(start))?;
        let mut bodies = Vec::new();
        let mut size = 0;
        let mut hash = Sha256::new();
        let max_records = self.state.journals[index]
            .split_records
            .map_or(MAX_RECORDS, |limit| {
                usize::from(limit).clamp(1, MAX_RECORDS)
            });
        let mut reader = BoundedLineReader::new(&mut file, start, len);
        while reader.position() < len && bodies.len() < max_records {
            let line_start = reader.position();
            let (line, end, complete, oversized) = reader.read_line()?;
            let gap = if !complete {
                Some(GapReason::TornTail)
            } else if oversized {
                Some(GapReason::OversizedLine)
            } else if !valid_event(&line) {
                Some(GapReason::InvalidRecord)
            } else {
                None
            };
            if let Some(reason) = gap {
                if !bodies.is_empty() {
                    break;
                }
                if !complete && is_active {
                    return Ok(Some(Preparation::Step(DeliveryStep::WaitingForWriter)));
                }
                sync_source(&file)?;
                self.record_gap(index, line_start, end, reason)?;
                return Ok(Some(Preparation::Step(DeliveryStep::Gap)));
            }
            if size + line.len() > MAX_BATCH_BYTES {
                break;
            }
            size += line.len();
            hash.update(&line);
            bodies.push(line);
        }
        if bodies.is_empty() {
            return Ok(None);
        }
        let end = start + size as u64;
        // The recorder flushes but does not fsync. A local prepared claim
        // must establish that boundary before publication and send.
        sync_source(&file)?;
        let prepared = Prepared {
            start,
            end,
            digest: hex::encode(hash.finalize()),
            records: bodies.len() as u16,
        };
        self.invalidate_cache();
        self.state.journals[index].prepared = Some(prepared);
        self.publish()?;
        let prepared = self.state.journals[index].prepared.as_ref().unwrap();
        Ok(Some(Preparation::Batch(
            self.batch(index, prepared, bodies),
        )))
    }

    fn batch(&self, index: usize, prepared: &Prepared, bodies: Vec<Vec<u8>>) -> DeliveryBatch {
        let journal = &self.state.journals[index];
        DeliveryBatch {
            token: DeliveryToken {
                destination: self.state.destination.clone(),
                generation: journal.generation,
                start: prepared.start,
                end: prepared.end,
                digest: prepared.digest.clone(),
            },
            segment: journal.segment.clone(),
            bodies,
        }
    }

    /// Apply an explicit response to this persisted attempt. If the response
    /// is lost, do not call finish; preparation will replay the same range.
    pub fn finish(
        &mut self,
        token: &DeliveryToken,
        result: ReceiverResult,
    ) -> io::Result<DeliveryStep> {
        if self.fenced {
            return Err(invalid("uncertain local state publication"));
        }
        self.refresh()?;
        let index = self.state.journals.iter().position(|j| {
            j.generation == token.generation
                && !j.missing
                && j.blocked.is_none()
                && j.prepared.as_ref().is_some_and(|prepared| {
                    prepared.start == token.start
                        && prepared.end == token.end
                        && prepared.digest == token.digest
                })
        });
        let Some(index) = index.filter(|_| token.destination == self.state.destination) else {
            return Ok(DeliveryStep::Stale);
        };
        match result {
            ReceiverResult::Complete => {
                self.invalidate_cache();
                let journal = &mut self.state.journals[index];
                journal.acknowledged = token.end;
                journal.prepared = None;
                if journal.split_until.is_some_and(|until| token.end >= until) {
                    journal.split_records = None;
                    journal.split_until = None;
                }
                self.publish()?;
                Ok(DeliveryStep::Accepted)
            }
            ReceiverResult::Retryable => Ok(DeliveryStep::Retryable),
            ReceiverResult::Permanent => {
                // The receiver refuses a whole batch for one bad record.
                // Halve the batch until that record is alone, then skip only
                // its range and keep later records flowing.
                self.invalidate_cache();
                let journal = &mut self.state.journals[index];
                let records = journal.prepared.as_ref().map_or(0, |p| p.records);
                if records == 1 {
                    journal.split_records = None;
                    journal.split_until = None;
                    self.record_gap(index, token.start, token.end, GapReason::ReceiverRejected)?;
                    return Ok(DeliveryStep::Gap);
                }
                let current = if records == 0 {
                    MAX_RECORDS as u16
                } else {
                    records
                };
                journal.split_records = Some((current / 2).max(1));
                journal.split_until = Some(token.end);
                journal.prepared = None;
                self.publish()?;
                Ok(DeliveryStep::Split)
            }
            ReceiverResult::Partial => {
                self.invalidate_cache();
                self.state.journals[index].blocked = Some(PARTIAL_RECEIVER_BLOCK.into());
                self.publish()?;
                Ok(DeliveryStep::Blocked)
            }
        }
    }

    #[cfg(test)]
    fn run_once(&mut self, receiver: &mut impl TestAuditReceiver) -> io::Result<DeliveryStep> {
        match self.prepare_once()? {
            Preparation::Batch(batch) => self.finish(&batch.token, receiver.send(&batch)),
            Preparation::Step(step) => Ok(step),
        }
    }

    #[cfg(test)]
    fn run_once_with_after_discover(
        &mut self,
        receiver: &mut impl TestAuditReceiver,
        after_discover: impl FnOnce(),
    ) -> io::Result<DeliveryStep> {
        match self.prepare_inner(Some(after_discover), true)? {
            Preparation::Batch(batch) => self.finish(&batch.token, receiver.send(&batch)),
            Preparation::Step(step) => Ok(step),
        }
    }

    fn record_gap(
        &mut self,
        index: usize,
        start: u64,
        end: u64,
        reason: GapReason,
    ) -> io::Result<()> {
        self.invalidate_cache();
        let gap = DeliveryGap {
            generation: self.state.journals[index].generation,
            segment: self.state.journals[index].segment.clone(),
            start,
            end: Some(end),
            reason,
        };
        append_gap(&mut self.state, gap);
        self.state.journals[index].acknowledged = end;
        self.state.journals[index].prepared = None;
        self.publish()
    }

    fn last_writer(&self) -> Option<u64> {
        if self.active.exists() {
            return None;
        }
        self.state
            .journals
            .iter()
            .filter(|j| !j.missing)
            .map(|j| j.generation)
            .max()
    }

    fn open_journal(&self, index: usize) -> io::Result<Result<(File, u64), Unopened>> {
        Ok(self
            .open_journal_with_change_time(index)?
            .map(|(file, len, _)| (file, len)))
    }

    fn open_journal_with_change_time(
        &self,
        index: usize,
    ) -> io::Result<Result<(File, u64, u64), Unopened>> {
        let j = &self.state.journals[index];
        let path = self
            .active
            .parent()
            .unwrap_or(Path::new("."))
            .join(&j.segment);
        let mut file = match open_source(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(Err(Unopened::Moved));
            }
            result => result?,
        };
        let (device, inode, len, change_time) = file_identity_and_metadata(&file)?;
        if device != j.device || inode != j.inode || len < j.fingerprint_len as u64 {
            return Ok(Err(Unopened::Moved));
        }
        let fingerprint = match fingerprint(&mut file, j.fingerprint_len as usize) {
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                return Ok(Err(Unopened::Moved));
            }
            result => result?,
        };
        if !fingerprint_matches(&j.fingerprint, &fingerprint) {
            return Ok(Err(Unopened::HeadChanged));
        }
        if len < j.acknowledged {
            return Ok(Err(Unopened::Moved));
        }
        Ok(Ok((file, len, change_time)))
    }

    fn discover(&mut self) -> io::Result<()> {
        self.discover_with_after_active_open(|| {})
    }

    fn discover_with_after_active_open(
        &mut self,
        after_active_open: impl FnOnce(),
    ) -> io::Result<()> {
        // Clear the disk/length caches up front so any mid-scan error leaves
        // `self` forced to reload the committed cursor on the next `refresh`.
        // Restore them only if discovery completes with zero state changes.
        let saved_disk_bytes = self.last_disk_bytes.take();
        let saved_encoded_len = self.last_encoded_len.take();
        // Hold the active inode before scanning segments. If the recorder rolls
        // between these operations, the held inode or its new segment name is
        // still observed, so a normal rename cannot create a missing gap.
        let active_file = match open_source(&self.active) {
            Ok(file) => Some(file),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        after_active_open();
        let stem = self
            .state
            .source
            .strip_suffix(".jsonl")
            .ok_or_else(|| invalid("invalid recorder name"))?
            .to_owned();
        let parent = self.active.parent().unwrap_or(Path::new("."));
        let mut by_identity = std::collections::HashMap::with_capacity(self.state.journals.len());
        for (index, j) in self.state.journals.iter().enumerate() {
            if !j.missing {
                by_identity.insert((j.device, j.inode), index);
            }
        }
        let mut scan = Scan {
            by_identity,
            seen: vec![false; self.state.journals.len()],
            changed: false,
        };
        // Sources are opened one at a time, and an idle sealed source not at
        // all: an account can retain thousands of segments.
        let segments = sealed_sources(parent, &stem)?;
        let mut identities = std::collections::HashSet::with_capacity(segments.len() + 1);
        let mut lowest_index = None::<u32>;
        let mut path = parent.to_path_buf();
        for (index, name) in segments {
            lowest_index = Some(lowest_index.map_or(index, |lowest| lowest.min(index)));
            path.push(&name);
            let metadata = match fs::symlink_metadata(&path) {
                Ok(metadata) => metadata,
                // Gone since the listing: absent, as if never listed.
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    path.pop();
                    continue;
                }
                Err(error) => return Err(error),
            };
            if let Some(identity) = metadata_identity(&metadata) {
                if identities.contains(&identity) {
                    path.pop();
                    continue;
                }
                let change_time = change_time_ns(&metadata);
                match scan.by_identity.get(&identity) {
                    Some(&known) if self.idle_sealed(known, &stem, &name, &metadata) => {
                        identities.insert(identity);
                        scan.seen[known] = true;
                        path.pop();
                        continue;
                    }
                    None if self.state.below_overflow_floor(Some(index), change_time) => {
                        identities.insert(identity);
                        path.pop();
                        continue;
                    }
                    _ => {}
                }
            }
            let file = match open_source(&path) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    path.pop();
                    continue;
                }
                Err(error) => return Err(error),
            };
            path.pop();
            if identities.insert(file_identity(&file)?) {
                self.observe(&mut scan, name, Some(index), file)?;
            }
        }
        if let Some(file) = active_file
            && identities.insert(file_identity(&file)?)
        {
            let name = self.state.source.clone();
            self.observe(&mut scan, name, None, file)?;
        }
        let Scan {
            seen, mut changed, ..
        } = scan;
        for (index, present) in seen.into_iter().enumerate() {
            if !present && !self.state.journals[index].missing {
                let was_active = self.active.file_name().and_then(|n| n.to_str())
                    == Some(self.state.journals[index].segment.as_str());
                retire_missing(&mut self.state, index, was_active);
                changed = true;
            }
        }
        // Expiry of an acknowledged sealed file is not missing evidence.
        // Keep a retired journal only while a recorded gap still names it.
        // Otherwise normal daily expiry accumulates a permanent journal for
        // every file this device has ever uploaded.
        changed |= self.state.drop_retired();
        if let Some(floor) = self.state.overflow_floor
            && lowest_index.is_none_or(|lowest| lowest > floor)
        {
            // No segment it covered remains, so a reused index is new data.
            self.state.overflow_floor = None;
            self.state.overflow_floor_change_time = 0;
            changed = true;
        }
        if !changed {
            self.last_encoded_len = saved_encoded_len;
        }
        changed |= self.shed_until_fits()?;
        if changed {
            self.publish()?;
        } else {
            self.last_disk_bytes = saved_disk_bytes;
        }
        Ok(())
    }

    /// True when a known sealed source has nothing in flight and is unchanged
    /// by name, length and modification time, so this pass need not open it.
    /// Any difference sends it through `observe`, which checks its head.
    fn idle_sealed(&self, index: usize, stem: &str, name: &str, metadata: &fs::Metadata) -> bool {
        let journal = &self.state.journals[index];
        journal.segment == name
            && journal.observed_len == metadata.len()
            && journal.change_time != 0
            && journal.change_time == change_time_ns(metadata)
            && compact_index(stem, &self.state.source, journal).is_some()
    }

    /// Reconcile one opened source with its journal, or adopt it.
    fn observe(
        &mut self,
        scan: &mut Scan,
        name: String,
        index: Option<u32>,
        mut file: File,
    ) -> io::Result<()> {
        let (device, inode) = file_identity(&file)?;
        let metadata = file.metadata()?;
        let len = metadata.len();
        let change_time = change_time_ns(&metadata);
        let fp_len = len.min(FINGERPRINT_BYTES as u64) as u8;
        let fp = fingerprint(&mut file, fp_len as usize)?;
        let Some(&known) = scan.by_identity.get(&(device, inode)) else {
            // Empty new files carry no stable prefix or deliverable line.
            // Assign their generation after the first completed write.
            if len == 0 || self.state.below_overflow_floor(index, change_time) {
                return Ok(());
            }
            return self.adopt(scan, name, (device, inode), fp, len, change_time);
        };
        let journal = &mut self.state.journals[known];
        let was_blocked = journal.blocked.is_some();
        let existing_fp = fingerprint(
            &mut file,
            (journal.fingerprint_len as u64).min(len) as usize,
        )?;
        let changed_head = !fingerprint_matches(&journal.fingerprint, &existing_fp);
        let lost_unprepared_tail =
            journal.prepared.is_none() && journal.blocked.is_none() && len < journal.observed_len;
        if changed_head || lost_unprepared_tail {
            // The recorder never rewrites or truncates a file in place.
            // A reused inode or a shortened observed file is a new
            // generation; keep the old unaccepted extent visible.
            let was_active =
                self.active.file_name().and_then(|n| n.to_str()) == Some(journal.segment.as_str());
            retire_missing(&mut self.state, known, was_active);
            scan.seen[known] = true;
            scan.by_identity.remove(&(device, inode));
            return self.adopt(scan, name, (device, inode), fp, len, change_time);
        }
        let observed_len = journal
            .observed_len
            .max(len)
            .max(journal.acknowledged)
            .max(journal.prepared.as_ref().map_or(0, |p| p.end));
        scan.changed |= journal.fingerprint != fp
            || journal.segment != name
            || journal.observed_len != observed_len
            || journal.change_time != change_time;
        journal.fingerprint = fp;
        journal.change_time = change_time;
        journal.fingerprint_len = fp_len;
        journal.segment = name;
        if len < journal.acknowledged {
            journal.blocked = Some("source truncated below cursor".into());
        }
        journal.observed_len = observed_len;
        scan.seen[known] = true;
        scan.changed |= !was_blocked && journal.blocked.is_some();
        Ok(())
    }

    fn adopt(
        &mut self,
        scan: &mut Scan,
        name: String,
        identity: (u64, u64),
        fingerprint: String,
        len: u64,
        change_time: u64,
    ) -> io::Result<()> {
        register_journal(
            &mut self.state,
            name,
            identity,
            fingerprint,
            len,
            change_time,
        )?;
        let index = self.state.journals.len() - 1;
        scan.by_identity.insert(identity, index);
        scan.seen.push(true);
        scan.changed = true;
        Ok(())
    }

    fn publish(&mut self) -> io::Result<()> {
        if self.fenced {
            return Err(invalid("uncertain local state publication"));
        }
        let result = self.publish_inner();
        if result.is_err() {
            self.fenced = true;
        }
        result
    }

    /// A full cursor must not stop delivery. Give up the oldest sealed
    /// segments, record that loss as one gap, and keep the newer data. Runs
    /// only at the end of discovery, when no caller holds a journal index,
    /// and leaves headroom for the pass's own gaps and prepared range.
    fn shed_until_fits(&mut self) -> io::Result<bool> {
        let target = self.shed_target();
        if self.fits_shed_target() {
            return Ok(false);
        }
        let mut shed_any = false;
        let writer = self.last_writer();
        loop {
            let current_len = encoded_state_len(&self.state)?;
            if current_len <= target {
                self.last_encoded_len = Some(current_len);
                return Ok(shed_any);
            }
            shed_any = true;
            self.invalidate_cache();
            let stem = self
                .state
                .source
                .strip_suffix(".jsonl")
                .ok_or_else(|| invalid("invalid recorder name"))?;
            let candidate = |j: &Journal| {
                if j.missing || j.prepared.is_some() || Some(j.generation) == writer {
                    return None;
                }
                sealed_index(stem, &j.segment)
            };
            let mut candidates: Vec<(u32, u64)> = self
                .state
                .journals
                .iter()
                .filter_map(|j| {
                    let index = candidate(j)?;
                    let saved = sealed_entry_encoded_len(
                        j.generation,
                        index,
                        j.device,
                        j.inode,
                        j.observed_len,
                        j.acknowledged == j.observed_len,
                        j.change_time,
                    );
                    Some((index, saved))
                })
                .collect();
            if candidates.is_empty() {
                return Err(invalid("delivery cursor exceeds size limit"));
            }
            candidates.sort_unstable_by_key(|(index, _)| *index);
            // Shed at least 1/8 of remaining candidates, or enough oldest
            // segments to cover 7/8 of the measured byte excess so a large
            // backlog converges in a few passes without overshooting.
            let min_drop = (candidates.len() / 8).max(1);
            let excess_goal = (current_len - target) * 7 / 8;
            let mut saved = 0u64;
            let mut drop_count = 0usize;
            for &(_, entry_bytes) in &candidates {
                drop_count += 1;
                saved = saved.saturating_add(entry_bytes);
                if saved >= excess_goal {
                    break;
                }
            }
            let drop_count = drop_count.max(min_drop).min(candidates.len());
            let floor = candidates[drop_count - 1].0;
            let mut lost = Vec::new();
            let mut newest = self.state.overflow_floor_change_time;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| {
                    elapsed.as_nanos().try_into().unwrap_or(u64::MAX)
                });
            self.state.journals.retain(|j| {
                let shed = candidate(j).is_some_and(|index| index <= floor);
                if shed {
                    newest = newest.max(if j.change_time == 0 {
                        now
                    } else {
                        j.change_time
                    });
                }
                if shed && j.acknowledged < j.observed_len {
                    lost.push(DeliveryGap {
                        generation: j.generation,
                        segment: j.segment.clone(),
                        start: j.acknowledged,
                        end: None,
                        reason: GapReason::CursorOverflow,
                    });
                }
                !shed
            });
            // One gap per abandoned extent; `CursorOverflow` gaps carry
            // `end: None` and never coalesce, so batch-extending and capping
            // once matches per-gap `append_gap` without quadratic drains.
            if !lost.is_empty() {
                self.state.gaps.extend(lost);
                self.state.cap_gaps();
            }
            self.state.overflow_floor = Some(self.state.overflow_floor.unwrap_or(0).max(floor));
            self.state.overflow_floor_change_time = newest;
        }
    }

    fn refresh(&mut self) -> io::Result<()> {
        let name = self
            .active
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| invalid("invalid recorder path"))?;
        let raw = read_private_file(&self.state_path)?;
        if self.last_disk_bytes.as_deref() == Some(raw.as_slice()) {
            return Ok(());
        }
        self.state = load_state_from_bytes(&raw, &self.state.destination, name)?;
        self.last_disk_bytes = Some(raw);
        self.last_encoded_len = None;
        Ok(())
    }

    fn publish_inner(&mut self) -> io::Result<()> {
        let temp = self.state_path.with_extension("json.tmp");
        let bytes = encode_state(&self.state)?;
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(invalid("delivery cursor exceeds size limit"));
        }
        let mut staged = fs_private::replace::StagedFile::create_new(&temp)?;
        let synced = match (|| {
            staged.write_all(&bytes)?;
            staged.sync()
        })() {
            Ok(synced) => synced,
            Err(error) => {
                let _ = fs::remove_file(&temp);
                self.invalidate_cache();
                return Err(error);
            }
        };
        if let Err(error) = commit_staged_rename(synced, &self.state_path) {
            let _ = fs::remove_file(&temp);
            self.invalidate_cache();
            return Err(error);
        }
        self.last_encoded_len = Some(bytes.len() as u64);
        self.last_disk_bytes = Some(bytes);
        Ok(())
    }
}

fn is_active_journal(
    journal: &Journal,
    active_name: Option<&str>,
    last_writer: Option<u64>,
) -> bool {
    active_name == Some(journal.segment.as_str()) || last_writer == Some(journal.generation)
}

/// Why a journal's source could not be read this pass.
enum Unopened {
    /// Renamed, replaced or shortened; the next discovery reconciles it.
    Moved,
    /// Same identity and metadata, different head bytes.
    HeadChanged,
}

/// One discovery pass's view of the journals it has matched.
struct Scan {
    by_identity: std::collections::HashMap<(u64, u64), usize>,
    seen: Vec<bool>,
    changed: bool,
}

/// Filesystem identity from metadata, without opening the file. Windows
/// metadata does not expose it, so every source is opened there.
#[cfg(unix)]
fn metadata_identity(metadata: &fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    metadata
        .file_type()
        .is_file()
        .then(|| (metadata.dev(), metadata.ino()))
}

#[cfg(not(unix))]
fn metadata_identity(_metadata: &fs::Metadata) -> Option<(u64, u64)> {
    None
}

fn clear_staging(state_path: &Path) -> io::Result<()> {
    match fs::remove_file(state_path.with_extension("json.tmp")) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn append_gap(state: &mut State, gap: DeliveryGap) {
    let gaps = &mut state.gaps;
    if let Some(previous) = gaps.last_mut()
        && previous.generation == gap.generation
        && previous.segment == gap.segment
        && previous.reason == gap.reason
        && previous.end == Some(gap.start)
    {
        previous.end = gap.end;
    } else {
        gaps.push(gap);
    }
    state.cap_gaps();
}

fn retire_missing(state: &mut State, index: usize, was_active: bool) {
    let journal = &state.journals[index];
    if journal.prepared.is_some() || journal.acknowledged < journal.observed_len || was_active {
        let gap = DeliveryGap {
            generation: journal.generation,
            segment: journal.segment.clone(),
            start: journal
                .prepared
                .as_ref()
                .map_or(journal.acknowledged, |p| p.start),
            end: None,
            reason: GapReason::MissingSource,
        };
        append_gap(state, gap);
    }
    let journal = &mut state.journals[index];
    journal.prepared = None;
    journal.missing = true;
}

fn register_journal(
    state: &mut State,
    segment: String,
    (device, inode): (u64, u64),
    fingerprint: String,
    observed_len: u64,
    change_time: u64,
) -> io::Result<()> {
    let generation = state.next_generation;
    state.next_generation = generation
        .checked_add(1)
        .ok_or_else(|| invalid("generation exhausted"))?;
    state.journals.push(Journal {
        generation,
        segment,
        device,
        inode,
        fingerprint,
        fingerprint_len: observed_len.min(FINGERPRINT_BYTES as u64) as u8,
        observed_len,
        change_time,
        ..Journal::default()
    });
    Ok(())
}

fn validate_state(state: &State, active_name: &str) -> io::Result<()> {
    if state.version != STATE_VERSION
        || state.destination.is_empty()
        || state.destination.len() > 256
        || state.next_generation == 0
    {
        return Err(invalid("incompatible delivery cursor"));
    }
    let mut generations = std::collections::HashSet::with_capacity(state.journals.len());
    let mut identities = std::collections::HashSet::with_capacity(state.journals.len());
    let stem = active_name
        .strip_suffix(".jsonl")
        .ok_or_else(|| invalid("invalid recorder name"))?;
    for j in &state.journals {
        let valid_name = j.segment == active_name || sealed_index(stem, &j.segment).is_some();
        if !generations.insert(j.generation)
            || (!j.missing && !identities.insert((j.device, j.inode)))
            || j.generation >= state.next_generation
            || !valid_name
            || j.fingerprint_len as usize > FINGERPRINT_BYTES
            || (j.fingerprint_len == 0) != j.fingerprint.is_empty()
            || (!j.fingerprint.is_empty()
                && !(valid_digest(&j.fingerprint)
                    || (j.fingerprint.len() == COMPACT_FINGERPRINT_HEX
                        && j.fingerprint.bytes().all(|b| b.is_ascii_hexdigit()))))
            || j.acknowledged > j.observed_len
            || j.prepared.as_ref().is_some_and(|p| {
                p.start != j.acknowledged
                    || p.end <= p.start
                    || p.end > j.observed_len
                    || p.end - p.start > MAX_BATCH_BYTES as u64
                    || usize::from(p.records) > MAX_RECORDS
                    || !valid_digest(&p.digest)
            })
            || j.split_records
                .is_some_and(|limit| limit == 0 || usize::from(limit) > MAX_RECORDS)
            || j.split_records.is_some() != j.split_until.is_some()
        {
            return Err(invalid("corrupt delivery cursor"));
        }
    }
    // A gap may outlive its journal: overflow shedding drops the journal and
    // keeps only the loss record.
    for gap in &state.gaps {
        if gap.generation >= state.next_generation || gap.end.is_some_and(|end| end <= gap.start) {
            return Err(invalid("corrupt delivery gaps"));
        }
    }
    Ok(())
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn sealed_sources(parent: &Path, stem: &str) -> io::Result<Vec<(u32, String)>> {
    let mut segments = Vec::new();
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if let Some(index) = sealed_index(stem, &name) {
            segments.push((index, name));
        }
    }
    // Numeric order: the recorder keeps counting past seg999999.
    segments.sort_unstable_by_key(|(index, _)| *index);
    Ok(segments)
}

#[cfg(test)]
fn source_paths(active: &Path) -> io::Result<Vec<PathBuf>> {
    let parent = active.parent().unwrap_or(Path::new("."));
    let name = active
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| invalid("invalid source path"))?;
    let stem = name
        .strip_suffix(".jsonl")
        .ok_or_else(|| invalid("invalid source path"))?;
    let mut segments: Vec<PathBuf> = sealed_sources(parent, stem)?
        .into_iter()
        .map(|(_, filename)| parent.join(filename))
        .collect();
    if active.exists() {
        segments.push(active.to_owned());
    }
    Ok(segments)
}

/// Read an inode identity without following a symlink. The caller must keep
/// the source excluded from writers through the subsequent expiry operation.
pub fn source_identity(path: &Path) -> io::Result<(u64, u64)> {
    file_identity(&open_source(path)?)
}

fn open_source(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        // Open a symlink itself (like O_NOFOLLOW); the is_file check rejects it.
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(invalid("source is not a regular file"));
    }
    Ok(file)
}

fn read_private_file(path: &Path) -> io::Result<Vec<u8>> {
    let file = open_source(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_STATE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_STATE_BYTES {
        return Err(invalid("delivery cursor exceeds size limit"));
    }
    Ok(bytes)
}

#[cfg(test)]
fn load_state(path: &Path, destination: &str, active_name: &str) -> io::Result<State> {
    load_state_from_bytes(&read_private_file(path)?, destination, active_name)
}

fn load_state_from_bytes(bytes: &[u8], destination: &str, active_name: &str) -> io::Result<State> {
    let state = decode_state(bytes, active_name)?;
    if state.destination != destination || state.source != active_name {
        return Err(invalid("incompatible delivery cursor"));
    }
    validate_state(&state, active_name)?;
    Ok(state)
}

/// Parse either cursor version into the in-memory form, where every source,
/// including a compact sealed one, is a `Journal` ordered by generation.
/// `fallback_source` names a version 1 cursor's source, which it did not store.
fn decode_state(bytes: &[u8], fallback_source: &str) -> io::Result<State> {
    let mut state: State =
        serde_json::from_slice(bytes).map_err(|_| invalid("corrupt delivery cursor"))?;
    match state.version {
        1 if state.source.is_empty() && state.sealed.is_empty() => {
            state.source = fallback_source.to_owned();
        }
        STATE_VERSION if !state.source.is_empty() => {}
        _ => return Err(invalid("incompatible delivery cursor")),
    }
    state.version = STATE_VERSION;
    // 0.15.0 blocked a journal for good on a receiver rejection or a `409`.
    // Resume it from its prepared range; a new rejection now splits the
    // batch, and a `409` is retried.
    for journal in &mut state.journals {
        if matches!(
            journal.blocked.as_deref(),
            Some(LEGACY_REJECTION_BLOCK | LEGACY_PARTIAL_BLOCK)
        ) {
            journal.blocked = None;
        }
    }
    let stem = state
        .source
        .strip_suffix(".jsonl")
        .ok_or_else(|| invalid("corrupt delivery cursor"))?;
    for SealedEntry(generation, index, device, inode, len, delivered, change_time, prefix) in
        std::mem::take(&mut state.sealed)
    {
        if len == 0 || prefix.len() != COMPACT_FINGERPRINT_HEX {
            return Err(invalid("corrupt delivery cursor"));
        }
        state.journals.push(Journal {
            generation,
            segment: segment_name(stem, index),
            device,
            inode,
            fingerprint: prefix,
            fingerprint_len: len.min(FINGERPRINT_BYTES as u64) as u8,
            observed_len: len,
            acknowledged: if delivered { len } else { 0 },
            change_time,
            ..Journal::default()
        });
    }
    state.journals.sort_by_key(|journal| journal.generation);
    // A version 1 cursor kept every gap; cap it before anything is published.
    state.cap_gaps();
    Ok(state)
}

#[derive(Serialize)]
struct SealedEntryRef<'a>(u64, u32, u64, u64, u64, bool, u64, &'a str);

#[derive(Serialize)]
struct EncodedState<'a> {
    version: u8,
    destination: &'a str,
    source: &'a str,
    next_generation: u64,
    journals: Vec<&'a Journal>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    sealed: Vec<SealedEntryRef<'a>>,
    gaps: &'a [DeliveryGap],
    #[serde(skip_serializing_if = "is_zero")]
    dropped_gaps: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    overflow_floor: Option<u32>,
    #[serde(skip_serializing_if = "is_zero")]
    overflow_floor_change_time: u64,
}

fn build_encoded_state(state: &State) -> io::Result<EncodedState<'_>> {
    let stem = state
        .source
        .strip_suffix(".jsonl")
        .ok_or_else(|| invalid("invalid recorder name"))?;
    let mut journals = Vec::new();
    let mut sealed = Vec::with_capacity(state.journals.len());
    for journal in &state.journals {
        match compact_index(stem, &state.source, journal) {
            Some(index) => sealed.push(SealedEntryRef(
                journal.generation,
                index,
                journal.device,
                journal.inode,
                journal.observed_len,
                journal.acknowledged == journal.observed_len,
                journal.change_time,
                &journal.fingerprint[..COMPACT_FINGERPRINT_HEX],
            )),
            None => journals.push(journal),
        }
    }
    Ok(EncodedState {
        version: state.version,
        destination: &state.destination,
        source: &state.source,
        next_generation: state.next_generation,
        journals,
        sealed,
        gaps: &state.gaps,
        dropped_gaps: state.dropped_gaps,
        overflow_floor: state.overflow_floor,
        overflow_floor_change_time: state.overflow_floor_change_time,
    })
}

/// The on-disk form: idle sealed sources leave the journal list for one
/// compact row each, so retained history costs tens of bytes per file.
fn encode_state(state: &State) -> io::Result<Vec<u8>> {
    let encoded = build_encoded_state(state)?;
    let capacity =
        256 + encoded.sealed.len() * 80 + encoded.journals.len() * 320 + encoded.gaps.len() * 160;
    let mut out = Vec::with_capacity(capacity);
    serde_json::to_writer(&mut out, &encoded).map_err(io::Error::other)?;
    Ok(out)
}

/// Exact serialized byte length of `encode_state(state)`, without allocating
/// the output buffer.
fn encoded_state_len(state: &State) -> io::Result<u64> {
    struct ByteCounter(u64);

    impl Write for ByteCounter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0 = self.0.saturating_add(buf.len() as u64);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let encoded = build_encoded_state(state)?;
    let mut counter = ByteCounter(0);
    serde_json::to_writer(&mut counter, &encoded).map_err(io::Error::other)?;
    Ok(counter.0)
}

/// Conservative upper bound on `encode_state(state).len()`, used to skip
/// serialization altogether when the cursor is well below its shedding target.
fn max_encoded_state_bytes(state: &State) -> u64 {
    let Some(stem) = state.source.strip_suffix(".jsonl") else {
        return u64::MAX;
    };
    let mut total = 256u64
        .saturating_add((state.destination.len() as u64).saturating_mul(6))
        .saturating_add((state.source.len() as u64).saturating_mul(6));
    for journal in &state.journals {
        if compact_index(stem, &state.source, journal).is_some() {
            total = total.saturating_add(144);
        } else {
            let blocked_len = journal.blocked.as_deref().map_or(0, str::len) as u64;
            let row = 512u64
                .saturating_add((journal.segment.len() as u64).saturating_mul(6))
                .saturating_add((journal.fingerprint.len() as u64).saturating_mul(6))
                .saturating_add(blocked_len.saturating_mul(6));
            total = total.saturating_add(row);
        }
    }
    for gap in &state.gaps {
        let row = 160u64.saturating_add((gap.segment.len() as u64).saturating_mul(6));
        total = total.saturating_add(row);
    }
    total
}

fn u64_decimal_len(value: u64) -> u64 {
    if value == 0 {
        1
    } else {
        u64::from(value.ilog10()) + 1
    }
}

/// Lower bound on the serialized bytes removed when dropping one sealed entry.
fn sealed_entry_encoded_len(
    generation: u64,
    index: u32,
    device: u64,
    inode: u64,
    len: u64,
    delivered: bool,
    change_time: u64,
) -> u64 {
    u64_decimal_len(generation)
        + u64_decimal_len(u64::from(index))
        + u64_decimal_len(device)
        + u64_decimal_len(inode)
        + u64_decimal_len(len)
        + if delivered { 4 } else { 5 }
        + u64_decimal_len(change_time)
        + COMPACT_FINGERPRINT_HEX as u64
        + 11
}

/// A sealed source with nothing in flight: unread, or fully acknowledged.
/// Its segment name must round-trip through the index alone.
fn compact_index(stem: &str, active_name: &str, journal: &Journal) -> Option<u32> {
    if journal.missing
        || journal.prepared.is_some()
        || journal.blocked.is_some()
        || journal.split_records.is_some()
        || journal.observed_len == 0
        || journal.fingerprint.len() < COMPACT_FINGERPRINT_HEX
        || journal.fingerprint_len as u64 != journal.observed_len.min(FINGERPRINT_BYTES as u64)
        || journal.segment == active_name
        || (journal.acknowledged != 0 && journal.acknowledged != journal.observed_len)
    {
        return None;
    }
    canonical_sealed_index(stem, &journal.segment)
}

/// Index of a recorder segment name only when it round-trips identically
/// through `segment_name` (6 digits, or >6 digits without a leading zero).
fn canonical_sealed_index(stem: &str, name: &str) -> Option<u32> {
    let digits = name
        .strip_prefix(stem)?
        .strip_prefix("-seg")?
        .strip_suffix(".jsonl")?;
    if digits.len() < 6
        || (digits.len() > 6 && digits.starts_with('0'))
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    digits.parse().ok()
}

/// Index of a recorder segment name. The recorder pads to six digits and
/// keeps counting past 999999.
fn sealed_index(stem: &str, name: &str) -> Option<u32> {
    let digits = name
        .strip_prefix(stem)?
        .strip_prefix("-seg")?
        .strip_suffix(".jsonl")?;
    if digits.len() < 6 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// A compact entry keeps only a prefix of its head fingerprint. An empty
/// stored fingerprint is a version 1 journal that never recorded one.
fn fingerprint_matches(stored: &str, computed: &str) -> bool {
    stored.is_empty() || computed.starts_with(stored)
}

/// Inode change time on Unix: every write or metadata change moves it, and
/// unlike the modification time, `touch`, `cp -p` or `rsync -t` cannot set it
/// back. Elsewhere the modification time is the best available signal.
#[cfg(unix)]
fn change_time_ns(metadata: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    u64::try_from(metadata.ctime())
        .ok()
        .and_then(|seconds| seconds.checked_mul(1_000_000_000))
        .and_then(|ns| ns.checked_add(u64::try_from(metadata.ctime_nsec()).ok()?))
        .unwrap_or(0)
}

#[cfg(not(unix))]
fn change_time_ns(metadata: &fs::Metadata) -> u64 {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |elapsed| {
            elapsed.as_nanos().try_into().unwrap_or(u64::MAX)
        })
}

fn segment_name(stem: &str, index: u32) -> String {
    format!("{stem}-seg{index:06}.jsonl")
}

/// Flush a source's bytes before publishing a range that depends on them.
#[cfg(unix)]
fn sync_source(file: &File) -> io::Result<()> {
    file.sync_all()
}

/// FlushFileBuffers needs write access, which the read-only source handle
/// lacks. Reopen the same file object (not the path, so a concurrent rotation
/// cannot swap it) with write access for the flush only.
#[cfg(windows)]
fn sync_source(file: &File) -> io::Result<()> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle};

    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;
    const INVALID_HANDLE_VALUE: isize = -1;
    unsafe extern "system" {
        fn ReOpenFile(
            file: *mut std::ffi::c_void,
            access: u32,
            share: u32,
            flags: u32,
        ) -> *mut std::ffi::c_void;
    }
    // SAFETY: the source handle is valid for the call; ReOpenFile returns a
    // new owned handle, which `File` closes on drop.
    let handle = unsafe {
        ReOpenFile(
            file.as_raw_handle().cast(),
            GENERIC_WRITE,
            FILE_SHARE_ALL,
            0,
        )
    };
    if handle as isize == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    unsafe { File::from_raw_handle(handle.cast()) }.sync_all()
}

fn file_identity_and_metadata(file: &File) -> io::Result<(u64, u64, u64, u64)> {
    let meta = file.metadata()?;
    let (device, inode) = match metadata_identity(&meta) {
        Some(identity) => identity,
        None => file_identity(file)?,
    };
    Ok((device, inode, meta.len(), change_time_ns(&meta)))
}

#[cfg(unix)]
fn file_identity(file: &File) -> io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata()?;
    Ok((meta.dev(), meta.ino()))
}

/// Volume serial and 64-bit file index, the Windows analogue of dev/inode.
/// NTFS file indexes are unique per volume; ReFS may need the 128-bit
/// FILE_ID_INFO instead, which the journal's u64 inode field cannot hold.
#[cfg(windows)]
fn file_identity(file: &File) -> io::Result<(u64, u64)> {
    use std::os::windows::io::AsRawHandle;

    #[repr(C)]
    #[derive(Default)]
    struct ByHandleFileInformation {
        attributes: u32,
        times: [u32; 6],
        volume_serial: u32,
        size_high: u32,
        size_low: u32,
        links: u32,
        index_high: u32,
        index_low: u32,
    }
    unsafe extern "system" {
        fn GetFileInformationByHandle(
            file: *mut std::ffi::c_void,
            info: *mut ByHandleFileInformation,
        ) -> i32;
    }
    let mut info = ByHandleFileInformation::default();
    // SAFETY: the handle is owned by `file` and outlives the call; `info`
    // matches BY_HANDLE_FILE_INFORMATION's layout.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle().cast(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let index = (u64::from(info.index_high) << 32) | u64::from(info.index_low);
    Ok((u64::from(info.volume_serial), index))
}

/// Replace `target` with the fully synced `synced`; this is the cursor's
/// commit point, so the rename itself must be durable before returning.
#[cfg(unix)]
fn commit_staged_rename(synced: fs_private::replace::SyncedFile, target: &Path) -> io::Result<()> {
    synced.rename(target)?.sync_dir()
}

/// Durably move an already-existing file onto `target`.
#[cfg(unix)]
fn commit_existing_rename(from: &Path, target: &Path) -> io::Result<()> {
    fs_private::replace::rename_existing(from, target)?.sync_dir()
}

/// Windows cannot fsync a directory; MOVEFILE_WRITE_THROUGH returns only
/// after the rename is flushed to disk.
#[cfg(windows)]
fn commit_staged_rename(synced: fs_private::replace::SyncedFile, target: &Path) -> io::Result<()> {
    commit_existing_rename(synced.path(), target)
}

/// Windows cannot fsync a directory; MOVEFILE_WRITE_THROUGH returns only
/// after the rename is flushed to disk.
#[cfg(windows)]
fn commit_existing_rename(from: &Path, target: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    unsafe extern "system" {
        fn MoveFileExW(from: *const u16, to: *const u16, flags: u32) -> i32;
    }
    let wide = |path: &Path| -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    };
    let (from, to) = (wide(from), wide(target));
    // SAFETY: both buffers are NUL-terminated UTF-16 paths that outlive the call.
    let flags = MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH;
    if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), flags) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn fingerprint(file: &mut File, len: usize) -> io::Result<String> {
    if len == 0 {
        return Ok(String::new());
    }
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = vec![0; len];
    file.read_exact(&mut bytes)?;
    Ok(digest(&bytes))
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn read_range(file: &mut File, start: u64, end: u64) -> io::Result<Vec<u8>> {
    if end <= start || end - start > MAX_BATCH_BYTES as u64 {
        return Err(invalid("invalid prepared range"));
    }
    file.seek(SeekFrom::Start(start))?;
    let mut bytes = vec![0; (end - start) as usize];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// Sequential, bounded-memory line reader over a pre-positioned journal file
/// slice `[start, limit)`. Keeps one 4 KiB read-ahead buffer across records in
/// a batch so short lines do not reread overlapping tails or seek backwards.
struct BoundedLineReader<R> {
    reader: R,
    position: u64,
    limit: u64,
    buffer: [u8; 4096],
    buf_start: usize,
    buf_end: usize,
}

impl<R: Read> BoundedLineReader<R> {
    fn new(reader: R, start: u64, limit: u64) -> Self {
        Self {
            reader,
            position: start,
            limit,
            buffer: [0u8; 4096],
            buf_start: 0,
            buf_end: 0,
        }
    }

    fn position(&self) -> u64 {
        self.position
    }

    fn read_line(&mut self) -> io::Result<(Vec<u8>, u64, bool, bool)> {
        let mut bytes = Vec::new();
        let mut oversized = false;
        while self.position < self.limit {
            if self.buf_start == self.buf_end {
                let remaining = ((self.limit - self.position) as usize).min(self.buffer.len());
                let count = self.reader.read(&mut self.buffer[..remaining])?;
                if count == 0 {
                    break;
                }
                self.buf_start = 0;
                self.buf_end = count;
            }
            let available = &self.buffer[self.buf_start..self.buf_end];
            let newline = available.iter().position(|b| *b == b'\n');
            let used = newline.map_or(available.len(), |index| index + 1);
            if !oversized && bytes.len() + used <= MAX_LINE_BYTES {
                bytes.extend_from_slice(&available[..used]);
            } else {
                oversized = true;
            }
            self.buf_start += used;
            self.position += used as u64;
            if newline.is_some() {
                return Ok((bytes, self.position, true, oversized));
            }
        }
        Ok((bytes, self.position, false, oversized))
    }
}

fn valid_event(line: &[u8]) -> bool {
    let Some(body) = line.strip_suffix(b"\n") else {
        return false;
    };
    V5Record::from_json(body).is_ok()
}

fn checked_bodies(bytes: &[u8]) -> io::Result<Vec<Vec<u8>>> {
    let mut bodies = Vec::new();
    for line in bytes.split_inclusive(|b| *b == b'\n') {
        if !valid_event(line) {
            return Err(invalid("prepared range contains invalid record"));
        }
        bodies.push(line.to_vec());
    }
    if bodies.is_empty() || bodies.len() > MAX_RECORDS {
        return Err(invalid("invalid prepared record count"));
    }
    Ok(bodies)
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "test fixtures create files, directories and sockets under temporary directories"
)]
mod tests {
    use super::*;
    use crate::audit::{
        AuditEventKind, AuditRecord, ForensicRecorder, JsonlRecorder, default_v5_jsonl_path,
    };
    use crate::v5::{BuildProfile, Platform, Producer};

    const TEST_ENGINE_ID: &str = "0123456789abcdef0123456789abcdef";

    fn open_test_recorder(path: &Path) -> JsonlRecorder {
        JsonlRecorder::open_v5_with_account_ref(
            path,
            TEST_ENGINE_ID.into(),
            None,
            Producer {
                mdk_revision: None,
                build_profile: BuildProfile::Debug,
                platform: Platform::Other,
                host_build: None,
            },
        )
        .unwrap()
    }
    use tempfile::TempDir;

    #[derive(Default)]
    struct FakeReceiver {
        next: Option<ReceiverResult>,
        batches: Vec<DeliveryBatch>,
    }

    impl TestAuditReceiver for FakeReceiver {
        fn send(&mut self, batch: &DeliveryBatch) -> ReceiverResult {
            self.batches.push(batch.clone());
            self.next.take().unwrap_or(ReceiverResult::Complete)
        }
    }

    fn record(recorder: &JsonlRecorder, label: &str) {
        recorder.record(AuditRecord::new(
            None,
            AuditEventKind::SendEntry {
                intent_kind: label.into(),
            },
        ));
    }

    fn setup() -> (TempDir, PathBuf, PathBuf, JsonlRecorder) {
        let dir = TempDir::new().unwrap();
        let active = default_v5_jsonl_path(dir.path(), TEST_ENGINE_ID);
        let state_dir = dir.path().join("delivery");
        let recorder = open_test_recorder(&active);
        (dir, active, state_dir, recorder)
    }

    fn drain(worker: &mut LocalAuditDelivery, sink: &mut FakeReceiver) {
        for _ in 0..2000 {
            match worker.run_once(sink).unwrap() {
                DeliveryStep::Idle => return,
                DeliveryStep::Accepted | DeliveryStep::Gap => {}
                other => panic!("unexpected delivery step: {other:?}"),
            }
        }
        panic!("delivery did not drain");
    }

    fn prepared_batch(worker: &mut LocalAuditDelivery) -> DeliveryBatch {
        match worker.prepare_once().unwrap() {
            Preparation::Batch(batch) => batch,
            Preparation::Step(step) => panic!("expected a batch, got {step:?}"),
        }
    }

    #[track_caller]
    fn assert_closed_source_expired(source: &Path, state_dir: &Path) {
        assert!(
            crate::NoopRecorder
                .expire_file_before(source, u64::MAX, &mut |p| retention::expire_closed_source(
                    p, state_dir
                ))
                .unwrap()
        );
    }

    #[track_caller]
    fn retry_first_batch(worker: &mut LocalAuditDelivery) -> FakeReceiver {
        first_attempt(worker, ReceiverResult::Retryable, DeliveryStep::Retryable)
    }

    fn complete(worker: &mut LocalAuditDelivery, batch: &DeliveryBatch, expected: DeliveryStep) {
        assert_eq!(
            worker
                .finish(&batch.token, ReceiverResult::Complete)
                .unwrap(),
            expected
        );
    }

    fn assert_step(worker: &mut LocalAuditDelivery, expected: DeliveryStep) {
        assert_eq!(worker.prepare_once().unwrap(), Preparation::Step(expected));
    }

    fn open_drained(active: &Path, state_dir: &Path) -> (LocalAuditDelivery, FakeReceiver) {
        let mut worker = LocalAuditDelivery::open(active, state_dir, "receiver-A").unwrap();
        let mut sink = FakeReceiver::default();
        drain(&mut worker, &mut sink);
        (worker, sink)
    }

    #[track_caller]
    fn first_attempt(
        worker: &mut LocalAuditDelivery,
        result: ReceiverResult,
        step: DeliveryStep,
    ) -> FakeReceiver {
        let mut sink = FakeReceiver {
            next: Some(result),
            ..Default::default()
        };
        assert_eq!(worker.run_once(&mut sink).unwrap(), step);
        sink
    }

    fn overwrite_byte(path: &Path, offset: u64) -> File {
        let mut file = OpenOptions::new().write(true).open(path).unwrap();
        file.seek(SeekFrom::Start(offset)).unwrap();
        file.write_all(b"X").unwrap();
        file.sync_all().unwrap();
        file
    }

    fn assert_missing(worker: &LocalAuditDelivery, start: u64) {
        let gap = &worker.gaps()[0];
        assert_eq!(gap.reason, GapReason::MissingSource);
        assert_eq!(gap.start, start);
        assert_eq!(gap.end, None);
    }

    #[test]
    fn prepare_survives_restart_and_missing_ack_replays_identical_bodies() {
        let (_dir, active, state_dir, recorder) = setup();
        record(&recorder, "one");
        let original = fs::read(&active).unwrap();
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        let first = prepared_batch(&mut worker);
        assert_eq!(first.bodies.concat(), original);
        drop(worker);

        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        let replay = prepared_batch(&mut worker);
        assert_eq!(replay.token, first.token);
        assert_eq!(replay.bodies, first.bodies);
        assert_eq!(worker.state.journals[0].acknowledged, 0);

        let mut receiver = FakeReceiver::default();
        assert!(matches!(receiver.send(&first), ReceiverResult::Complete));
        // The acknowledgement is lost. A duplicate-safe receiver may see the
        // same original rows again before the cursor can move.
        let duplicate = prepared_batch(&mut worker);
        assert_eq!(duplicate.token, first.token);
        assert_eq!(duplicate.bodies, first.bodies);
        assert!(matches!(
            receiver.send(&duplicate),
            ReceiverResult::Complete
        ));
        complete(&mut worker, &duplicate, DeliveryStep::Accepted);
        assert_eq!(receiver.batches[0].bodies, receiver.batches[1].bodies);
        assert_eq!(worker.state.journals[0].acknowledged, first.token.end());
        assert_step(&mut worker, DeliveryStep::Idle);
        record(&recorder, "two");
        let next = prepared_batch(&mut worker);
        assert_eq!(next.token.generation(), first.token.generation());
        complete(&mut worker, &first, DeliveryStep::Stale);
        assert_eq!(worker.state.journals[0].acknowledged, first.token.end());
        complete(&mut worker, &next, DeliveryStep::Accepted);
    }

    #[test]
    fn completion_uses_owned_originals_after_source_changes() {
        let (_dir, active, state_dir, recorder) = setup();
        record(&recorder, "one");
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        let batch = prepared_batch(&mut worker);
        let originals = batch.bodies.clone();
        let _file = overwrite_byte(&active, 250);
        let mut receiver = FakeReceiver::default();
        assert!(matches!(receiver.send(&batch), ReceiverResult::Complete));
        assert_eq!(receiver.batches[0].bodies, originals);
        complete(&mut worker, &batch, DeliveryStep::Accepted);
        assert_eq!(worker.state.journals[0].acknowledged, batch.token.end());
    }

    #[test]
    fn stale_generation_and_destination_completions_cannot_advance_cursor() {
        let (_dir, active, state_dir, recorder) = setup();
        record(&recorder, "one");
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        let old = prepared_batch(&mut worker);
        let other_state = state_dir.with_file_name("other-delivery");
        let mut other = LocalAuditDelivery::open(&active, &other_state, "receiver-B").unwrap();
        let other_batch = prepared_batch(&mut other);
        assert_ne!(other_batch.token.destination(), old.token.destination());
        assert_eq!(
            other_batch.token,
            DeliveryToken {
                destination: other_batch.token.destination.clone(),
                ..old.token.clone()
            }
        );
        complete(&mut other, &old, DeliveryStep::Stale);
        assert_eq!(other.state.journals[0].acknowledged, 0);
        complete(&mut other, &other_batch, DeliveryStep::Accepted);

        recorder.rotate().unwrap();
        record(&recorder, "new");
        assert_step(&mut worker, DeliveryStep::Gap);
        let current = prepared_batch(&mut worker);
        assert_ne!(old.token.generation(), current.token.generation());
        complete(&mut worker, &old, DeliveryStep::Stale);
        assert_eq!(worker.state.journals[1].acknowledged, 0);

        complete(&mut worker, &current, DeliveryStep::Accepted);
    }

    #[test]
    fn late_completion_refreshes_generation_changed_by_another_owner() {
        let (_dir, active, state_dir, recorder) = setup();
        record(&recorder, "first");
        let mut first_owner = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        let old = prepared_batch(&mut first_owner);
        let mut next_owner = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        recorder.rotate().unwrap();
        record(&recorder, "second");
        assert_step(&mut next_owner, DeliveryStep::Gap);
        let current = prepared_batch(&mut next_owner);
        complete(&mut first_owner, &old, DeliveryStep::Stale);
        assert_eq!(first_owner.state.journals[1].acknowledged, 0);
        complete(&mut next_owner, &current, DeliveryStep::Accepted);
    }

    #[test]
    fn prepared_batch_is_owned_after_worker_and_source_are_gone() {
        let (_dir, active, state_dir, recorder) = setup();
        record(&recorder, "one");
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        let batch = prepared_batch(&mut worker);
        drop(worker);
        drop(recorder);
        fs::remove_file(&active).unwrap();
        let originals = batch.bodies.clone();
        let sent = std::thread::spawn(move || {
            let mut receiver = FakeReceiver::default();
            assert!(matches!(receiver.send(&batch), ReceiverResult::Complete));
            receiver.batches.remove(0).bodies
        })
        .join()
        .unwrap();
        assert_eq!(sent, originals);
    }

    #[test]
    fn real_recorder_append_retry_restart_and_ack_preserve_original_lines() {
        let (_dir, active, state_dir, recorder) = setup();
        record(&recorder, "one");
        let original = fs::read(&active).unwrap();
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        let mut sink = retry_first_batch(&mut worker);
        let first = sink.batches[0].clone();
        assert_eq!(first.bodies.concat(), original);
        drop(worker);

        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Accepted);
        assert_eq!(sink.batches[1].bodies, first.bodies);
        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Idle);
        record(&recorder, "two");
        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Accepted);
        assert_eq!(sink.batches[2].token.start(), first.token.end());
        assert_eq!(
            sink.batches[2].bodies.concat(),
            fs::read(&active).unwrap()[first.token.end() as usize..]
        );
        assert!(LocalAuditDelivery::open(&active, &state_dir, "receiver-B").is_err());
    }

    #[test]
    fn same_inode_changed_prepared_range_is_a_visible_gap_then_later_rows_continue() {
        let (_dir, active, state_dir, recorder) = setup();
        record(&recorder, "one");
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        let mut sink = retry_first_batch(&mut worker);
        let prepared_end = sink.batches[0].token.end();
        // Rewrite a byte beyond the 192-byte head fingerprint, preserving inode
        // and length. The range digest must catch the change before any send.
        let _file = overwrite_byte(&active, 250);
        drop(worker);
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Gap);
        assert_eq!(sink.batches.len(), 1);
        assert_eq!(worker.gaps()[0].reason, GapReason::ChangedPreparedRange);
        assert_eq!(worker.gaps()[0].end, Some(prepared_end));
        record(&recorder, "later");
        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Accepted);
        assert_eq!(sink.batches[1].token.start(), prepared_end);
    }

    #[test]
    fn changed_head_retires_prepared_generation_with_visible_missing_gap() {
        let (_dir, active, state_dir, recorder) = setup();
        record(&recorder, "one");
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        let mut sink = retry_first_batch(&mut worker);
        let _file = overwrite_byte(&active, 1);
        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Gap);
        assert_eq!(sink.batches.len(), 1);
        assert_missing(&worker, 0);
        assert!(worker.state.journals[0].missing);
        assert!(worker.state.journals[0].prepared.is_none());
        assert_eq!(worker.state.journals.len(), 2);
        assert_ne!(
            worker.state.journals[0].generation,
            worker.state.journals[1].generation
        );
        drop(worker);
        let worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        assert!(worker.blocked().is_empty());
        assert_eq!(worker.gaps()[0].reason, GapReason::MissingSource);
        assert!(worker.state.journals[0].missing);
    }

    #[test]
    fn reused_inode_number_after_clear_retires_old_unaccepted_bytes() {
        let (_dir, active, state_dir, recorder) = setup();
        record(&recorder, "old_unaccepted");
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        let old_generation = worker.state.journals[0].generation;
        // Inode reuse is filesystem-dependent. Force the observed identity to
        // match the replacement after a real recorder clear to model reuse.
        recorder.rotate().unwrap();
        record(&recorder, "new_generation");
        let identity = file_identity(&File::open(&active).unwrap()).unwrap();
        worker.state.journals[0].device = identity.0;
        worker.state.journals[0].inode = identity.1;
        worker.publish().unwrap();
        let mut sink = FakeReceiver::default();
        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Gap);
        assert_missing(&worker, 0);
        assert!(worker.state.journals[0].missing);
        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Accepted);
        assert_ne!(sink.batches[0].token.generation(), old_generation);
        assert_eq!(sink.batches[0].bodies.concat(), fs::read(&active).unwrap());
    }

    #[test]
    fn torn_active_tail_waits_and_bad_line_skips_only_its_extent() {
        let (_dir, active, state_dir, recorder) = setup();
        let (mut worker, mut sink) = open_drained(&active, &state_dir);
        let prior_end = fs::metadata(&active).unwrap().len();
        let mut file = OpenOptions::new().append(true).open(&active).unwrap();
        file.write_all(b"{broken").unwrap();
        assert_eq!(
            worker.run_once(&mut sink).unwrap(),
            DeliveryStep::WaitingForWriter
        );
        assert!(worker.gaps().is_empty());
        file.write_all(b"}\n").unwrap();
        file.sync_all().unwrap();
        record(&recorder, "after_bad_line");
        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Gap);
        assert_eq!(worker.gaps()[0].start, prior_end);
        assert_eq!(worker.gaps()[0].end, Some(prior_end + 9));
        assert_eq!(worker.gaps()[0].reason, GapReason::InvalidRecord);
        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Accepted);
        assert_eq!(sink.batches.last().unwrap().token.start(), prior_end + 9);
    }

    #[test]
    fn adjacent_invalid_lines_coalesce_into_one_gap() {
        let (_dir, active, state_dir, _recorder) = setup();
        let (mut worker, mut sink) = open_drained(&active, &state_dir);
        let start = fs::metadata(&active).unwrap().len();
        let mut file = OpenOptions::new().append(true).open(&active).unwrap();
        file.write_all(b"bad-one\nbad-two\n").unwrap();
        file.sync_all().unwrap();
        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Gap);
        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Gap);
        assert_eq!(worker.gaps().len(), 1);
        assert_eq!(worker.gaps()[0].start, start);
        assert_eq!(worker.gaps()[0].end, Some(start + 16));
        assert_eq!(worker.gaps()[0].reason, GapReason::InvalidRecord);
    }

    #[test]
    fn ordinary_rows_use_more_than_eight_records_per_bounded_batch() {
        let (_dir, active, state_dir, recorder) = setup();
        for index in 0..120 {
            record(&recorder, &format!("row-{index}"));
        }
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        let mut sink = FakeReceiver::default();
        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Accepted);
        let first = &sink.batches[0];
        assert!(first.bodies.len() > 8);
        assert!(first.bodies.len() <= MAX_RECORDS);
        assert!(first.bodies.concat().len() <= MAX_BATCH_BYTES);
    }

    #[test]
    fn real_size_rotation_keeps_old_inode_and_drains_both_files() {
        let (_dir, active, state_dir, recorder) = setup();
        let (mut worker, mut sink) = open_drained(&active, &state_dir);
        for index in 0..7000 {
            record(&recorder, &format!("row-{index:05}"));
            if fs::read_dir(active.parent().unwrap())
                .unwrap()
                .any(|entry| {
                    entry
                        .unwrap()
                        .file_name()
                        .to_string_lossy()
                        .contains("-seg")
                })
            {
                break;
            }
        }
        let segment = source_paths(&active)
            .unwrap()
            .into_iter()
            .find(|p| p != &active)
            .expect("real recorder rotated");
        record(&recorder, "after_roll");
        drain(&mut worker, &mut sink);
        let sent: Vec<u8> = sink
            .batches
            .iter()
            .flat_map(|b| b.bodies.concat())
            .collect();
        let mut expected = fs::read(&segment).unwrap();
        expected.extend_from_slice(&fs::read(&active).unwrap());
        assert_eq!(sent, expected);
        assert!(worker.gaps().is_empty());
        assert_eq!(worker.state.journals.len(), 2);
        assert_eq!(
            worker.state.journals[0].segment,
            segment.file_name().unwrap().to_str().unwrap()
        );
    }

    #[test]
    fn partial_rejection_blocks_one_journal_and_corrupt_state_fails_closed() {
        let (_dir, active, state_dir, recorder) = setup();
        record(&recorder, "one");
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        first_attempt(&mut worker, ReceiverResult::Partial, DeliveryStep::Blocked);
        assert_eq!(worker.blocked(), vec![(1, PARTIAL_RECEIVER_BLOCK)]);
        assert_eq!(worker.state.journals[0].acknowledged, 0);
        drop(worker);
        let worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        assert_eq!(worker.blocked(), vec![(1, PARTIAL_RECEIVER_BLOCK)]);
        drop(worker);
        fs::write(state_dir.join("local-delivery.json"), b"broken").unwrap();
        assert!(LocalAuditDelivery::open(&active, &state_dir, "receiver-A").is_err());
    }

    /// Rejects every batch that contains a record labelled `bad`, as the
    /// receiver rejects a whole batch for one invalid record.
    #[derive(Default)]
    struct RejectingReceiver {
        accepted: Vec<Vec<u8>>,
        sends: usize,
    }

    impl TestAuditReceiver for RejectingReceiver {
        fn send(&mut self, batch: &DeliveryBatch) -> ReceiverResult {
            self.sends += 1;
            if batch
                .bodies
                .iter()
                .any(|body| body.windows(5).any(|w| w == b"\"bad\""))
            {
                return ReceiverResult::Permanent;
            }
            self.accepted.extend(batch.bodies.iter().cloned());
            ReceiverResult::Complete
        }
    }

    /// Seal `count` one-record segments beside `active`, numbered from
    /// `first`, as the recorder leaves them after rolls.
    fn seal_segments(
        recorder: &JsonlRecorder,
        active: &Path,
        first: u32,
        count: u32,
    ) -> Vec<PathBuf> {
        let line = recorded_line(recorder, active, "sealed");
        let stem = active.file_stem().unwrap().to_str().unwrap();
        (first..first + count)
            .map(|index| {
                let path = active.with_file_name(segment_name(stem, index));
                fs::write(&path, &line).unwrap();
                path
            })
            .collect()
    }

    fn acknowledge_all(worker: &mut LocalAuditDelivery) {
        for journal in &mut worker.state.journals {
            journal.acknowledged = journal.observed_len;
        }
        worker.publish().unwrap();
    }

    fn state_len(state_dir: &Path) -> u64 {
        fs::metadata(state_dir.join("local-delivery.json"))
            .unwrap()
            .len()
    }

    fn legacy_state(worker: &LocalAuditDelivery) -> serde_json::Value {
        let mut legacy = serde_json::to_value(&worker.state).unwrap();
        legacy["version"] = 1.into();
        legacy.as_object_mut().unwrap().remove("source");
        legacy
    }

    fn write_cursor(state_dir: &Path, value: &serde_json::Value) {
        fs::write(
            state_dir.join("local-delivery.json"),
            serde_json::to_vec(value).unwrap(),
        )
        .unwrap();
    }

    fn read_cursor(state_dir: &Path) -> Vec<u8> {
        fs::read(state_dir.join("local-delivery.json")).unwrap()
    }

    fn persisted_state(active: &Path, state_dir: &Path) -> State {
        load_state(
            &state_dir.join("local-delivery.json"),
            "receiver-A",
            active.file_name().unwrap().to_str().unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn thousands_of_retained_delivered_segments_keep_the_cursor_compact() {
        let (_dir, active, state_dir, recorder) = setup();
        seal_segments(&recorder, &active, 1, 5000);
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        acknowledge_all(&mut worker);
        // Version 1 kept ~320 bytes per retained file and wedged at ~3,250.
        assert!(
            state_len(&state_dir) < 5000 * 128,
            "{}",
            state_len(&state_dir)
        );
        record(&recorder, "after-history");
        let mut sink = FakeReceiver::default();
        drain(&mut worker, &mut sink);
        assert_eq!(sink.batches.len(), 1);
        assert!(
            sink.batches[0]
                .bodies
                .iter()
                .any(|body| body.windows(13).any(|w| w == b"after-history"))
        );
        assert!(worker.gaps().is_empty());
        assert!(state_len(&state_dir) < 5000 * 128);
    }

    #[test]
    fn segment_indexes_past_six_digits_are_delivered() {
        let (_dir, active, state_dir, recorder) = setup();
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        drain(&mut worker, &mut FakeReceiver::default());
        seal_segments(&recorder, &active, 999_999, 2);
        let mut sink = FakeReceiver::default();
        drain(&mut worker, &mut sink);
        let segments: Vec<_> = sink.batches.iter().map(|b| b.segment.clone()).collect();
        // Delivered in recorder order: generations follow the numeric index.
        let position = |suffix: &str| segments.iter().position(|s| s.ends_with(suffix)).unwrap();
        assert!(position("-seg999999.jsonl") < position("-seg1000000.jsonl"));
    }

    #[test]
    fn version_one_cursor_near_the_size_cap_upgrades_and_resumes() {
        let (_dir, active, state_dir, recorder) = setup();
        // Size the v1 cursor to this host's actual serialized row width:
        // Windows NTFS volume serials and 64-bit file indexes have more
        // decimal digits than typical Unix dev/ino values, so a fixed segment
        // count can cross MAX_STATE_BYTES on Windows (#4635).
        let encode_legacy = |state: &State| {
            let mut legacy = serde_json::to_value(state).unwrap();
            legacy["version"] = 1.into();
            legacy.as_object_mut().unwrap().remove("source");
            for journal in legacy["journals"].as_array_mut().unwrap() {
                journal.as_object_mut().unwrap().remove("change_time");
            }
            serde_json::to_vec(&legacy).unwrap()
        };
        let calibration = 10u32;
        seal_segments(&recorder, &active, 1, calibration);
        let sample = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        let row_bytes = encode_legacy(&sample.state).len() / sample.state.journals.len();
        drop(sample);
        // Target 15/16 of the cap (comfortably above 7/8 and strictly <= cap),
        // padding 4 bytes per row for 4-digit generation/index growth.
        let target_total = ((MAX_STATE_BYTES as usize * 15 / 16) / (row_bytes + 4)) as u32;
        let mut sealed = calibration;
        if target_total > sealed {
            seal_segments(&recorder, &active, sealed + 1, target_total - sealed);
            sealed = target_total;
        }
        loop {
            // Re-discover from scratch so `active` stays the final journal
            // behind all sealed segments, matching a fresh stalled device.
            fs::remove_file(state_dir.join("local-delivery.json")).unwrap();
            let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
            // The stalled device: most segments delivered, a backlog behind them.
            let backlog = worker.state.journals.len() - 10;
            for journal in &mut worker.state.journals[..backlog] {
                journal.acknowledged = journal.observed_len;
            }
            let legacy = encode_legacy(&worker.state);
            if legacy.len() as u64 > MAX_STATE_BYTES * 7 / 8 {
                assert!(
                    legacy.len() as u64 <= MAX_STATE_BYTES,
                    "v1 cursor must fit within MAX_STATE_BYTES ({} > {MAX_STATE_BYTES})",
                    legacy.len()
                );
                drop(worker);
                fs::write(state_dir.join("local-delivery.json"), legacy).unwrap();
                break;
            }
            drop(worker);
            seal_segments(&recorder, &active, sealed + 1, 50);
            sealed += 50;
        }
        record(&recorder, "after-upgrade");
        let (worker, sink) = open_drained(&active, &state_dir);
        // Nine backlog segments, then the active file with its new record.
        assert_eq!(sink.batches.len(), 10);
        assert!(worker.gaps().is_empty());
        // Windows file ids make each compact row larger than on Unix.
        assert!(state_len(&state_dir) < MAX_STATE_BYTES / 2);
        let reopened = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        assert_eq!(reopened.state.version, STATE_VERSION);
    }

    #[test]
    fn full_cursor_sheds_oldest_segments_and_keeps_delivering() {
        let (_dir, active, state_dir, recorder) = setup();
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        drain(&mut worker, &mut FakeReceiver::default());
        worker.state_limit = 64 * 1024;
        let old = seal_segments(&recorder, &active, 1, 2000);
        let mut sink = FakeReceiver::default();
        drain(&mut worker, &mut sink);
        assert!(state_len(&state_dir) <= 64 * 1024);
        let floor = worker.state.overflow_floor.unwrap();
        let overflow: Vec<_> = worker
            .gaps()
            .iter()
            .filter(|gap| gap.reason == GapReason::CursorOverflow)
            .collect();
        assert!(!overflow.is_empty());
        let retained = &old[floor as usize..];
        assert!(!retained.is_empty());
        let mut sent: Vec<_> = sink
            .batches
            .iter()
            .filter(|batch| batch.segment != worker.state.source)
            .map(|batch| batch.segment.as_str())
            .collect();
        sent.sort_unstable();
        assert!(
            sent.into_iter().eq(retained.iter().map(|path| path
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()))
        );
        // Every untracked segment above the floor was still delivered once.
        let delivered = sink.batches.len();
        drain(&mut worker, &mut sink);
        assert_eq!(sink.batches.len(), delivered);
        assert!(!worker.fenced);
        // A restarted recorder can reuse a shed index before discovery sees
        // the old file gone. That new incarnation is delivered.
        let reused = old[0].clone();
        fs::remove_file(&reused).unwrap();
        let fresh = recorded_line(&recorder, &active, "reused-index");
        fs::write(&reused, &fresh).unwrap();
        File::options()
            .write(true)
            .open(&reused)
            .unwrap()
            .set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(10))
            .unwrap();
        let reused_name = reused.file_name().unwrap().to_str().unwrap().to_owned();
        let before = sink.batches.len();
        drain(&mut worker, &mut sink);
        let reused_batches: Vec<_> = sink.batches[before..]
            .iter()
            .filter(|batch| batch.segment == reused_name)
            .collect();
        assert_eq!(reused_batches.len(), 1);
        assert_eq!(reused_batches[0].bodies.concat(), fresh);
        // Once nothing at or below the floor remains, it no longer applies.
        for path in &old[..floor as usize] {
            fs::remove_file(path).unwrap();
        }
        drain(&mut worker, &mut sink);
        assert_eq!(worker.state.overflow_floor, None);
    }

    #[test]
    fn retained_gaps_are_bounded_and_counted() {
        let (_dir, active, state_dir, _recorder) = setup();
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        let segment = worker.state.source.clone();
        for index in 0..(MAX_GAPS as u64 + 10) {
            append_gap(
                &mut worker.state,
                DeliveryGap {
                    generation: 0,
                    segment: segment.clone(),
                    start: index * 2,
                    end: Some(index * 2 + 1),
                    reason: GapReason::InvalidRecord,
                },
            );
        }
        assert_eq!(worker.gaps().len(), MAX_GAPS);
        assert_eq!(worker.state.dropped_gaps, 10);
        assert_eq!(worker.gaps()[0].start, 20);
    }

    /// Runs only in the child process that `low_open_file_limit_*` spawns,
    /// so lowering the limit cannot affect other tests in this process.
    #[cfg(unix)]
    #[test]
    fn low_open_file_limit_child() {
        if std::env::var_os("MDK_LOCAL_DELIVERY_LOW_NOFILE").is_none() {
            return;
        }
        let limit = libc::rlimit {
            rlim_cur: 64,
            rlim_max: libc::RLIM_INFINITY,
        };
        let mut current = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: both pointers reference valid rlimit values for the call.
        unsafe {
            assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut current), 0);
            let limit = libc::rlimit {
                rlim_max: current.rlim_max,
                ..limit
            };
            assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0);
        }
        let (_dir, active, state_dir, recorder) = setup();
        seal_segments(&recorder, &active, 1, 300);
        let (_worker, sink) = open_drained(&active, &state_dir);
        assert_eq!(sink.batches.len(), 301);
    }

    #[cfg(unix)]
    #[test]
    fn low_open_file_limit_still_delivers_hundreds_of_segments() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "local_delivery::tests::low_open_file_limit_child",
                "--nocapture",
            ])
            .env("MDK_LOCAL_DELIVERY_LOW_NOFILE", "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// The last line `recorder` wrote for `label`.
    fn recorded_line(recorder: &JsonlRecorder, active: &Path, label: &str) -> Vec<u8> {
        record(recorder, label);
        fs::read(active)
            .unwrap()
            .split_inclusive(|b| *b == b'\n')
            .next_back()
            .unwrap()
            .to_vec()
    }

    fn first_sealed_journal(worker: &mut LocalAuditDelivery) -> &mut Journal {
        worker
            .state
            .journals
            .iter_mut()
            .find(|j| j.segment.ends_with("-seg000001.jsonl"))
            .unwrap()
    }

    #[test]
    fn compact_entry_whose_inode_is_reused_starts_a_new_generation() {
        let (_dir, active, state_dir, recorder) = setup();
        let old = seal_segments(&recorder, &active, 1, 1).remove(0);
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        drain(&mut worker, &mut FakeReceiver::default());
        // Retention deletes the delivered segment and a new one reuses its
        // inode number, longer than the old one and with a different head.
        fs::remove_file(&old).unwrap();
        let mut fresh = recorded_line(&recorder, &active, "fresh-head");
        fresh.extend(recorded_line(&recorder, &active, "fresh-tail"));
        let replacement = active.with_file_name(segment_name(
            worker.state.source.strip_suffix(".jsonl").unwrap(),
            2,
        ));
        fs::write(&replacement, &fresh).unwrap();
        let identity = file_identity(&File::open(&replacement).unwrap()).unwrap();
        let journal = first_sealed_journal(&mut worker);
        (journal.device, journal.inode) = identity;
        worker.publish().unwrap();
        drop(worker);
        // Reopen so the old journal is the compact on-disk form.
        let (_worker, sink) = open_drained(&active, &state_dir);
        let delivered: Vec<u8> = sink
            .batches
            .iter()
            .filter(|b| b.segment.ends_with("-seg000002.jsonl"))
            .flat_map(|b| b.bodies.concat())
            .collect();
        assert_eq!(delivered, fresh);
    }

    fn corrupt_segment_preserving_mtime(sealed: &Path) {
        let original = fs::metadata(sealed).unwrap().modified().unwrap();
        let mut bytes = fs::read(sealed).unwrap();
        bytes[1] = b'X';
        let file = OpenOptions::new().write(true).open(sealed).unwrap();
        (&file).write_all(&bytes).unwrap();
        file.set_modified(original).unwrap();
    }

    #[test]
    fn rewrite_that_restores_mtime_is_reread_instead_of_retried_forever() {
        let (_dir, active, state_dir, recorder) = setup();
        let sealed = seal_segments(&recorder, &active, 1, 1).remove(0);
        drop(LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap());
        // As `cp -p` or `rsync -t` would: same name, inode, length and mtime.
        corrupt_segment_preserving_mtime(&sealed);
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        let mut sink = FakeReceiver::default();
        assert_ne!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Retryable);
        drain(&mut worker, &mut sink);
        let gaps: Vec<_> = worker
            .gaps()
            .iter()
            .filter(|gap| gap.segment.ends_with("-seg000001.jsonl"))
            .map(|gap| gap.reason.clone())
            .collect();
        assert!(gaps.contains(&GapReason::MissingSource));
        assert!(gaps.contains(&GapReason::InvalidRecord));
    }

    #[test]
    fn delivered_segment_rewritten_with_restored_mtime_is_delivered_again() {
        let (_dir, active, state_dir, recorder) = setup();
        let sealed = seal_segments(&recorder, &active, 1, 1).remove(0);
        let original = fs::read(&sealed).unwrap();
        let (worker, sink) = open_drained(&active, &state_dir);
        let name = sealed.file_name().unwrap().to_str().unwrap();
        let first = sink
            .batches
            .iter()
            .find(|batch| batch.segment == name)
            .unwrap();
        assert_eq!(first.bodies.concat(), original);
        drop(worker);

        let mut row: serde_json::Value = serde_json::from_slice(&original).unwrap();
        row["seq"] = serde_json::json!("9");
        let mut replacement = serde_json::to_vec(&row).unwrap();
        replacement.push(b'\n');
        assert_eq!(replacement.len(), original.len());
        assert_ne!(
            &replacement[..FINGERPRINT_BYTES],
            &original[..FINGERPRINT_BYTES]
        );
        let file = OpenOptions::new().write(true).open(&sealed).unwrap();
        let before = file.metadata().unwrap();
        (&file).write_all(&replacement).unwrap();
        let restore_mtime = |before: &fs::Metadata| {
            let mtime = before.modified().unwrap();
            file.set_modified(mtime).unwrap();
            #[cfg(unix)]
            {
                let start = std::time::Instant::now();
                while change_time_ns(&file.metadata().unwrap()) == change_time_ns(before) {
                    assert!(
                        start.elapsed() < std::time::Duration::from_secs(3),
                        "ctime did not advance"
                    );
                    std::thread::yield_now();
                    file.set_modified(mtime).unwrap();
                }
            }
            assert_eq!(file.metadata().unwrap().modified().unwrap(), mtime);
        };
        restore_mtime(&before);
        let (worker, sink) = open_drained(&active, &state_dir);
        let [second] = sink.batches.as_slice() else {
            panic!("expected only the rewritten segment")
        };
        assert_eq!(second.segment, name);
        assert_eq!(second.bodies.concat(), replacement);
        assert_ne!(second.token.generation(), first.token.generation());
        drop(worker);

        let before = file.metadata().unwrap();
        corrupt_segment_preserving_mtime(&sealed);
        restore_mtime(&before);
        let (worker, sink) = open_drained(&active, &state_dir);
        assert!(sink.batches.is_empty());
        // The rewrite is a new generation, read from its first byte.
        assert!(worker.gaps().iter().any(|gap| {
            gap.reason == GapReason::InvalidRecord
                && gap.segment.ends_with("-seg000001.jsonl")
                && gap.start == 0
        }));
    }

    #[test]
    fn head_change_hidden_from_metadata_is_retired_despite_a_torn_active_tail() {
        let (_dir, active, state_dir, recorder) = setup();
        let sealed = seal_segments(&recorder, &active, 1, 1).remove(0);
        let (mut worker, _sink) = open_drained(&active, &state_dir);
        drop(recorder);
        // Make the sealed segment unread again, then rewrite it so that even
        // its change time matches (a coarse-clock filesystem in one tick).
        let mut bytes = fs::read(&sealed).unwrap();
        bytes[1] = b'X';
        fs::write(&sealed, &bytes).unwrap();
        let metadata = fs::metadata(&sealed).unwrap();
        let journal = first_sealed_journal(&mut worker);
        journal.acknowledged = 0;
        journal.change_time = change_time_ns(&metadata);
        worker.publish().unwrap();
        // The active file ends in a torn line the reader must wait on.
        let mut tail = OpenOptions::new().append(true).open(&active).unwrap();
        tail.write_all(b"{\"partial").unwrap();
        drop(tail);
        assert_step(&mut worker, DeliveryStep::Gap);
        assert!(worker.gaps().iter().any(|gap| {
            gap.reason == GapReason::MissingSource && gap.segment.ends_with("-seg000001.jsonl")
        }));
    }

    #[test]
    fn expiry_never_blesses_a_journal_without_a_stored_head() {
        let (_dir, active, state_dir, recorder) = setup();
        let sealed = seal_segments(&recorder, &active, 1, 1).remove(0);
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        let journal = first_sealed_journal(&mut worker);
        let observed = journal.observed_len;
        journal.fingerprint.clear();
        journal.fingerprint_len = 0;
        worker.publish().unwrap();
        drop(worker);
        // Different, longer bytes under the same inode.
        let mut replacement = OpenOptions::new().append(true).open(&sealed).unwrap();
        replacement.write_all(b"{\"unrelated\":true}\n").unwrap();
        drop(replacement);
        assert!(retention::expire_closed_source(&sealed, &state_dir).unwrap());
        let state = persisted_state(&active, &state_dir);
        // The cursor still holds the old extent; discovery reports the loss.
        let journal = state
            .journals
            .iter()
            .find(|j| j.segment.ends_with("-seg000001.jsonl"))
            .unwrap();
        assert_eq!(journal.observed_len, observed);
    }

    #[test]
    fn legacy_receiver_blocks_resume_their_prepared_range() {
        // What 0.15.0 left after a 4xx rejection or a `409`: the journal
        // blocked, its range kept. Opening that cursor rewrites it as
        // version 2 before the journal is retried, so both versions resume.
        for (reason, version) in [
            (LEGACY_REJECTION_BLOCK, 1),
            (LEGACY_PARTIAL_BLOCK, 1),
            (LEGACY_PARTIAL_BLOCK, STATE_VERSION),
        ] {
            let (_dir, active, state_dir, recorder) = setup();
            record(&recorder, "one");
            let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
            let mut sink = retry_first_batch(&mut worker);
            worker.state.journals[0].blocked = Some(reason.into());
            let legacy = if version == 1 {
                legacy_state(&worker)
            } else {
                serde_json::to_value(&worker.state).unwrap()
            };
            drop(worker);
            write_cursor(&state_dir, &legacy);
            let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
            assert!(worker.blocked().is_empty(), "{reason} v{version}");
            assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Accepted);
            assert_eq!(sink.batches[1].token.start(), 0);
            assert_eq!(sink.batches[1].bodies, sink.batches[0].bodies);
        }
    }

    #[test]
    fn version_one_cursor_with_many_gaps_is_capped_on_upgrade() {
        let (_dir, active, state_dir, recorder) = setup();
        record(&recorder, "one");
        let worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        let mut legacy = legacy_state(&worker);
        legacy["gaps"] = (0..7000u64)
            .map(|index| {
                serde_json::json!({
                    "generation": 1,
                    "segment": worker.state.source,
                    "start": index * 2,
                    "end": index * 2 + 1,
                    "reason": "InvalidRecord",
                })
            })
            .collect();
        drop(worker);
        write_cursor(&state_dir, &legacy);
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        assert_eq!(worker.gaps().len(), MAX_GAPS);
        assert_eq!(worker.state.dropped_gaps, 7000 - MAX_GAPS as u64);
        record(&recorder, "two");
        drain(&mut worker, &mut FakeReceiver::default());
        assert!(state_len(&state_dir) < 64 * 1024);
    }

    #[test]
    fn split_limit_ends_once_the_rejected_range_is_acknowledged() {
        let (_dir, active, state_dir, recorder) = setup();
        for index in 0..150 {
            record(&recorder, &format!("row-{index}"));
        }
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        // One rejection that a smaller retry no longer reproduces.
        let mut sink = first_attempt(&mut worker, ReceiverResult::Permanent, DeliveryStep::Split);
        let rejected_end = sink.batches[0].token.end();
        while worker.state.journals[0].acknowledged < rejected_end {
            assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Accepted);
        }
        assert!(worker.state.journals[0].split_records.is_none());
        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Accepted);
        // Back to full batches: more than the halved limit of 48.
        assert!(sink.batches.last().unwrap().bodies.len() > MAX_RECORDS / 2);
        assert!(worker.gaps().is_empty());
    }

    #[test]
    fn rejected_batch_is_split_until_only_the_bad_record_is_skipped() {
        let (_dir, active, state_dir, recorder) = setup();
        for index in 0..40 {
            record(&recorder, &format!("good-{index}"));
        }
        record(&recorder, "bad");
        for index in 40..60 {
            record(&recorder, &format!("good-{index}"));
        }
        let lines: Vec<Vec<u8>> = fs::read(&active)
            .unwrap()
            .split_inclusive(|b| *b == b'\n')
            .map(<[u8]>::to_vec)
            .collect();
        let bad = lines
            .iter()
            .position(|line| line.windows(5).any(|w| w == b"\"bad\""))
            .unwrap();
        let bad_start: u64 = lines[..bad].iter().map(|l| l.len() as u64).sum();
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        let mut sink = RejectingReceiver::default();
        let mut splits = 0;
        loop {
            match worker.run_once(&mut sink).unwrap() {
                DeliveryStep::Idle => break,
                DeliveryStep::Split => splits += 1,
                DeliveryStep::Accepted | DeliveryStep::Gap => {}
                other => panic!("unexpected delivery step: {other:?}"),
            }
            assert!(sink.sends < 64, "bisection did not converge");
        }
        let mut expected = lines;
        let rejected = expected.remove(bad);
        assert_eq!(sink.accepted, expected);
        assert!(splits > 0 && splits <= 7);
        assert_eq!(
            worker.gaps(),
            &[DeliveryGap {
                generation: 1,
                segment: worker.state.source.clone(),
                start: bad_start,
                end: Some(bad_start + rejected.len() as u64),
                reason: GapReason::ReceiverRejected,
            }]
        );
        assert!(worker.blocked().is_empty());
        assert!(worker.state.journals[0].split_records.is_none());
    }

    #[test]
    #[cfg(unix)]
    fn cursor_and_staging_directory_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, active, state_dir, _recorder) = setup();
        let _worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        assert_eq!(
            fs::metadata(&state_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(state_dir.join("local-delivery.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn oversized_line_is_skipped_and_later_record_is_delivered() {
        let (_dir, active, state_dir, recorder) = setup();
        let (mut worker, mut sink) = open_drained(&active, &state_dir);
        let start = fs::metadata(&active).unwrap().len();
        let mut file = OpenOptions::new().append(true).open(&active).unwrap();
        file.write_all(&vec![b'x'; MAX_LINE_BYTES + 1]).unwrap();
        file.write_all(b"\n").unwrap();
        record(&recorder, "after_large_line");
        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Gap);
        assert_eq!(worker.gaps()[0].reason, GapReason::OversizedLine);
        assert_eq!(worker.gaps()[0].start, start);
        assert_eq!(
            worker.gaps()[0].end,
            Some(start + MAX_LINE_BYTES as u64 + 2)
        );
        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Accepted);
    }

    #[test]
    fn destructive_clear_reports_unknown_missing_source_gap() {
        let (_dir, active, state_dir, recorder) = setup();
        record(&recorder, "unaccepted");
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        recorder.rotate().unwrap();
        let mut sink = FakeReceiver::default();
        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Gap);
        assert_eq!(worker.gaps()[0].reason, GapReason::MissingSource);
        assert_eq!(worker.gaps()[0].end, None);
        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Accepted);
    }

    #[test]
    fn stale_state_staging_file_is_discarded_on_open() {
        let (_dir, active, state_dir, _recorder) = setup();
        let worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        drop(worker);
        fs::write(state_dir.join("local-delivery.json.tmp"), b"uncertain").unwrap();
        let worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        assert!(worker.gaps().is_empty());
        assert!(!state_dir.join("local-delivery.json.tmp").exists());
    }

    #[test]
    fn rotation_between_active_open_and_segment_scan_preserves_generation() {
        let (_dir, active, state_dir, recorder) = setup();
        let (mut worker, mut sink) = open_drained(&active, &state_dir);
        let old_generation = worker.state.journals[0].generation;
        let acknowledged = worker.state.journals[0].acknowledged;
        worker
            .discover_with_after_active_open(|| {
                for index in 0..7000 {
                    record(&recorder, &format!("roll-{index:05}"));
                    if !source_paths(&active).unwrap().iter().all(|p| p == &active) {
                        break;
                    }
                }
            })
            .unwrap();
        assert!(worker.gaps().is_empty());
        assert_eq!(worker.state.journals[0].generation, old_generation);
        assert_eq!(worker.state.journals[0].acknowledged, acknowledged);
        assert!(!worker.state.journals[0].missing);
        assert!(worker.state.journals[0].segment.contains("-seg"));
        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Accepted);
        assert_eq!(sink.batches.last().unwrap().token.start(), acknowledged);
    }

    #[test]
    fn append_between_discover_and_open_persists_valid_observed_length() {
        let (_dir, active, state_dir, recorder) = setup();
        let (mut worker, mut sink) = open_drained(&active, &state_dir);
        sink.next = Some(ReceiverResult::Retryable);
        assert_eq!(
            worker
                .run_once_with_after_discover(&mut sink, || record(&recorder, "late"))
                .unwrap(),
            DeliveryStep::Retryable
        );
        let prepared_end = worker.state.journals[0].prepared.as_ref().unwrap().end;
        assert_eq!(worker.state.journals[0].observed_len, prepared_end);
        drop(worker);
        let worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        assert_eq!(
            worker.state.journals[0].prepared.as_ref().unwrap().end,
            prepared_end
        );
    }

    #[test]
    fn rotation_between_discover_and_open_is_retryable_then_reconciled() {
        let (_dir, active, state_dir, recorder) = setup();
        record(&recorder, "before_roll");
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        let mut sink = FakeReceiver::default();
        let stem = active.file_stem().unwrap().to_str().unwrap();
        let segment = active.with_file_name(format!("{stem}-seg000001.jsonl"));
        assert_eq!(
            worker
                .run_once_with_after_discover(&mut sink, || {
                    drop(recorder);
                    fs::rename(&active, &segment).unwrap();
                    let next = open_test_recorder(&active);
                    record(&next, "after_roll");
                })
                .unwrap(),
            DeliveryStep::Retryable
        );
        assert!(sink.batches.is_empty());
        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Accepted);
        assert_eq!(sink.batches[0].bodies.concat(), fs::read(&segment).unwrap());
        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Accepted);
        assert_eq!(sink.batches[1].bodies.concat(), fs::read(&active).unwrap());
        assert!(worker.gaps().is_empty());
    }

    #[test]
    fn numbered_segment_change_after_discovery_does_not_stop_active_delivery() {
        for replace in [false, true] {
            let (_dir, active, state_dir, recorder) = setup();
            record(&recorder, "old_segment");
            let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
            let old_generation = worker.state.journals[0].generation;
            drop(recorder);
            let stem = active.file_stem().unwrap().to_str().unwrap();
            let segment = active.with_file_name(format!("{stem}-seg000001.jsonl"));
            fs::rename(&active, &segment).unwrap();
            let next = open_test_recorder(&active);
            record(&next, "live_active");
            let mut sink = FakeReceiver::default();
            assert_eq!(
                worker
                    .run_once_with_after_discover(&mut sink, || {
                        if replace {
                            let replacement = segment.with_extension("replacement");
                            fs::copy(&segment, &replacement).unwrap();
                            fs::rename(&replacement, &segment).unwrap();
                        } else {
                            fs::remove_file(&segment).unwrap();
                        }
                    })
                    .unwrap(),
                DeliveryStep::Accepted
            );
            assert_eq!(sink.batches[0].bodies.concat(), fs::read(&active).unwrap());
            assert_ne!(sink.batches[0].token.generation(), old_generation);
            assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Gap);
            assert_missing(&worker, 0);
        }
    }

    #[test]
    fn missing_prepared_source_records_unknown_gap_and_unblocks_later_generation() {
        let (_dir, active, state_dir, recorder) = setup();
        record(&recorder, "one");
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        let mut sink = retry_first_batch(&mut worker);
        recorder.rotate().unwrap();
        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Gap);
        assert_missing(&worker, 0);
        assert!(worker.state.journals[0].prepared.is_none());
        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Accepted);
    }

    #[test]
    fn destructive_clear_after_unseen_append_reports_unknown_gap() {
        let (_dir, active, state_dir, recorder) = setup();
        let (mut worker, mut sink) = open_drained(&active, &state_dir);
        let acknowledged = worker.state.journals[0].acknowledged;
        record(&recorder, "unseen");
        recorder.rotate().unwrap();
        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Gap);
        assert_eq!(worker.gaps()[0].start, acknowledged);
        assert_eq!(worker.gaps()[0].end, None);
    }

    #[test]
    fn shrink_inside_prepared_range_keeps_cursor_readable_until_gap() {
        let (_dir, active, state_dir, recorder) = setup();
        record(&recorder, "one");
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        let mut sink = retry_first_batch(&mut worker);
        let prepared_end = worker.state.journals[0].prepared.as_ref().unwrap().end;
        let file = OpenOptions::new().write(true).open(&active).unwrap();
        file.set_len(prepared_end - 1).unwrap();
        worker.discover().unwrap();
        drop(worker);
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Gap);
        assert_eq!(worker.gaps()[0].reason, GapReason::ChangedPreparedRange);
    }

    #[test]
    fn shrink_of_observed_unprepared_tail_records_gap_before_replay() {
        let (_dir, active, state_dir, recorder) = setup();
        record(&recorder, "accepted");
        let (mut worker, mut sink) = open_drained(&active, &state_dir);
        let old_generation = worker.state.journals[0].generation;
        let acknowledged = worker.state.journals[0].acknowledged;
        assert!(acknowledged > FINGERPRINT_BYTES as u64);

        record(&recorder, "observed_but_unprepared");
        worker.discover().unwrap();
        assert!(worker.state.journals[0].observed_len > acknowledged);
        assert!(worker.state.journals[0].prepared.is_none());
        writable(&active).set_len(acknowledged).unwrap();

        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Gap);
        assert_eq!(worker.gaps()[0].generation, old_generation);
        assert_missing(&worker, acknowledged);
        assert!(worker.state.journals[0].missing);
        assert!(worker.state.journals[0].observed_len > acknowledged);
        drop(worker);

        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        assert_eq!(worker.gaps()[0].start, acknowledged);
        assert!(worker.state.journals[0].observed_len > acknowledged);
        record(&recorder, "after_shrink");
        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Accepted);
        assert_ne!(
            sink.batches.last().unwrap().token.generation(),
            old_generation
        );
    }

    #[test]
    fn oversized_cursor_returns_explicit_size_error() {
        let (_dir, active, state_dir, _recorder) = setup();
        let worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        drop(worker);
        fs::write(
            state_dir.join("local-delivery.json"),
            vec![b'x'; MAX_STATE_BYTES as usize + 1],
        )
        .unwrap();
        let error = LocalAuditDelivery::open(&active, &state_dir, "receiver-A")
            .err()
            .unwrap();
        assert!(error.to_string().contains("size limit"));
        assert_eq!(
            classify_local_failure(&error),
            LocalDeliveryFailure::StateOverLimit
        );
    }

    #[test]
    fn local_failures_distinguish_descriptor_exhaustion_from_other_io() {
        #[cfg(unix)]
        for errno in [libc::EMFILE, libc::ENFILE] {
            assert_eq!(
                classify_local_failure(&io::Error::from_raw_os_error(errno)),
                LocalDeliveryFailure::TooManyOpenFiles
            );
        }
        for error in [
            io::Error::from(io::ErrorKind::PermissionDenied),
            invalid("corrupt delivery cursor"),
        ] {
            assert_eq!(classify_local_failure(&error), LocalDeliveryFailure::Io);
        }
    }

    #[test]
    fn backlog_reports_undelivered_extent_oldest_record_time_and_gaps() {
        fn first_wall_time(path: &Path) -> u64 {
            let bytes = fs::read(path).unwrap();
            let line = bytes.split(|byte| *byte == b'\n').next().unwrap();
            serde_json::from_slice::<serde_json::Value>(line).unwrap()["wall_time_ms"]
                .as_str()
                .unwrap()
                .parse::<u64>()
                .unwrap()
        }
        let (_dir, active, state_dir, recorder) = setup();
        record(&recorder, "sealed");
        let stem = active.file_stem().unwrap().to_str().unwrap().to_owned();
        let sealed = active.with_file_name(format!("{stem}-seg000001.jsonl"));
        drop(recorder);
        fs::rename(&active, &sealed).unwrap();
        let recorder = open_test_recorder(&active);
        record(&recorder, "active");
        let sealed_len = fs::metadata(&sealed).unwrap().len();
        let active_len = fs::metadata(&active).unwrap().len();

        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        let backlog =
            |path: &Path, undelivered_bytes, undelivered_segments, gaps| DeliveryBacklog {
                undelivered_bytes,
                undelivered_segments,
                gaps,
                oldest_undelivered_wall_time_ms: Some(first_wall_time(path)),
            };
        assert_eq!(
            worker.backlog(),
            backlog(&sealed, sealed_len + active_len, 2, 0)
        );
        let mut sink = FakeReceiver::default();
        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Accepted);
        assert_eq!(worker.backlog(), backlog(&active, active_len, 1, 0));
        drain(&mut worker, &mut sink);
        assert_eq!(worker.backlog(), DeliveryBacklog::default());

        // An undelivered source that disappears is a gap, not backlog.
        drop(recorder);
        let mut lost_row: serde_json::Value = serde_json::from_str(
            fs::read_to_string(&active)
                .unwrap()
                .lines()
                .next_back()
                .unwrap(),
        )
        .unwrap();
        lost_row["seq"] = serde_json::json!("4");
        let timestamp = first_wall_time(&active) + 1;
        lost_row["wall_time_ms"] = serde_json::json!(timestamp.to_string());
        let mut suffix = serde_json::to_vec(&lost_row).unwrap();
        suffix.push(b'\n');
        OpenOptions::new()
            .append(true)
            .open(&active)
            .unwrap()
            .write_all(&suffix)
            .unwrap();
        let batch = prepared_batch(&mut worker);
        assert_eq!(batch.bodies.concat(), suffix);
        assert_eq!(
            worker.backlog(),
            DeliveryBacklog {
                undelivered_bytes: suffix.len() as u64,
                undelivered_segments: 1,
                gaps: 0,
                oldest_undelivered_wall_time_ms: Some(timestamp),
            }
        );
        let lost = active.with_file_name(format!("{stem}-seg000002.jsonl"));
        fs::rename(&active, &lost).unwrap();
        let _recorder = open_test_recorder(&active);
        fs::remove_file(&lost).unwrap();
        assert_step(&mut worker, DeliveryStep::Gap);
        // The reopened recorder's first rows are the only backlog left.
        assert_eq!(
            worker.backlog(),
            backlog(&active, fs::metadata(&active).unwrap().len(), 1, 1)
        );
    }
    #[test]
    fn acknowledged_daily_file_expiry_keeps_cursor_bounded_without_replays_or_false_gaps() {
        let (dir, active, state_dir, mut recorder) = setup();
        let (mut worker, mut sink) = open_drained(&active, &state_dir);
        // 100 daily rotations span >3x the 30-day retention window and exceed
        // the ~63-entry threshold where even compact leaked rows would blow
        // past the 4 KiB cap (and `journals.len() == 1` catches any leak on
        // the very first day).
        for index in 0..100 {
            let sealed = dir
                .path()
                .join(format!("audit-{TEST_ENGINE_ID}-v5-seg{index:06}.jsonl"));
            // The recorder is not used while the test simulates its atomic
            // daily rename. Reopen restores the actual writer for each turn.
            drop(recorder);
            fs::rename(&active, &sealed).unwrap();
            let next = open_test_recorder(&active);
            drain(&mut worker, &mut sink);
            let batches_before = sink.batches.len();
            fs::remove_file(&sealed).unwrap();
            drain(&mut worker, &mut sink);
            assert_eq!(sink.batches.len(), batches_before);
            assert!(worker.gaps().is_empty());
            assert_eq!(worker.state.journals.len(), 1);
            assert!(state_len(&state_dir) < 4096);
            // Keep one recorder binding across iterations without leaving an
            // old descriptor alive during the next rename.
            recorder = next;
        }
    }

    fn writable(path: &Path) -> File {
        OpenOptions::new().write(true).open(path).unwrap()
    }

    fn assert_sent(batches: &[DeliveryBatch], label: &[u8]) {
        assert!(
            batches
                .iter()
                .flat_map(|batch| &batch.bodies)
                .any(|body| body.windows(label.len()).any(|w| w == label))
        );
    }

    #[test]
    fn retention_retires_fully_acknowledged_active_file_without_false_gap() {
        let (_dir, active, state_dir, recorder) = setup();
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        drain(&mut worker, &mut FakeReceiver::default());
        drop(recorder);
        assert_closed_source_expired(&active, &state_dir);
        assert_step(&mut worker, DeliveryStep::Idle);
        assert!(worker.gaps().is_empty());
        assert!(worker.state.journals.is_empty());
    }

    #[test]
    fn age_expiry_records_expired_undelivered_gap_and_delivery_continues() {
        for prepare_tail in [false, true] {
            let (_dir, active, state_dir, recorder) = setup();
            let (mut worker, mut sink) = open_drained(&active, &state_dir);
            let acknowledged = worker.state.journals[0].acknowledged;
            record(&recorder, "not-yet-uploaded");
            let final_len = fs::metadata(&active).unwrap().len();
            if prepare_tail {
                let _ = prepared_batch(&mut worker);
            }
            drop(recorder);
            assert_closed_source_expired(&active, &state_dir);
            // The loss is recorded before the unlink, so discovery finds
            // nothing missing afterwards.
            assert_step(&mut worker, DeliveryStep::Idle);
            assert_eq!(worker.gaps().len(), 1);
            assert_eq!(worker.gaps()[0].reason, GapReason::ExpiredUndelivered);
            assert_eq!(worker.gaps()[0].start, acknowledged);
            assert_eq!(worker.gaps()[0].end, Some(final_len));
            // The delivery status reports the loss, not a backlog it still owes.
            let backlog = worker.backlog();
            assert_eq!((backlog.gaps, backlog.undelivered_bytes), (1, 0));
            let recorder = open_test_recorder(&active);
            record(&recorder, "after-expiry");
            let before = sink.batches.len();
            drain(&mut worker, &mut sink);
            assert_sent(&sink.batches[before..], b"after-expiry");
            assert_eq!(worker.gaps().len(), 1);
        }
    }

    #[test]
    fn age_expiry_of_a_segment_the_cursor_never_adopted_records_its_loss() {
        let (_dir, active, state_dir, recorder) = setup();
        let (mut worker, mut sink) = open_drained(&active, &state_dir);
        let sealed = seal_segments(&recorder, &active, 1, 1).remove(0);
        let len = fs::metadata(&sealed).unwrap().len();
        assert!(retention::expire_closed_source(&sealed, &state_dir).unwrap());
        assert!(!sealed.exists());
        drain(&mut worker, &mut sink);
        let gaps = worker.gaps();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].reason, GapReason::ExpiredUndelivered);
        assert_eq!(
            gaps[0].segment,
            sealed.file_name().unwrap().to_str().unwrap()
        );
        assert_eq!((gaps[0].start, gaps[0].end), (0, Some(len)));
    }

    #[test]
    fn size_budget_evicts_only_what_the_cursor_no_longer_owes() {
        let (dir, active, state_dir, recorder) = setup();
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        let delivered = seal_segments(&recorder, &active, 1, 2);
        let mut sink = FakeReceiver::default();
        drain(&mut worker, &mut sink);
        let adopted = seal_segments(&recorder, &active, 3, 1).remove(0);
        worker.discover().unwrap();
        let unadopted = seal_segments(&recorder, &active, 4, 1).remove(0);
        let other = dir
            .path()
            .join("audit-fedcba9876543210fedcba9876543210-v5-seg000001.jsonl");
        fs::write(&other, b"previous identity").unwrap();

        let view = DeliveryCursorView::load(&state_dir).unwrap();
        for (path, expected) in [
            (&delivered[0], SourceDelivery::Delivered),
            (&adopted, SourceDelivery::Undelivered),
            (&unadopted, SourceDelivery::Undelivered),
            (&other, SourceDelivery::Untracked),
        ] {
            assert_eq!(view.source_delivery(path).unwrap(), expected, "{path:?}");
        }
        let cursor = read_cursor(&state_dir);
        for owed in [&adopted, &unadopted] {
            assert!(!retention::evict_delivered_source(owed, &state_dir).unwrap());
            assert!(owed.exists());
        }
        assert_eq!(read_cursor(&state_dir), cursor);
        for evictable in [&delivered[0], &other] {
            assert!(retention::evict_delivered_source(evictable, &state_dir).unwrap());
            assert!(!evictable.exists());
        }
        let before = sink.batches.len();
        drain(&mut worker, &mut sink);
        assert!(worker.gaps().is_empty());
        let sent: Vec<_> = sink.batches[before..]
            .iter()
            .map(|batch| batch.segment.as_str())
            .collect();
        for owed in [&adopted, &unadopted] {
            assert!(sent.contains(&owed.file_name().unwrap().to_str().unwrap()));
        }
    }

    #[test]
    fn size_budget_reads_a_version_one_cursor_that_was_never_rewritten() {
        let (_dir, active, state_dir, recorder) = setup();
        let delivered = seal_segments(&recorder, &active, 1, 1).remove(0);
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        drain(&mut worker, &mut FakeReceiver::default());
        let owed = seal_segments(&recorder, &active, 2, 1).remove(0);
        worker.discover().unwrap();
        write_cursor(&state_dir, &legacy_state(&worker));
        let view = DeliveryCursorView::load(&state_dir).unwrap();
        assert_eq!(
            view.source_delivery(&delivered).unwrap(),
            SourceDelivery::Delivered
        );
        assert_eq!(
            view.source_delivery(&owed).unwrap(),
            SourceDelivery::Undelivered
        );
        assert!(!retention::evict_delivered_source(&owed, &state_dir).unwrap());
        assert!(retention::evict_delivered_source(&delivered, &state_dir).unwrap());
    }

    #[test]
    fn a_delivered_row_never_vouches_for_other_bytes_on_its_inode() {
        let (_dir, active, state_dir, recorder) = setup();
        let delivered = seal_segments(&recorder, &active, 1, 1).remove(0);
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        drain(&mut worker, &mut FakeReceiver::default());
        // Same inode and length, other bytes: what a reused inode looks like
        // to a cursor that has not run discovery since the deletion.
        let mut bytes = fs::read(&delivered).unwrap();
        bytes[0] = b' ';
        std::thread::sleep(std::time::Duration::from_millis(5));
        writable(&delivered).write_all(&bytes).unwrap();
        for discovered in [false, true] {
            if discovered {
                // Discovery sees the changed head and adopts a new generation.
                worker.discover().unwrap();
            }
            let view = DeliveryCursorView::load(&state_dir).unwrap();
            assert_eq!(
                view.source_delivery(&delivered).unwrap(),
                SourceDelivery::Undelivered
            );
            assert!(!retention::evict_delivered_source(&delivered, &state_dir).unwrap());
            assert!(delivered.exists());
        }
    }

    fn overwrite_segment_head(sealed: &Path) -> u64 {
        let mut bytes = fs::read(sealed).unwrap();
        bytes[0] = b' ';
        fs::OpenOptions::new()
            .write(true)
            .open(sealed)
            .unwrap()
            .write_all(&bytes)
            .unwrap();
        bytes.len() as u64
    }

    #[test]
    fn age_expiry_of_changed_bytes_on_a_known_inode_records_their_loss() {
        let (_dir, active, state_dir, recorder) = setup();
        let sealed = seal_segments(&recorder, &active, 1, 1).remove(0);
        let (mut worker, mut sink) = open_drained(&active, &state_dir);
        let length = overwrite_segment_head(&sealed);
        assert!(retention::expire_closed_source(&sealed, &state_dir).unwrap());
        drain(&mut worker, &mut sink);
        // The delivered generation retires without a gap; the bytes that
        // replaced it are recorded as expired under their own generation.
        let gaps = worker.gaps();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].reason, GapReason::ExpiredUndelivered);
        assert_eq!((gaps[0].start, gaps[0].end), (0, Some(length)));
    }

    #[test]
    fn size_budget_never_evicts_a_delivered_segment_rewritten_past_its_head() {
        let (_dir, active, state_dir, recorder) = setup();
        let sealed = seal_segments(&recorder, &active, 1, 1).remove(0);
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        drain(&mut worker, &mut FakeReceiver::default());
        let mut bytes = fs::read(&sealed).unwrap();
        assert!(bytes.len() > FINGERPRINT_BYTES + 1);
        // Same inode, length and head; only bytes past the head differ.
        let last = bytes.len() - 2;
        bytes[last] = if bytes[last] == b' ' { b'x' } else { b' ' };
        std::thread::sleep(std::time::Duration::from_millis(5));
        writable(&sealed).write_all(&bytes).unwrap();
        assert!(!retention::evict_delivered_source(&sealed, &state_dir).unwrap());
        assert!(sealed.exists());
    }

    #[test]
    fn failed_expiry_of_changed_bytes_restores_the_published_cursor() {
        let (_dir, active, state_dir, recorder) = setup();
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        let sealed = seal_segments(&recorder, &active, 1, 1).remove(0);
        worker.discover().unwrap();
        let cursor = read_cursor(&state_dir);
        overwrite_segment_head(&sealed);
        let error = failed_expiry(&sealed, &state_dir, None).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(sealed.exists());
        // The old generation is still owed, not retired by the failed attempt.
        assert_eq!(read_cursor(&state_dir), cursor);
    }

    #[test]
    fn age_expiry_of_an_emptied_known_segment_records_the_loss_before_unlinking() {
        for fail_unlink in [true, false] {
            let (_dir, active, state_dir, recorder) = setup();
            let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
            drain(&mut worker, &mut FakeReceiver::default());
            let sealed = seal_segments(&recorder, &active, 1, 1).remove(0);
            worker.discover().unwrap();
            let cursor = read_cursor(&state_dir);
            writable(&sealed).set_len(0).unwrap();
            let result = retention::expire_with(
                &sealed,
                &state_dir,
                retention::Expiry::Age,
                |target| {
                    if fail_unlink {
                        Err(io::Error::from(io::ErrorKind::PermissionDenied))
                    } else {
                        fs::remove_file(target)
                    }
                },
                |delivery| delivery.publish(),
            );
            if fail_unlink {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
                assert_eq!(read_cursor(&state_dir), cursor);
                continue;
            }
            assert!(result.unwrap());
            // Durable without any discovery: the reopened cursor validates
            // and names the lost generation.
            let state = persisted_state(&active, &state_dir);
            assert_eq!(state.gaps.len(), 1);
            assert_eq!(state.gaps[0].reason, GapReason::MissingSource);
            assert_eq!(
                state.gaps[0].segment,
                sealed.file_name().unwrap().to_str().unwrap()
            );
        }
    }

    #[test]
    fn age_expiry_during_a_split_leaves_a_cursor_that_reopens_and_delivers() {
        let (_dir, active, state_dir, recorder) = setup();
        for index in 0..3 {
            record(&recorder, &format!("split-{index}"));
        }
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        let mut sink = first_attempt(&mut worker, ReceiverResult::Permanent, DeliveryStep::Split);
        drop(recorder);
        assert_closed_source_expired(&active, &state_dir);
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        let recorder = open_test_recorder(&active);
        record(&recorder, "after-split");
        let before = sink.batches.len();
        drain(&mut worker, &mut sink);
        assert_sent(&sink.batches[before..], b"after-split");
        assert_eq!(worker.gaps().len(), 1);
        assert_eq!(worker.gaps()[0].reason, GapReason::ExpiredUndelivered);
    }

    #[test]
    fn repeated_expiry_while_delivery_is_idle_keeps_the_cursor_bounded() {
        let (_dir, active, state_dir, recorder) = setup();
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        drain(&mut worker, &mut FakeReceiver::default());
        drop(worker);
        // No discovery runs: only retention touches the cursor.
        for index in 1..=(MAX_GAPS as u32 + 16) {
            let sealed = seal_segments(&recorder, &active, index, 1).remove(0);
            assert!(retention::expire_closed_source(&sealed, &state_dir).unwrap());
        }
        let state = persisted_state(&active, &state_dir);
        assert!(
            state.journals.len() <= MAX_GAPS + 1,
            "{}",
            state.journals.len()
        );
        assert_eq!(state.gaps.len(), MAX_GAPS);
        assert_eq!(state.dropped_gaps, 16);
        // About 110 KiB on Unix; Windows file ids make every row longer.
        assert!(
            state_len(&state_dir) < MAX_STATE_BYTES / 4,
            "{}",
            state_len(&state_dir)
        );
    }

    #[test]
    fn size_budget_treats_sources_no_cursor_will_deliver_as_untracked() {
        let (_dir, active, state_dir, recorder) = setup();
        let segments = seal_segments(&recorder, &active, 1, 2);
        let view = DeliveryCursorView::load(&state_dir).unwrap();
        assert_eq!(
            view.source_delivery(&segments[0]).unwrap(),
            SourceDelivery::Untracked
        );
        assert!(retention::evict_delivered_source(&segments[0], &state_dir).unwrap());
        assert!(!state_dir.exists());
        // An overflow gap already gave up on segments at or below its floor.
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        let source = worker.state.source.clone();
        worker.state.journals.retain(|j| j.segment == source);
        let shed = seal_segments(&recorder, &active, 2, 2);
        worker.state.overflow_floor = Some(2);
        worker.state.overflow_floor_change_time = change_time_ns(&fs::metadata(&shed[0]).unwrap());
        worker.publish().unwrap();
        let view = DeliveryCursorView::load(&state_dir).unwrap();
        assert_eq!(
            view.source_delivery(&shed[0]).unwrap(),
            SourceDelivery::Untracked
        );
        assert_eq!(
            view.source_delivery(&shed[1]).unwrap(),
            SourceDelivery::Undelivered
        );
        assert!(retention::evict_delivered_source(&shed[0], &state_dir).unwrap());
        assert!(!retention::evict_delivered_source(&shed[1], &state_dir).unwrap());
    }

    #[test]
    fn retention_reconciles_a_roll_the_cursor_has_not_observed() {
        let (dir, active, state_dir, recorder) = setup();
        let (mut worker, mut sink) = open_drained(&active, &state_dir);
        drop(recorder);
        let sealed = dir
            .path()
            .join(format!("audit-{TEST_ENGINE_ID}-v5-seg000003.jsonl"));
        fs::rename(&active, &sealed).unwrap();
        let _new = open_test_recorder(&active);
        assert_closed_source_expired(&sealed, &state_dir);
        let before = sink.batches.len();
        drain(&mut worker, &mut sink);
        assert!(worker.gaps().is_empty());
        assert_eq!(sink.batches.len(), before + 1); // Only the new active session.
    }

    fn failed_expiry(
        path: &Path,
        state_dir: &Path,
        publication_error: Option<io::Error>,
    ) -> io::Result<bool> {
        retention::expire_with(
            path,
            state_dir,
            retention::Expiry::Age,
            |_| Err(io::Error::from(io::ErrorKind::PermissionDenied)),
            |delivery| {
                delivery.publish()?;
                publication_error.map_or(Ok(()), Err)
            },
        )
    }

    #[test]
    fn retention_compensates_cursor_and_rename_when_publication_or_unlink_fails() {
        for fail_publication in [false, true] {
            let (dir, active, state_dir, recorder) = setup();
            let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
            drain(&mut worker, &mut FakeReceiver::default());
            drop(recorder);
            let bytes = fs::read(&active).unwrap();
            let state_before = read_cursor(&state_dir);
            let publication_error =
                fail_publication.then(|| io::Error::other("injected post-commit failure"));
            assert!(failed_expiry(&active, &state_dir, publication_error).is_err());
            assert_eq!(fs::read(&active).unwrap(), bytes);
            assert_eq!(read_cursor(&state_dir), state_before);
            assert_eq!(source_paths(&active).unwrap().len(), 1);
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
            assert_closed_source_expired(&active, &state_dir);
            assert_eq!(
                worker.prepare_once().unwrap(),
                Preparation::Step(DeliveryStep::Idle)
            );
            assert!(worker.gaps().is_empty());
        }
    }

    #[test]
    fn expired_undelivered_gap_is_compensated_when_publication_or_unlink_fails() {
        for fail_publication in [false, true] {
            let (_dir, active, state_dir, recorder) = setup();
            let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
            let sealed = seal_segments(&recorder, &active, 1, 1).remove(0);
            worker.discover().unwrap();
            let state_before = read_cursor(&state_dir);
            let publication_error =
                fail_publication.then(|| io::Error::from(io::ErrorKind::TimedOut));
            let error = failed_expiry(&sealed, &state_dir, publication_error).unwrap_err();
            let expected = if fail_publication {
                io::ErrorKind::TimedOut
            } else {
                io::ErrorKind::PermissionDenied
            };
            assert_eq!(error.kind(), expected);
            assert!(sealed.exists());
            assert_eq!(read_cursor(&state_dir), state_before);
            assert!(retention::expire_closed_source(&sealed, &state_dir).unwrap());
            let mut sink = FakeReceiver::default();
            drain(&mut worker, &mut sink);
            assert!(!sink.batches.is_empty());
            let reasons: Vec<_> = worker.gaps().iter().map(|gap| &gap.reason).collect();
            assert_eq!(reasons, [&GapReason::ExpiredUndelivered]);
        }
    }

    #[test]
    fn retention_crash_after_cursor_publication_retries_sealed_inode_without_false_gap() {
        let (_dir, active, state_dir, recorder) = setup();
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        drain(&mut worker, &mut FakeReceiver::default());
        drop(recorder);
        let bytes = fs::read(&active).unwrap();
        let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = retention::expire_with(
                &active,
                &state_dir,
                retention::Expiry::Age,
                |_| panic!("simulated process stop before unlink"),
                |delivery| delivery.publish(),
            );
        }));
        assert!(interrupted.is_err());
        assert!(!active.exists());
        let sealed = source_paths(&active).unwrap().pop().unwrap();
        assert_eq!(fs::read(&sealed).unwrap(), bytes);
        assert_closed_source_expired(&sealed, &state_dir);
        assert_eq!(
            worker.prepare_once().unwrap(),
            Preparation::Step(DeliveryStep::Idle)
        );
        assert!(worker.gaps().is_empty());
    }

    #[test]
    fn retention_failed_compensation_preserves_the_sealed_source_for_retry() {
        let (_dir, active, state_dir, recorder) = setup();
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();
        drain(&mut worker, &mut FakeReceiver::default());
        drop(recorder);
        let bytes = fs::read(&active).unwrap();
        let result = retention::expire_with(
            &active,
            &state_dir,
            retention::Expiry::Age,
            |_| panic!("unlink must not run"),
            |delivery| {
                delivery.publish()?;
                fs::create_dir(delivery.state_path.with_extension("json.tmp"))?;
                Err(io::Error::other("injected publication uncertainty"))
            },
        );
        assert!(result.is_err());
        assert!(!active.exists());
        let sealed = source_paths(&active).unwrap().pop().unwrap();
        assert_eq!(fs::read(&sealed).unwrap(), bytes);
        fs::remove_dir(state_dir.join("local-delivery.json.tmp")).unwrap();
        assert_closed_source_expired(&sealed, &state_dir);
        assert_eq!(
            worker.prepare_once().unwrap(),
            Preparation::Step(DeliveryStep::Idle)
        );
        assert!(worker.gaps().is_empty());
    }
    #[test]
    fn retention_expires_idle_live_data_and_keeps_recording_without_false_gap() {
        let (_dir, active, state_dir, recorder) = setup();
        let (mut worker, mut sink) = open_drained(&active, &state_dir);
        let before = fs::read(&active).unwrap();
        let health = recorder.health_snapshot();
        assert!(
            recorder
                .expire_file_before(&active, u64::MAX, &mut |closed| {
                    assert_eq!(fs::read(closed).unwrap(), before);
                    assert!(fs::read(&active).unwrap().is_empty());
                    retention::expire_closed_source(closed, &state_dir)
                })
                .unwrap()
        );
        assert_eq!(recorder.health_snapshot(), health);
        assert_step(&mut worker, DeliveryStep::Idle);
        assert!(worker.gaps().is_empty());
        let count = sink.batches.len();
        record(&recorder, "after-expiry");
        drain(&mut worker, &mut sink);
        assert_eq!(sink.batches.len(), count + 1);
        assert!(worker.gaps().is_empty());
    }

    #[test]
    fn canonical_sealed_index_matches_segment_name_round_trip() {
        let stem = format!("audit-{TEST_ENGINE_ID}-v5");
        for suffix in [
            "000000",
            "000001",
            "0000001",
            "999999",
            "1000000",
            "01000000",
            "4294967295",
            "4294967296",
            "00001",
            "00000a",
        ] {
            let name = format!("{stem}-seg{suffix}.jsonl");
            let expected =
                sealed_index(&stem, &name).filter(|index| segment_name(&stem, *index) == name);
            assert_eq!(canonical_sealed_index(&stem, &name), expected, "{name}");
        }
    }

    #[test]
    fn encoded_state_len_and_upper_bound_match_encoded_bytes() {
        let stem = format!("audit-{TEST_ENGINE_ID}-v5");
        let source = format!("{stem}.jsonl");
        let state = State {
            version: STATE_VERSION,
            destination: "receiver-\x01-\"quoted\"".into(),
            source: source.clone(),
            next_generation: u64::MAX,
            journals: vec![
                Journal {
                    generation: 1,
                    segment: segment_name(&stem, 1),
                    device: u64::MAX,
                    inode: u64::MAX,
                    fingerprint: "a".repeat(64),
                    fingerprint_len: FINGERPRINT_BYTES as u8,
                    observed_len: u64::MAX,
                    acknowledged: u64::MAX,
                    change_time: u64::MAX,
                    ..Journal::default()
                },
                Journal {
                    generation: 2,
                    segment: source.clone(),
                    device: 7,
                    inode: 9,
                    fingerprint: "b".repeat(64),
                    fingerprint_len: FINGERPRINT_BYTES as u8,
                    observed_len: 1024,
                    acknowledged: 512,
                    prepared: Some(Prepared {
                        start: 512,
                        end: 1024,
                        digest: "c".repeat(64),
                        records: 12,
                    }),
                    blocked: Some("blocked\nwith\t\"escapes\"".into()),
                    split_records: Some(4),
                    split_until: Some(1024),
                    change_time: 123_456_789,
                    ..Journal::default()
                },
            ],
            sealed: Vec::new(),
            gaps: vec![DeliveryGap {
                generation: 1,
                segment: segment_name(&stem, 1),
                start: u64::MAX - 1,
                end: Some(u64::MAX),
                reason: GapReason::ChangedPreparedRange,
            }],
            dropped_gaps: u64::MAX,
            overflow_floor: Some(u32::MAX),
            overflow_floor_change_time: u64::MAX,
        };
        let bytes = encode_state(&state).unwrap();
        let counted = encoded_state_len(&state).unwrap();
        let bound = max_encoded_state_bytes(&state);
        assert_eq!(counted, bytes.len() as u64);
        assert!(
            counted <= bound,
            "upper bound {bound} must cover actual length {counted}"
        );
    }

    #[test]
    fn fast_sealed_prepare_skips_discovery_and_falls_back_on_tamper_or_active_growth() {
        let (_dir, active, state_dir, recorder) = setup();
        let (mut worker, mut sink) = open_drained(&active, &state_dir);
        let sealed = seal_segments(&recorder, &active, 1, 3);
        // Adopt all three segments and drain the newly appended active row so
        // `active` (generation 1) is acknowledged ahead of the sealed backlog.
        worker.discover().unwrap();
        let active_batch = prepared_batch(&mut worker);
        assert_eq!(active_batch.segment, worker.state.source);
        complete(&mut worker, &active_batch, DeliveryStep::Accepted);

        // Create an unadopted seg4 on disk while seg1..seg3 are pending.
        // Preparing seg1 via `prepare_once` must hit `try_prepare_known_sealed`
        // and leave seg4 unadopted (proving full discovery was skipped).
        let stem = active.file_stem().unwrap().to_str().unwrap();
        let seg4 = active.with_file_name(segment_name(stem, 4));
        fs::write(&seg4, fs::read(&sealed[0]).unwrap()).unwrap();

        let seg1_batch = prepared_batch(&mut worker);
        assert!(seg1_batch.segment.ends_with("-seg000001.jsonl"));
        assert!(
            !worker
                .state
                .journals
                .iter()
                .any(|j| j.segment.ends_with("-seg000004.jsonl")),
            "fast path should skip directory discovery while delivering intact sealed segments"
        );
        // Replaying the prepared seg1 batch also stays on the fast path.
        let seg1_replay = prepared_batch(&mut worker);
        assert_eq!(seg1_replay, seg1_batch);
        assert!(
            !worker
                .state
                .journals
                .iter()
                .any(|j| j.segment.ends_with("-seg000004.jsonl"))
        );
        complete(&mut worker, &seg1_replay, DeliveryStep::Accepted);

        // Append to `active` while seg2..seg3 are pending: fast path must
        // notice `active` grew, fall back to discovery (adopting seg4 too),
        // and deliver the new active row before moving on.
        record(&recorder, "new-active-while-sealed-pending");
        let active_growth = prepared_batch(&mut worker);
        assert_eq!(active_growth.segment, worker.state.source);
        assert!(
            worker
                .state
                .journals
                .iter()
                .any(|j| j.segment.ends_with("-seg000004.jsonl"))
        );
        complete(&mut worker, &active_growth, DeliveryStep::Accepted);

        // Tamper with seg2's head while restoring its recorded change time
        // (simulating a rewrite within one clock tick).
        let mut bytes = fs::read(&sealed[1]).unwrap();
        bytes[1] = b'X';
        fs::write(&sealed[1], &bytes).unwrap();
        let meta = fs::metadata(&sealed[1]).unwrap();
        let journal = worker
            .state
            .journals
            .iter_mut()
            .find(|j| j.segment.ends_with("-seg000002.jsonl"))
            .unwrap();
        journal.change_time = change_time_ns(&meta);
        worker.publish().unwrap();

        // Fast path detects the head mismatch, falls back to discovery,
        // retires the tampered generation with a gap, and still delivers seg3 & seg4.
        assert_step(&mut worker, DeliveryStep::Gap);
        assert!(worker.gaps().iter().any(|gap| {
            gap.reason == GapReason::MissingSource && gap.segment.ends_with("-seg000002.jsonl")
        }));
        drain(&mut worker, &mut sink);
        assert!(
            sink.batches
                .iter()
                .any(|batch| batch.segment.ends_with("-seg000003.jsonl"))
        );
        assert!(
            sink.batches
                .iter()
                .any(|batch| batch.segment.ends_with("-seg000004.jsonl"))
        );
    }

    #[test]
    fn failed_discovery_invalidates_cache_so_retry_reloads_committed_cursor() {
        let (_dir, active, state_dir, recorder) = setup();
        let (mut worker, mut sink) = open_drained(&active, &state_dir);
        let stem = active.file_stem().unwrap().to_str().unwrap().to_owned();
        let seg1 = active.with_file_name(segment_name(&stem, 1));
        let bad_seg2 = active.with_file_name(segment_name(&stem, 2));

        // Rotate the acknowledged active file into seg1 and plant a directory
        // at seg2 so discovery observes seg1's rename first, then fails when
        // opening seg2 as a regular file.
        drop(recorder);
        fs::rename(&active, &seg1).unwrap();
        fs::create_dir(&bad_seg2).unwrap();
        assert!(worker.prepare_once().is_err());

        // Remove the bad directory and the rotated active file before retry.
        // Because the failed scan invalidated `last_disk_bytes`, `refresh`
        // reloads the committed cursor (which still tracks `active`) and
        // records the required `MissingSource` gap for the disappeared active.
        fs::remove_dir(&bad_seg2).unwrap();
        fs::remove_file(&seg1).unwrap();
        assert_eq!(worker.run_once(&mut sink).unwrap(), DeliveryStep::Gap);
        assert_eq!(worker.gaps().len(), 1);
        assert_eq!(worker.gaps()[0].reason, GapReason::MissingSource);
        assert_eq!(worker.gaps()[0].segment, worker.state.source);
    }

    #[test]
    fn bounded_line_reader_reuses_read_ahead_and_preserves_edge_cases() {
        struct CountingReader<'a> {
            data: &'a [u8],
            pos: usize,
            max_chunk: usize,
            reads: usize,
            bytes_read: usize,
        }
        impl Read for CountingReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let remaining = self.data.len() - self.pos;
                let n = remaining.min(buf.len()).min(self.max_chunk);
                buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                self.reads += 1;
                self.bytes_read += n;
                Ok(n)
            }
        }

        // 1. 96 x 512-byte records consume 12 sequential 4 KiB reads (48 KiB),
        //    and 96 x 320-byte records consume 8 sequential reads (32 KiB) —
        //    never 96 reads with backwards seeks (mdk#5214).
        for (line_len, expected_reads, expected_bytes) in
            [(512_usize, 12_usize, 96 * 512), (320, 8, 8 * 4096)]
        {
            let mut line = vec![b'x'; line_len];
            line[line_len - 1] = b'\n';
            let journal: Vec<u8> = std::iter::repeat_n(line.as_slice(), 1024)
                .flatten()
                .copied()
                .collect();
            let mut reader = BoundedLineReader::new(
                CountingReader {
                    data: &journal,
                    pos: 0,
                    max_chunk: usize::MAX,
                    reads: 0,
                    bytes_read: 0,
                },
                0,
                journal.len() as u64,
            );
            for i in 0..MAX_RECORDS {
                let (got, end, complete, oversized) = reader.read_line().unwrap();
                assert!(complete && !oversized);
                assert_eq!(got, line);
                assert_eq!(end, ((i + 1) * line_len) as u64);
            }
            assert_eq!(reader.reader.reads, expected_reads);
            assert_eq!(reader.reader.bytes_read, expected_bytes);
        }

        // 2. Oversized line followed by a valid line, plus torn tail stopped at
        //    the captured limit even when extra bytes follow in the backing slice.
        let mut mixed = vec![b'a'; MAX_LINE_BYTES + 17];
        mixed.push(b'\n');
        mixed.extend_from_slice(b"{\"ok\":true}\n");
        let valid_end = mixed.len() as u64;
        mixed.extend_from_slice(b"torn-without-newline");
        let captured_limit = mixed.len() as u64;
        mixed.extend_from_slice(b"-past-limit\n");

        let mut reader = BoundedLineReader::new(
            CountingReader {
                data: &mixed,
                pos: 0,
                max_chunk: 17,
                reads: 0,
                bytes_read: 0,
            },
            0,
            captured_limit,
        );
        let (over_bytes, over_end, over_complete, oversized) = reader.read_line().unwrap();
        assert!(over_complete && oversized);
        assert!(over_bytes.len() <= MAX_LINE_BYTES);
        assert_eq!(over_end, (MAX_LINE_BYTES + 18) as u64);

        let (ok_bytes, ok_end, ok_complete, ok_oversized) = reader.read_line().unwrap();
        assert!(ok_complete && !ok_oversized);
        assert_eq!(ok_bytes, b"{\"ok\":true}\n");
        assert_eq!(ok_end, valid_end);

        let (torn_bytes, torn_end, torn_complete, torn_oversized) = reader.read_line().unwrap();
        assert!(!torn_complete && !torn_oversized);
        assert_eq!(torn_bytes, b"torn-without-newline");
        assert_eq!(torn_end, captured_limit);
        assert_eq!(reader.reader.bytes_read, captured_limit as usize);

        // 3. Premature EOF (simulating file shrink below captured limit) stops cleanly.
        let shrunk = b"{\"a\":1}\npartial";
        let mut reader = BoundedLineReader::new(
            CountingReader {
                data: shrunk,
                pos: 0,
                max_chunk: usize::MAX,
                reads: 0,
                bytes_read: 0,
            },
            0,
            100,
        );
        let (first, end, complete, oversized) = reader.read_line().unwrap();
        assert!(complete && !oversized && first == b"{\"a\":1}\n" && end == 8);
        let (tail, end, complete, oversized) = reader.read_line().unwrap();
        assert!(!complete && !oversized && tail == b"partial" && end == shrunk.len() as u64);
    }

    #[test]
    fn prepare_batch_preserves_exact_bytes_digests_caps_and_replay_across_batches() {
        let (_dir, active, state_dir, recorder) = setup();
        for seq in 0..(MAX_RECORDS + 24) {
            record(&recorder, &format!("msg-{seq:03}"));
        }
        drop(recorder);

        let raw = fs::read(&active).unwrap();
        let total_records = raw.iter().filter(|&&b| b == b'\n').count();
        assert!(total_records > MAX_RECORDS);
        let mut worker = LocalAuditDelivery::open(&active, &state_dir, "receiver-A").unwrap();

        // First batch hits MAX_RECORDS (96) with exact bytes & SHA-256 digest.
        let first = prepared_batch(&mut worker);
        assert_eq!(first.bodies.len(), MAX_RECORDS);
        let joined_first: Vec<u8> = first.bodies.iter().flatten().copied().collect();
        assert_eq!(
            joined_first.as_slice(),
            &raw[first.token.start as usize..first.token.end as usize]
        );
        assert_eq!(first.token.digest, digest(&joined_first));

        // Retry replays the exact same prepared range and digest.
        let replay = prepared_batch(&mut worker);
        assert_eq!(replay.token, first.token);
        assert_eq!(replay.bodies, first.bodies);

        complete(&mut worker, &first, DeliveryStep::Accepted);

        // Second batch picks up seamlessly at `first.token.end` and delivers the remaining rows.
        let second = prepared_batch(&mut worker);
        assert_eq!(second.token.start, first.token.end);
        assert_eq!(second.token.end, raw.len() as u64);
        assert_eq!(second.bodies.len(), total_records - MAX_RECORDS);
        let joined_second: Vec<u8> = second.bodies.iter().flatten().copied().collect();
        assert_eq!(
            joined_second.as_slice(),
            &raw[second.token.start as usize..second.token.end as usize]
        );
        assert_eq!(second.token.digest, digest(&joined_second));
        complete(&mut worker, &second, DeliveryStep::Accepted);
        assert_step(&mut worker, DeliveryStep::Idle);
    }
}
