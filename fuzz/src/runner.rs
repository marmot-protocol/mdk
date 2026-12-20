//! Bounded corpus replay and killable subprocess multi-worker mutating fuzz runner.

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use fs_private::{create_dir_all_private, set_private_file_mode, write_private};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde::{Deserialize, Serialize};

use crate::privacy::{
    SanitizedFailure, SanitizedReport, check_corpus_bytes, is_ignored_corpus_file, sha256_hex,
};
use crate::{
    EXIT_CODE_CLI_OR_IO_ERROR, EXIT_CODE_TIMEOUT, MAX_INPUT_BYTES, MAX_SECONDS_PER_TARGET,
    MAX_WORKERS, TargetId, engine_version, read_file_bounded,
};

const POLL_INTERVAL: Duration = Duration::from_millis(10);
/// Default per-input hang window before promoting a stalled single input to
/// a `timeout` crash artifact.
pub const DEFAULT_PER_INPUT_TIMEOUT_SECS: u64 = 15;
const MAX_CAPTURED_STDERR_BYTES: usize = 4096;
const MAX_WORKER_RESULT_BYTES: usize = 8192;

/// Configuration for a bounded mutation fuzzing campaign.
#[derive(Clone, Debug)]
pub struct FuzzConfig {
    pub target: TargetId,
    pub corpus_dir: PathBuf,
    pub artifact_dir: PathBuf,
    pub iterations: u64,
    pub max_seconds: u64,
    pub workers: usize,
    pub seed: u64,
}

/// Parameters passed to a killable `fuzz-worker` child subprocess.
#[derive(Clone, Debug)]
pub struct WorkerLaunchSpec {
    pub target: TargetId,
    pub corpus_dir: PathBuf,
    pub iterations: u64,
    pub soft_deadline_ms: u64,
    pub seed: u64,
    pub inflight_path: PathBuf,
    pub progress_path: PathBuf,
    pub result_path: PathBuf,
}

/// Outcome of executing a single-input replay inside a kill-bounded subprocess.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplayOneOutcome {
    Passed,
    TargetFailure {
        exit_code: Option<i32>,
        stderr: String,
    },
    TimedOut,
    CliOrIoError {
        exit_code: i32,
        stderr: String,
    },
}

pub(crate) enum ChildStderrOutcome {
    Exited { status: ExitStatus, stderr: String },
    PollDeadlineReached,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WorkerOutcome {
    iterations: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    failure: Option<SanitizedFailure>,
}

enum WorkerOutcomeRead {
    Valid(WorkerOutcome),
    Missing,
    Invalid(String),
    IoError(String),
}

enum CutoffTermination {
    ExitedOnOwn(ExitStatus),
    KilledBySupervisor,
    PollError(String),
}

/// Replay all checked-in seeds and regressions for `target` under `corpus_root`.
pub fn replay_corpus(target: TargetId, corpus_root: &Path) -> Result<SanitizedReport, String> {
    let files = collect_corpus_files(corpus_root, target)?;
    let synthetic = synthetic_seeds_for_target(target);
    if files.is_empty() && synthetic.is_empty() {
        return Err(format!(
            "no seed files found under {}/{}/seeds",
            corpus_root.display(),
            target.as_str()
        ));
    }

    let started = Instant::now();
    let mut failure: Option<SanitizedFailure> = None;
    let mut replayed = 0_u64;

    for path in &files {
        let bytes = read_file_bounded(path, MAX_INPUT_BYTES + 1)
            .map_err(|err| format!("failed reading seed {}: {err}", path.display()))?;
        if bytes.len() > MAX_INPUT_BYTES {
            return Err(format!(
                "corpus file {} exceeds MAX_INPUT_BYTES ({MAX_INPUT_BYTES})",
                path.display(),
            ));
        }
        replayed += 1;
        if let Err(err) = target.run_caught(&bytes) {
            failure = Some(err);
            break;
        }
    }
    if failure.is_none() {
        for bytes in &synthetic {
            if bytes.len() > MAX_INPUT_BYTES {
                return Err(format!(
                    "synthetic seed for {} exceeds MAX_INPUT_BYTES ({MAX_INPUT_BYTES})",
                    target.as_str(),
                ));
            }
            replayed += 1;
            if let Err(err) = target.run_caught(bytes) {
                failure = Some(err);
                break;
            }
        }
    }

    Ok(SanitizedReport {
        schema_version: 1,
        mode: "replay".to_owned(),
        target: target.as_str().to_owned(),
        engine_version: engine_version().to_owned(),
        seed: 0,
        workers: 1,
        corpus_seeds: files.len() + synthetic.len(),
        iterations: replayed,
        elapsed_ms: started.elapsed().as_millis() as u64,
        status: if failure.is_some() {
            "failed".to_owned()
        } else {
            "ok".to_owned()
        },
        failure,
    })
}

/// Execute a bounded, deterministic multi-worker fuzzing run for `config.target`
/// using `std::env::current_exe()` (`marmot-fuzz`) as the worker subprocess binary.
pub fn run_fuzz_campaign(
    config: &FuzzConfig,
) -> Result<(SanitizedReport, Option<PathBuf>), String> {
    let exe = std::env::current_exe()
        .map_err(|err| format!("resolve current executable path for fuzz worker: {err}"))?;
    run_fuzz_campaign_with_exe(config, &exe)
}

/// Execute a bounded fuzzing campaign using an explicit `worker_exe` path to
/// `marmot-fuzz`.
pub fn run_fuzz_campaign_with_exe(
    config: &FuzzConfig,
    worker_exe: &Path,
) -> Result<(SanitizedReport, Option<PathBuf>), String> {
    run_fuzz_campaign_with_spawn(config, |spec| default_worker_command(worker_exe, spec))
}

struct ActiveWorker {
    child: Option<Child>,
    inflight_path: PathBuf,
    progress_path: PathBuf,
    result_path: PathBuf,
    iterations: u64,
    last_started: u64,
    last_completed: u64,
    last_progress_at: Instant,
}

fn truncate_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn truncate_utf8_suffix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut start = s.len() - max_bytes;
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    &s[start..]
}

pub(crate) fn parse_error_class_line(line: &str) -> Option<(bool, String)> {
    let pos = line.find("class=")?;
    let token = line[pos + "class=".len()..]
        .split(char::is_whitespace)
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)?;
    Some((line.contains("replay-one failed:"), token))
}

fn record_stderr_diag_line(
    line_bytes: &[u8],
    best_replay_line: &mut Option<String>,
    fallback_class_line: &mut Option<String>,
) {
    if line_bytes.is_empty() {
        return;
    }
    let line = String::from_utf8_lossy(line_bytes)
        .trim_end_matches('\r')
        .to_owned();
    let Some((is_replay, _token)) = parse_error_class_line(&line) else {
        return;
    };
    if is_replay {
        if best_replay_line.is_none() {
            *best_replay_line = Some(line);
        }
    } else if fallback_class_line.is_none() {
        *fallback_class_line = Some(line);
    }
}

fn drain_bounded_stderr<R: std::io::Read>(mut reader: R) -> String {
    const HALF: usize = MAX_CAPTURED_STDERR_BYTES / 2;
    const MAX_TRACKED_LINE_BYTES: usize = 512;
    const TRUNC_MARKER: &str = "\n...[truncated]...\n";

    let mut head: Vec<u8> = Vec::new();
    let mut tail: VecDeque<u8> = VecDeque::new();
    let mut truncated = false;
    let mut line_buf: Vec<u8> = Vec::new();
    let mut best_replay_line: Option<String> = None;
    let mut fallback_class_line: Option<String> = None;

    let mut chunk = [0_u8; 4096];
    loop {
        let n = match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        for &b in &chunk[..n] {
            if b == b'\n' {
                record_stderr_diag_line(&line_buf, &mut best_replay_line, &mut fallback_class_line);
                line_buf.clear();
            } else if line_buf.len() < MAX_TRACKED_LINE_BYTES {
                line_buf.push(b);
            }

            if !truncated {
                if head.len() < MAX_CAPTURED_STDERR_BYTES {
                    head.push(b);
                } else {
                    truncated = true;
                    tail = VecDeque::with_capacity(HALF);
                    tail.extend(head.drain(HALF..));
                    if tail.len() == HALF {
                        tail.pop_front();
                    }
                    tail.push_back(b);
                }
            } else {
                if tail.len() == HALF {
                    tail.pop_front();
                }
                tail.push_back(b);
            }
        }
    }
    record_stderr_diag_line(&line_buf, &mut best_replay_line, &mut fallback_class_line);

    if !truncated {
        let lossy = String::from_utf8_lossy(&head);
        return truncate_utf8_prefix(&lossy, MAX_CAPTURED_STDERR_BYTES).to_owned();
    }

    let diag = best_replay_line.or(fallback_class_line);
    let diag_reserve = diag.as_ref().map_or(0, |d| 1 + d.len());
    let body_budget = MAX_CAPTURED_STDERR_BYTES
        .saturating_sub(TRUNC_MARKER.len())
        .saturating_sub(diag_reserve);
    let head_budget = body_budget / 2;
    let tail_budget = body_budget - head_budget;

    let head_lossy = String::from_utf8_lossy(&head);
    let head_part = truncate_utf8_prefix(&head_lossy, head_budget);

    let tail_bytes: Vec<u8> = tail.into_iter().collect();
    let tail_lossy = String::from_utf8_lossy(&tail_bytes);
    let tail_part = truncate_utf8_suffix(&tail_lossy, tail_budget);

    let mut out = String::with_capacity(MAX_CAPTURED_STDERR_BYTES);
    out.push_str(head_part);
    out.push_str(TRUNC_MARKER);
    out.push_str(tail_part);
    if let Some(d) = diag.as_deref()
        && !out.lines().any(|line| line.trim_end_matches('\r') == d)
        && out.len() + 1 + d.len() <= MAX_CAPTURED_STDERR_BYTES
    {
        out.push('\n');
        out.push_str(d);
    }
    out
}

/// Execute a fresh-process command with bounded piped stderr capture up to
/// `poll_deadline`, killing and reaping the child if `poll_deadline` expires.
pub(crate) fn run_child_capture_stderr(
    mut command: Command,
    poll_deadline: Instant,
) -> Result<ChildStderrOutcome, String> {
    let mut child = command
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("spawn subprocess: {err}"))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "missing piped child stderr".to_owned())?;
    let stderr_reader = std::thread::spawn(move || drain_bounded_stderr(stderr_pipe));

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let stderr = stderr_reader.join().unwrap_or_default();
                return Ok(ChildStderrOutcome::Exited { status, stderr });
            }
            Ok(None) => {
                let now = Instant::now();
                if now >= poll_deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    drop(stderr_reader);
                    return Ok(ChildStderrOutcome::PollDeadlineReached);
                }
                let remaining = poll_deadline.saturating_duration_since(now);
                std::thread::sleep(remaining.min(POLL_INTERVAL));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                drop(stderr_reader);
                return Err(format!("poll subprocess: {err}"));
            }
        }
    }
}

/// Execute a single-input replay subprocess bounded by `timeout`, killing it
/// cleanly on expiry and mapping exit code `2` to [`ReplayOneOutcome::CliOrIoError`].
pub fn run_replay_one_bounded(
    command: Command,
    timeout: Duration,
) -> Result<ReplayOneOutcome, String> {
    let deadline = Instant::now() + timeout.max(Duration::from_millis(1));
    match run_child_capture_stderr(command, deadline)? {
        ChildStderrOutcome::PollDeadlineReached => Ok(ReplayOneOutcome::TimedOut),
        ChildStderrOutcome::Exited { status, stderr } => {
            if status.success() {
                return Ok(ReplayOneOutcome::Passed);
            }
            match status.code() {
                Some(code) if code == i32::from(EXIT_CODE_CLI_OR_IO_ERROR) => {
                    Ok(ReplayOneOutcome::CliOrIoError {
                        exit_code: code,
                        stderr,
                    })
                }
                Some(code) if code == i32::from(EXIT_CODE_TIMEOUT) => {
                    Ok(ReplayOneOutcome::TimedOut)
                }
                exit_code => Ok(ReplayOneOutcome::TargetFailure { exit_code, stderr }),
            }
        }
    }
}

/// Write monotonic worker `(started, completed)` step counts to a private
/// 16-byte progress file in a single write syscall.
pub fn write_worker_progress_file(path: &Path, started: u64, completed: u64) -> Result<(), String> {
    ensure_private_parent(path)?;
    let mut opts = OpenOptions::new();
    #[expect(
        clippy::disallowed_methods,
        reason = "one 16-byte write per progress step, without fs_private::write_private's fsync; set_private_file_mode creates it 0600"
    )]
    opts.write(true).create(true).truncate(true);
    set_private_file_mode(&mut opts);
    let mut file = opts
        .open(path)
        .map_err(|err| format!("open worker progress file {}: {err}", path.display()))?;
    write_progress_record(&mut file, started, completed, path)
}

/// Persist monotonic `(started, completed)` counts at offset 0 of an open progress handle.
pub fn write_progress_record(
    file: &mut File,
    started: u64,
    completed: u64,
    progress_path: &Path,
) -> Result<(), String> {
    let mut record = [0_u8; 16];
    record[..8].copy_from_slice(&started.to_le_bytes());
    record[8..].copy_from_slice(&completed.to_le_bytes());
    file.seek(SeekFrom::Start(0)).map_err(|err| {
        format!(
            "seek worker progress file {}: {err}",
            progress_path.display()
        )
    })?;
    file.write_all(&record).map_err(|err| {
        format!(
            "write worker progress file {}: {err}",
            progress_path.display()
        )
    })?;
    file.flush().map_err(|err| {
        format!(
            "flush worker progress file {}: {err}",
            progress_path.display()
        )
    })
}

fn read_worker_progress(path: &Path) -> Option<(u64, u64)> {
    let raw = read_file_bounded(path, 16).ok()?;
    if raw.len() < 16 {
        return None;
    }
    let started = u64::from_le_bytes(raw[..8].try_into().ok()?);
    let completed = u64::from_le_bytes(raw[8..16].try_into().ok()?);
    Some((started, completed))
}

fn has_input_in_flight(worker: &ActiveWorker) -> bool {
    if let Some((started, completed)) = read_worker_progress(&worker.progress_path) {
        started > completed
    } else {
        worker.inflight_path.exists()
    }
}

fn build_fuzz_report(
    config: &FuzzConfig,
    workers: usize,
    corpus_seeds: usize,
    started: Instant,
    iterations: u64,
    failure: Option<SanitizedFailure>,
) -> SanitizedReport {
    SanitizedReport {
        schema_version: 1,
        mode: "fuzz".to_owned(),
        target: config.target.as_str().to_owned(),
        engine_version: engine_version().to_owned(),
        seed: config.seed,
        workers,
        corpus_seeds,
        iterations,
        elapsed_ms: started.elapsed().as_millis() as u64,
        status: if failure.is_some() {
            "failed".to_owned()
        } else {
            "ok".to_owned()
        },
        failure,
    }
}

fn promote_timeout_failure(
    config: &FuzzConfig,
    workers: usize,
    corpus_seeds: usize,
    started: Instant,
    active_workers: &mut [ActiveWorker],
    stalled_idx: usize,
) -> Result<(SanitizedReport, Option<PathBuf>), String> {
    let terminations: Vec<Option<CutoffTermination>> = active_workers
        .iter_mut()
        .map(terminate_active_for_cutoff)
        .collect();
    classify_cutoff_outcomes(
        config,
        workers,
        corpus_seeds,
        started,
        active_workers,
        terminations,
        Some(stalled_idx),
    )
}

/// Execute a bounded fuzzing campaign with a custom worker command builder,
/// enforcing `--max-seconds` and [`DEFAULT_PER_INPUT_TIMEOUT_SECS`] by polling
/// `try_wait()` and per-input progress files and killing any stalled workers.
pub fn run_fuzz_campaign_with_spawn<F>(
    config: &FuzzConfig,
    build_command: F,
) -> Result<(SanitizedReport, Option<PathBuf>), String>
where
    F: FnMut(&WorkerLaunchSpec) -> Command,
{
    let per_input_timeout = Duration::from_secs(DEFAULT_PER_INPUT_TIMEOUT_SECS);
    run_fuzz_campaign_with_spawn_and_hang_window(config, per_input_timeout, build_command)
}

/// Execute a bounded fuzzing campaign with a custom worker command builder and
/// explicit per-input stall timeout window.
pub fn run_fuzz_campaign_with_spawn_and_hang_window<F>(
    config: &FuzzConfig,
    per_input_timeout: Duration,
    mut build_command: F,
) -> Result<(SanitizedReport, Option<PathBuf>), String>
where
    F: FnMut(&WorkerLaunchSpec) -> Command,
{
    let seed_files = collect_corpus_files(&config.corpus_dir, config.target)?;
    let synthetic_count = synthetic_seeds_for_target(config.target).len();
    if seed_files.is_empty() && synthetic_count == 0 {
        return Err(format!(
            "no seed inputs loaded for target {} under {}",
            config.target.as_str(),
            config.corpus_dir.display()
        ));
    }

    let corpus_seeds = seed_files.len() + synthetic_count;
    let workers = config.workers.clamp(1, MAX_WORKERS);
    let max_seconds = config.max_seconds.clamp(1, MAX_SECONDS_PER_TARGET);
    let per_input_timeout = per_input_timeout.max(Duration::from_millis(1));
    let per_worker_iters = divide_iterations(config.iterations.max(1), workers);
    let grace_ms = if max_seconds >= 5 { 2_000 } else { 150 };
    let soft_deadline_ms = max_seconds
        .saturating_mul(1_000)
        .saturating_sub(grace_ms)
        .max(1);

    let supervisor_dir = tempfile::Builder::new()
        .prefix("marmot-fuzz-workers-")
        .tempdir()
        .map_err(|err| format!("create private worker supervisor dir: {err}"))?;

    let started = Instant::now();
    let hard_deadline = started + Duration::from_secs(max_seconds);

    let mut active_workers: Vec<ActiveWorker> = Vec::with_capacity(per_worker_iters.len());
    for (worker_idx, iter_budget) in per_worker_iters.into_iter().enumerate() {
        let worker_seed =
            config.seed ^ ((worker_idx as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let inflight_path = supervisor_dir
            .path()
            .join(format!("worker-{worker_idx}-inflight.bin"));
        let progress_path = supervisor_dir
            .path()
            .join(format!("worker-{worker_idx}-progress.bin"));
        let result_path = supervisor_dir
            .path()
            .join(format!("worker-{worker_idx}-result.json"));
        let spec = WorkerLaunchSpec {
            target: config.target,
            corpus_dir: config.corpus_dir.clone(),
            iterations: iter_budget,
            soft_deadline_ms,
            seed: worker_seed,
            inflight_path: inflight_path.clone(),
            progress_path: progress_path.clone(),
            result_path: result_path.clone(),
        };
        let mut command = build_command(&spec);
        let child = command
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| {
                kill_all_active(&mut active_workers);
                format!("spawn fuzz worker {worker_idx}: {err}")
            })?;
        active_workers.push(ActiveWorker {
            child: Some(child),
            inflight_path,
            progress_path,
            result_path,
            iterations: 0,
            last_started: 0,
            last_completed: 0,
            last_progress_at: Instant::now(),
        });
    }

    loop {
        let mut first_failure: Option<(SanitizedFailure, Vec<u8>)> = None;
        let mut any_running = false;

        for idx in 0..active_workers.len() {
            let Some(child) = active_workers[idx].child.as_mut() else {
                continue;
            };
            match child.try_wait() {
                Ok(Some(status)) => {
                    active_workers[idx].child = None;
                    let outcome_read = read_worker_outcome(&active_workers[idx].result_path);
                    if let WorkerOutcomeRead::Valid(ref parsed) = outcome_read {
                        active_workers[idx].iterations =
                            active_workers[idx].iterations.max(parsed.iterations);
                        if parsed.iterations > active_workers[idx].last_completed {
                            active_workers[idx].last_completed = parsed.iterations;
                        }
                    }
                    match classify_natural_worker_exit(
                        status,
                        outcome_read,
                        &active_workers[idx].inflight_path,
                    ) {
                        Ok(None) => {}
                        Ok(Some(failure_and_bytes)) => {
                            first_failure = Some(failure_and_bytes);
                            break;
                        }
                        Err(err) => {
                            kill_all_active(&mut active_workers);
                            return Err(err);
                        }
                    }
                }
                Ok(None) => {
                    any_running = true;
                    if let Some((started_step, completed_step)) =
                        read_worker_progress(&active_workers[idx].progress_path)
                    {
                        let worker = &mut active_workers[idx];
                        if started_step > worker.last_started {
                            if worker.last_started == 0 && completed_step == 0 {
                                worker.last_progress_at = Instant::now();
                            }
                            worker.last_started = started_step;
                        }
                        if completed_step > worker.last_completed {
                            worker.last_completed = completed_step;
                            worker.iterations = worker.iterations.max(completed_step);
                            worker.last_progress_at = Instant::now();
                        }
                    }
                }
                Err(err) => {
                    kill_all_active(&mut active_workers);
                    return Err(format!("poll fuzz worker process: {err}"));
                }
            }
        }

        if let Some((failure, bytes)) = first_failure {
            kill_all_active(&mut active_workers);
            return finalize_worker_failure(
                config,
                workers,
                corpus_seeds,
                started,
                &active_workers,
                failure,
                &bytes,
            );
        }

        if !any_running {
            let total_iterations: u64 = active_workers.iter().map(|w| w.iterations).sum();
            let report = build_fuzz_report(
                config,
                workers,
                corpus_seeds,
                started,
                total_iterations,
                None,
            );
            return Ok((report, None));
        }

        let now = Instant::now();
        if let Some(stalled_idx) = active_workers.iter().position(|w| {
            w.child.is_some()
                && has_input_in_flight(w)
                && now.saturating_duration_since(w.last_progress_at) >= per_input_timeout
        }) {
            return promote_timeout_failure(
                config,
                workers,
                corpus_seeds,
                started,
                &mut active_workers,
                stalled_idx,
            );
        }

        if now >= hard_deadline {
            // Running workers did not exceed per_input_timeout (including a
            // recently started first input) and simply reached the campaign
            // wall-clock bound cleanly. Preserve exit statuses from workers
            // that exited on their own plus any late failures written before
            // cleanup killed still-running workers.
            let terminations: Vec<Option<CutoffTermination>> = active_workers
                .iter_mut()
                .map(terminate_active_for_cutoff)
                .collect();
            return classify_cutoff_outcomes(
                config,
                workers,
                corpus_seeds,
                started,
                &mut active_workers,
                terminations,
                None,
            );
        }

        let next_stall_deadline = active_workers
            .iter()
            .filter(|w| w.child.is_some())
            .map(|w| w.last_progress_at + per_input_timeout)
            .min()
            .unwrap_or(hard_deadline);
        let remaining = hard_deadline
            .min(next_stall_deadline)
            .saturating_duration_since(now);
        std::thread::sleep(remaining.min(POLL_INTERVAL));
    }
}

/// Entrypoint executed inside each killable child `fuzz-worker` subprocess.
/// Returns `Ok(true)` when completed without failure, or `Ok(false)` when a
/// panic/assertion failure was caught (having written `spec.result_path`).
pub fn run_fuzz_worker(spec: &WorkerLaunchSpec) -> Result<bool, String> {
    let seed_inputs = load_seed_buffers(&spec.corpus_dir, spec.target)?;
    if seed_inputs.is_empty() {
        return Err(format!(
            "no seed inputs loaded for target {} under {}",
            spec.target.as_str(),
            spec.corpus_dir.display()
        ));
    }

    ensure_private_parent(&spec.inflight_path)?;
    ensure_private_parent(&spec.progress_path)?;
    ensure_private_parent(&spec.result_path)?;

    let mut progress_opts = OpenOptions::new();
    #[expect(
        clippy::disallowed_methods,
        reason = "the handle is rewritten in place; fs_private::set_private_file_mode creates it 0600"
    )]
    progress_opts.write(true).create(true).truncate(true);
    set_private_file_mode(&mut progress_opts);
    let mut progress_file = progress_opts.open(&spec.progress_path).map_err(|err| {
        format!(
            "open private progress file {}: {err}",
            spec.progress_path.display()
        )
    })?;
    write_progress_record(&mut progress_file, 0, 0, &spec.progress_path)?;

    let deadline = Instant::now() + Duration::from_millis(spec.soft_deadline_ms.max(1));
    let mut rng = StdRng::seed_from_u64(spec.seed);
    let mut buf = Vec::with_capacity(4096);
    let tokens = seam_tokens(spec.target);
    let mut executed = 0_u64;
    let mut failure: Option<SanitizedFailure> = None;
    let mut inflight_file: Option<File> = None;

    for step in 0..spec.iterations {
        if Instant::now() >= deadline {
            break;
        }
        buf.clear();
        if (step as usize) < seed_inputs.len() {
            buf.extend_from_slice(&seed_inputs[step as usize]);
        } else {
            let base = &seed_inputs[rng.gen_range(0..seed_inputs.len())];
            buf.extend_from_slice(base);
            let passes = rng.gen_range(1..=4);
            for _ in 0..passes {
                mutate_buffer(&mut buf, &seed_inputs, tokens, &mut rng);
            }
        }
        if buf.len() > MAX_INPUT_BYTES {
            buf.truncate(MAX_INPUT_BYTES);
        }

        let file = match inflight_file.as_mut() {
            Some(file) => file,
            None => {
                let mut inflight_opts = OpenOptions::new();
                #[expect(
                    clippy::disallowed_methods,
                    reason = "the handle is rewritten in place; fs_private::set_private_file_mode creates it 0600"
                )]
                inflight_opts.write(true).create(true).truncate(true);
                set_private_file_mode(&mut inflight_opts);
                let opened = inflight_opts.open(&spec.inflight_path).map_err(|err| {
                    format!(
                        "open private inflight file {}: {err}",
                        spec.inflight_path.display()
                    )
                })?;
                inflight_file.insert(opened)
            }
        };
        write_inflight_input(file, &buf, &spec.inflight_path)?;

        let current_step = executed + 1;
        write_progress_record(
            &mut progress_file,
            current_step,
            executed,
            &spec.progress_path,
        )?;

        executed = current_step;
        match spec.target.run_caught(&buf) {
            Ok(()) => {
                write_progress_record(&mut progress_file, executed, executed, &spec.progress_path)?;
            }
            Err(err) => {
                failure = Some(err);
                break;
            }
        }
    }

    let outcome = WorkerOutcome {
        iterations: executed,
        failure: failure.clone(),
    };
    let encoded = serde_json::to_vec(&outcome)
        .map_err(|err| format!("serialize worker outcome JSON: {err}"))?;
    write_private(&spec.result_path, &encoded)
        .map_err(|err| format!("write worker outcome {}: {err}", spec.result_path.display()))?;

    Ok(failure.is_none())
}

fn default_worker_command(worker_exe: &Path, spec: &WorkerLaunchSpec) -> Command {
    let mut cmd = Command::new(worker_exe);
    cmd.args([
        "fuzz-worker",
        "--target",
        spec.target.as_str(),
        "--corpus-dir",
    ])
    .arg(&spec.corpus_dir)
    .args([
        "--iterations",
        &spec.iterations.to_string(),
        "--soft-deadline-ms",
        &spec.soft_deadline_ms.to_string(),
        "--seed",
        &spec.seed.to_string(),
        "--inflight-path",
    ])
    .arg(&spec.inflight_path)
    .arg("--progress-path")
    .arg(&spec.progress_path)
    .arg("--result-path")
    .arg(&spec.result_path);
    cmd
}

fn kill_all_active(workers: &mut [ActiveWorker]) {
    for worker in workers {
        if let Some(mut child) = worker.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Persist the current fuzz candidate to the worker's in-flight file before
/// recording step progress or executing the target.
pub fn write_inflight_input(
    file: &mut File,
    bytes: &[u8],
    inflight_path: &Path,
) -> Result<(), String> {
    file.seek(SeekFrom::Start(0)).map_err(|err| {
        format!(
            "seek private inflight file {}: {err}",
            inflight_path.display()
        )
    })?;
    file.write_all(bytes).map_err(|err| {
        format!(
            "write private inflight file {}: {err}",
            inflight_path.display()
        )
    })?;
    file.set_len(bytes.len() as u64).map_err(|err| {
        format!(
            "truncate private inflight file {}: {err}",
            inflight_path.display()
        )
    })?;
    file.flush().map_err(|err| {
        format!(
            "flush private inflight file {}: {err}",
            inflight_path.display()
        )
    })
}

fn finalize_worker_failure(
    config: &FuzzConfig,
    workers: usize,
    corpus_seeds: usize,
    started: Instant,
    active_workers: &[ActiveWorker],
    failure: SanitizedFailure,
    bytes: &[u8],
) -> Result<(SanitizedReport, Option<PathBuf>), String> {
    let total_iterations: u64 = active_workers.iter().map(|w| w.iterations).sum();
    let crash_path = save_crash_artifact(&config.artifact_dir, config.target, &failure, bytes)?;
    let report = build_fuzz_report(
        config,
        workers,
        corpus_seeds,
        started,
        total_iterations.max(1),
        Some(failure),
    );
    Ok((report, crash_path))
}

fn worker_aborted_failure(inflight_path: &Path) -> Result<(SanitizedFailure, Vec<u8>), String> {
    let bytes = read_inflight_input(inflight_path, None)?;
    let failure = SanitizedFailure {
        input_sha256: sha256_hex(&bytes),
        input_len: bytes.len(),
        error_class: "worker_aborted".to_owned(),
    };
    Ok((failure, bytes))
}

fn classify_natural_worker_exit(
    status: ExitStatus,
    outcome_read: WorkerOutcomeRead,
    inflight_path: &Path,
) -> Result<Option<(SanitizedFailure, Vec<u8>)>, String> {
    let is_cli_io_err = status.code() == Some(i32::from(EXIT_CODE_CLI_OR_IO_ERROR));
    match outcome_read {
        WorkerOutcomeRead::IoError(err) => {
            Err(format!("host I/O error reading fuzz worker result: {err}"))
        }
        WorkerOutcomeRead::Valid(outcome) => {
            if let Some(failure) = outcome.failure {
                let bytes = read_inflight_input(inflight_path, Some(&failure))?;
                return Ok(Some((failure, bytes)));
            }
            if status.success() {
                Ok(None)
            } else if is_cli_io_err {
                Err(format!(
                    "fuzz worker exited with CLI/IO error (exit code {EXIT_CODE_CLI_OR_IO_ERROR})"
                ))
            } else {
                Ok(Some(worker_aborted_failure(inflight_path)?))
            }
        }
        WorkerOutcomeRead::Missing => {
            if is_cli_io_err {
                Err(format!(
                    "fuzz worker exited with CLI/IO error (exit code {EXIT_CODE_CLI_OR_IO_ERROR})"
                ))
            } else if status.success() {
                Err("fuzz worker exited 0 without writing a result file".to_owned())
            } else if inflight_path.exists() {
                Ok(Some(worker_aborted_failure(inflight_path)?))
            } else {
                Err(format!(
                    "fuzz worker exited abnormally ({status}) before starting any input"
                ))
            }
        }
        WorkerOutcomeRead::Invalid(reason) => {
            if is_cli_io_err {
                Err(format!(
                    "fuzz worker exited with CLI/IO error (exit code {EXIT_CODE_CLI_OR_IO_ERROR})"
                ))
            } else if status.success() {
                Err(format!(
                    "fuzz worker exited 0 with invalid result file: {reason}"
                ))
            } else if inflight_path.exists() {
                Ok(Some(worker_aborted_failure(inflight_path)?))
            } else {
                Err(format!(
                    "fuzz worker exited abnormally ({status}) with invalid result file: {reason}"
                ))
            }
        }
    }
}

fn terminate_active_for_cutoff(worker: &mut ActiveWorker) -> Option<CutoffTermination> {
    let mut child = worker.child.take()?;
    match child.try_wait() {
        Ok(Some(status)) => Some(CutoffTermination::ExitedOnOwn(status)),
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            Some(CutoffTermination::PollError(format!(
                "poll fuzz worker process: {err}"
            )))
        }
        Ok(None) => {
            let _ = child.kill();
            match child.wait() {
                Ok(status) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::process::ExitStatusExt;
                        if status.code().is_some() || status.signal().is_some_and(|sig| sig != 9) {
                            Some(CutoffTermination::ExitedOnOwn(status))
                        } else {
                            Some(CutoffTermination::KilledBySupervisor)
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        Some(CutoffTermination::KilledBySupervisor)
                    }
                }
                Err(err) => Some(CutoffTermination::PollError(format!(
                    "wait fuzz worker process: {err}"
                ))),
            }
        }
    }
}

fn classify_cutoff_outcomes(
    config: &FuzzConfig,
    workers: usize,
    corpus_seeds: usize,
    started: Instant,
    active_workers: &mut [ActiveWorker],
    terminations: Vec<Option<CutoffTermination>>,
    fallback_timeout_idx: Option<usize>,
) -> Result<(SanitizedReport, Option<PathBuf>), String> {
    let mut outcome_reads: Vec<WorkerOutcomeRead> = Vec::with_capacity(active_workers.len());
    for worker in active_workers.iter_mut() {
        let read = read_worker_outcome(&worker.result_path);
        if let WorkerOutcomeRead::Valid(ref outcome) = read {
            worker.iterations = worker.iterations.max(outcome.iterations);
        }
        outcome_reads.push(read);
    }

    let stalled_still_qualifies = fallback_timeout_idx.is_some_and(|idx| {
        matches!(
            terminations.get(idx),
            Some(Some(CutoffTermination::KilledBySupervisor))
        ) && matches!(
            outcome_reads.get(idx),
            Some(WorkerOutcomeRead::Missing | WorkerOutcomeRead::Invalid(_))
        )
    });

    let mut late_failure: Option<(SanitizedFailure, Vec<u8>)> = None;
    let mut first_error: Option<String> = None;

    for (idx, (term, outcome_read)) in terminations.into_iter().zip(outcome_reads).enumerate() {
        match term {
            Some(CutoffTermination::ExitedOnOwn(status)) => {
                match classify_natural_worker_exit(
                    status,
                    outcome_read,
                    &active_workers[idx].inflight_path,
                ) {
                    Ok(Some(failure_and_bytes)) => {
                        if late_failure.is_none() {
                            late_failure = Some(failure_and_bytes);
                        }
                    }
                    Ok(None) => {}
                    Err(err) => {
                        if first_error.is_none() {
                            first_error = Some(err);
                        }
                    }
                }
            }
            Some(CutoffTermination::KilledBySupervisor) | None => match outcome_read {
                WorkerOutcomeRead::Valid(outcome) => {
                    if late_failure.is_none()
                        && let Some(failure) = outcome.failure
                    {
                        match read_inflight_input(
                            &active_workers[idx].inflight_path,
                            Some(&failure),
                        ) {
                            Ok(bytes) => late_failure = Some((failure, bytes)),
                            Err(err) => {
                                if first_error.is_none() {
                                    first_error = Some(err);
                                }
                            }
                        }
                    }
                }
                WorkerOutcomeRead::IoError(err) => {
                    if first_error.is_none() {
                        first_error =
                            Some(format!("host I/O error reading fuzz worker result: {err}"));
                    }
                }
                WorkerOutcomeRead::Missing | WorkerOutcomeRead::Invalid(_) => {}
            },
            Some(CutoffTermination::PollError(err)) => {
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
        }
    }

    if let Some((failure, bytes)) = late_failure {
        return finalize_worker_failure(
            config,
            workers,
            corpus_seeds,
            started,
            active_workers,
            failure,
            &bytes,
        );
    }
    if stalled_still_qualifies && let Some(stalled_idx) = fallback_timeout_idx {
        let bytes = read_inflight_input(&active_workers[stalled_idx].inflight_path, None)?;
        let failure = SanitizedFailure {
            input_sha256: sha256_hex(&bytes),
            input_len: bytes.len(),
            error_class: "timeout".to_owned(),
        };
        return finalize_worker_failure(
            config,
            workers,
            corpus_seeds,
            started,
            active_workers,
            failure,
            &bytes,
        );
    }
    if let Some(err) = first_error {
        return Err(err);
    }

    let total_iterations: u64 = active_workers.iter().map(|w| w.iterations).sum();
    let report = build_fuzz_report(
        config,
        workers,
        corpus_seeds,
        started,
        total_iterations,
        None,
    );
    Ok((report, None))
}

fn read_worker_outcome(path: &Path) -> WorkerOutcomeRead {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return WorkerOutcomeRead::Missing;
        }
        Err(err) => {
            return WorkerOutcomeRead::IoError(format!(
                "open worker outcome {}: {err}",
                path.display()
            ));
        }
    };
    let mut raw = Vec::with_capacity(MAX_WORKER_RESULT_BYTES.min(4096));
    let limit = u64::try_from(MAX_WORKER_RESULT_BYTES + 1).unwrap_or(u64::MAX);
    if let Err(err) = file.take(limit).read_to_end(&mut raw) {
        return WorkerOutcomeRead::IoError(format!(
            "read worker outcome {}: {err}",
            path.display()
        ));
    }
    if raw.len() > MAX_WORKER_RESULT_BYTES {
        return WorkerOutcomeRead::Invalid(format!(
            "worker outcome {} exceeds {MAX_WORKER_RESULT_BYTES} bytes",
            path.display()
        ));
    }
    match serde_json::from_slice(&raw) {
        Ok(outcome) => WorkerOutcomeRead::Valid(outcome),
        Err(err) => {
            WorkerOutcomeRead::Invalid(format!("parse worker outcome {}: {err}", path.display()))
        }
    }
}

fn read_inflight_input(
    path: &Path,
    expected: Option<&SanitizedFailure>,
) -> Result<Vec<u8>, String> {
    let bytes = read_file_bounded(path, MAX_INPUT_BYTES + 1)
        .map_err(|err| format!("read private inflight file {}: {err}", path.display()))?;
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(format!(
            "private inflight file {} exceeds MAX_INPUT_BYTES ({MAX_INPUT_BYTES})",
            path.display()
        ));
    }
    if let Some(failure) = expected {
        let actual_sha = sha256_hex(&bytes);
        if bytes.len() != failure.input_len || actual_sha != failure.input_sha256 {
            return Err(format!(
                "private inflight file {} does not match worker failure digest (expected len={} sha256={}, got len={} sha256={})",
                path.display(),
                failure.input_len,
                failure.input_sha256,
                bytes.len(),
                actual_sha,
            ));
        }
    }
    Ok(bytes)
}

fn save_crash_artifact(
    artifact_dir: &Path,
    target: TargetId,
    failure: &SanitizedFailure,
    bytes: &[u8],
) -> Result<Option<PathBuf>, String> {
    if check_corpus_bytes(bytes).is_err() {
        return Ok(None);
    }
    create_dir_all_private(artifact_dir).map_err(|err| {
        format!(
            "create private artifact dir {}: {err}",
            artifact_dir.display()
        )
    })?;
    let sha_prefix = &failure.input_sha256[..failure.input_sha256.len().min(16)];
    let path = artifact_dir.join(format!("crash-{}-{}.bin", target.as_str(), sha_prefix));
    write_private(&path, bytes)
        .map_err(|err| format!("write crash artifact {}: {err}", path.display()))?;
    Ok(Some(path))
}

fn ensure_private_parent(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        create_dir_all_private(parent)
            .map_err(|err| format!("create private parent dir {}: {err}", parent.display()))?;
    }
    Ok(())
}

fn divide_iterations(total: u64, workers: usize) -> Vec<u64> {
    let w = workers as u64;
    let base = total / w;
    let rem = total % w;
    (0..w)
        .map(|idx| base + u64::from(idx < rem))
        .filter(|count| *count > 0)
        .collect()
}

fn collect_corpus_files(corpus_root: &Path, target: TargetId) -> Result<Vec<PathBuf>, String> {
    let target_dir = corpus_root.join(target.as_str());
    let mut files = Vec::new();
    for subdir in ["seeds", "regressions"] {
        let dir = target_dir.join(subdir);
        if !dir.exists() {
            continue;
        }
        let mut entries = fs::read_dir(&dir)
            .map_err(|err| format!("read corpus dir {}: {err}", dir.display()))?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.is_file() && !is_ignored_corpus_file(path))
            .collect::<Vec<_>>();
        entries.sort();
        files.extend(entries);
    }
    Ok(files)
}

fn synthetic_seeds_for_target(target: TargetId) -> Vec<Vec<u8>> {
    match target {
        TargetId::MarmotMarkdown => crate::targets::marmot_markdown::synthetic_seeds(),
        _ => Vec::new(),
    }
}

fn load_seed_buffers(corpus_root: &Path, target: TargetId) -> Result<Vec<Vec<u8>>, String> {
    let files = collect_corpus_files(corpus_root, target)?;
    let synthetic = synthetic_seeds_for_target(target);
    let mut out = Vec::with_capacity(files.len() + synthetic.len());
    for path in files {
        let bytes = read_file_bounded(&path, MAX_INPUT_BYTES)
            .map_err(|err| format!("failed reading seed {}: {err}", path.display()))?;
        out.push(bytes);
    }
    out.extend(synthetic);
    Ok(out)
}

fn mutate_buffer(buf: &mut Vec<u8>, seeds: &[Vec<u8>], tokens: &[&[u8]], rng: &mut StdRng) {
    if buf.is_empty() {
        let sample = if rng.gen_bool(0.5) && !tokens.is_empty() {
            tokens[rng.gen_range(0..tokens.len())]
        } else {
            b"\x00\x01{}\"\""
        };
        buf.extend_from_slice(sample);
        return;
    }

    match rng.gen_range(0..8) {
        0 => {
            // Single bit flip.
            let pos = rng.gen_range(0..buf.len());
            buf[pos] ^= 1_u8 << rng.gen_range(0..8);
        }
        1 => {
            // Interesting byte value overwrite.
            const INTERESTING: [u8; 8] = [0x00, 0x01, 0x20, 0x22, 0x5b, 0x7b, 0x7f, 0xff];
            let pos = rng.gen_range(0..buf.len());
            buf[pos] = if rng.gen_bool(0.5) {
                INTERESTING[rng.gen_range(0..INTERESTING.len())]
            } else {
                rng.r#gen()
            };
        }
        2 => {
            // Delete a bounded slice while avoiding shrinking completely on every step.
            if buf.len() > 2 {
                let start = rng.gen_range(0..buf.len());
                let max_del = (buf.len() - start).clamp(1, 64);
                let del_len = rng.gen_range(1..=max_del);
                buf.drain(start..(start + del_len).min(buf.len()));
            }
        }
        3 => {
            // Insert small random or token slice.
            let pos = rng.gen_range(0..=buf.len());
            if !tokens.is_empty() && rng.gen_bool(0.6) {
                let tok = tokens[rng.gen_range(0..tokens.len())];
                let room = MAX_INPUT_BYTES.saturating_sub(buf.len());
                let insert_len = tok.len().min(room);
                buf.splice(pos..pos, tok[..insert_len].iter().copied());
            } else {
                let count = rng
                    .gen_range(1..=16)
                    .min(MAX_INPUT_BYTES.saturating_sub(buf.len()));
                let extra: Vec<u8> = (0..count).map(|_| rng.r#gen()).collect();
                buf.splice(pos..pos, extra);
            }
        }
        4 => {
            // Duplicate a short sub-slice (stresses duplicate tag / repeated element handling).
            let max_chunk = buf.len().min(64);
            let chunk_len = rng.gen_range(1..=max_chunk);
            let src = rng.gen_range(0..=(buf.len() - chunk_len));
            let slice = buf[src..src + chunk_len].to_vec();
            let dst = rng.gen_range(0..=buf.len());
            let room = MAX_INPUT_BYTES.saturating_sub(buf.len());
            let insert_len = slice.len().min(room);
            buf.splice(dst..dst, slice[..insert_len].iter().copied());
        }
        5 => {
            // Splice from another seed in corpus.
            if seeds.len() > 1 {
                let other = &seeds[rng.gen_range(0..seeds.len())];
                if !other.is_empty() {
                    let src_start = rng.gen_range(0..other.len());
                    let src_len = rng.gen_range(1..=(other.len() - src_start).min(128));
                    let dst = rng.gen_range(0..=buf.len());
                    let room = MAX_INPUT_BYTES.saturating_sub(buf.len());
                    let take = src_len.min(room);
                    buf.splice(dst..dst, other[src_start..src_start + take].iter().copied());
                }
            }
        }
        6 => {
            // Overwrite small slice with seam-specific token.
            if !tokens.is_empty() {
                let tok = tokens[rng.gen_range(0..tokens.len())];
                let pos = rng.gen_range(0..buf.len());
                let copy_len = tok.len().min(buf.len() - pos);
                buf[pos..pos + copy_len].copy_from_slice(&tok[..copy_len]);
            }
        }
        _ => {
            // Mutate leading sub-mode byte without breaking seed tail structure.
            buf[0] = rng.r#gen();
        }
    }
}

fn seam_tokens(target: TargetId) -> &'static [&'static [u8]] {
    match target {
        TargetId::NostrPeeler => &[
            b"\"kind\":445",
            b"\"kind\":1059",
            b"\"kind\":444",
            b"\"kind\":442",
            b"\"kind\":1159",
            b"[\"h\",\"",
            b"[\"p\",\"",
            b"[\"e\",\"",
            b"[\"relays\",\"wss://relay.example\"]",
            b"[\"expiration\",\"1700000000\"]",
            b"wss://relay.example",
            b"https://relay.example",
            b"\"sig\":null",
        ],
        TargetId::MlsIngest => &[
            b"MDKMP",
            b"OpenMlsWire",
            b"RawTransport",
            b"\x00\x01\x00\x02",
        ],
        TargetId::MarmotMediaEvents | TargetId::UniffiMedia => &[
            b"imeta",
            b"v encrypted-media-v1",
            b"v encrypted-media-v2",
            b"v mip04-v2",
            b"locator blossom-v1 https://media.example/",
            b"ciphertext_sha256 ",
            b"plaintext_sha256 ",
            b"nonce ",
            b"m image/png",
            b"filename diagram.png",
            b"blurhash LEHV6nWB2yk8pyo0adR*.7kCMdnj",
            b"\"kind\":9",
            b"\"kind\":1111",
        ],
        TargetId::MarmotMarkdown => &[
            b"**",
            b"__",
            b"~~",
            b"`",
            b"\n```\n",
            b"$$",
            b"[",
            b"](",
            b"![",
            b"]: ",
            b"<",
            b">",
            b"\\",
            b"\n> ",
            b"\n- ",
            b"\n1. ",
            b"\n    ",
            b"\n| a | b |\n|---|:-:|\n",
            b"- [x] ",
            b"\n<details>\n<summary>",
            b"</summary>\n",
            b"\n</details>\n",
            b"<t:1700000000:R>",
            b"&#x",
            b"&amp;",
            b"<https://a.example/",
            b"www.",
            b"mailto:",
            b"javascript:",
            b"nostr:",
            b"note1",
            b"ncryptsec1",
            b"\xe2\x80\xae",
            b"\xf0\x9f\xa6\xab",
        ],
        TargetId::ImageHeaders => &[
            b"\x89PNG\r\n\x1a\n",
            b"\x00\x00\x00\x0dIHDR",
            b"acTL",
            b"fcTL",
            b"IDAT",
            b"IEND",
            b"GIF89a",
            b"\x21\xf9\x04",
            b"\x2c",
            b"\x3b",
            b"RIFF",
            b"WEBPVP8X",
            b"VP8 ",
            b"VP8L",
            b"ANIM",
            b"ANMF",
            b"\xff\xd8\xff",
            b"\xff\xc0\x00\x11",
            b"\xff\xc2",
            b"\xff\xda",
            b"\xff\xd9",
            b"\xff\xff\xff\xff",
            b"\x00\x00\x10\x00",
        ],
        TargetId::Nip19References => &[
            b"nostr:",
            b"note1",
            b"nevent1",
            b"naddr1",
            b"nprofile1",
            b"nrelay1",
            b"ncryptsec1",
            b"qqqqqqqq",
            b"\x00\x20",
            b"\x01\x13wss://relay.example",
            b"\x02\x20",
            b"\x03\x04\x00\x00\x75\x27",
            b"\x00\xff",
            b" \t\n",
        ],
        TargetId::AttachmentSniff => &[
            b"PK\x03\x04",
            b"PK\x01\x02",
            b"PK\x05\x06",
            b"AndroidManifest.xml",
            b"Payload/A.app/",
            b"\x00\x00\x00\x18ftyp",
            b"heic",
            b"M4A ",
            b"qt  ",
            b"isom",
            b"moov",
            b"OggS\x00",
            b"OpusHead",
            b"ID3\x04",
            b"\xff\xf1",
            b"\xff\xfb",
            b"%PDF-",
            b"\x7fELF",
            b"MZ",
            b"PE\x00\x00",
            b"#!",
            b"xar!",
            b"koly",
            b"\xef\xbb\xbf",
            b".apk",
            b".command",
            b"\xe2\x80\xae",
            b"\xff\xff\xff\xff",
        ],
        TargetId::PqWelcome => &[
            b"\x64\x7a\x44\xc0",
            b"\x01\x64\x7a",
            b"\x00\x00\x00\x20",
            b"\x00\x01",
            b"\x01\x01",
            b"\x40\x00",
            b"\x80\x00\x00\x00",
            b"\x00\x00\x00\x40",
            b"blossom-v1",
            b"https://blossom.example/",
            b"\x00\x00\x00\x00\x00\x00\x00\x00",
            b"\xff\xff\xff\xff",
            b"\x0d\x01",
        ],
        TargetId::MarmotPairing => &[
            b"\"v\":1",
            b"\"v\":2",
            b"\"session\":\"",
            b"\"key_package_event\":\"",
            b"\"key_package_ref\":\"",
            b"\"commitment\":\"",
            b"\"slot\":\"",
            b"\"answer_slot\":\"",
            b"\"key\":\"",
            b"\"from\":\"new_device\"",
            b"\"from\":\"existing_device\"",
            b"\"device_group\":\"",
            b"\"signature_key\":\"",
            b"\"mac\":\"",
            b"\"reason\":\"user\"",
            b"\"reason\":\"timeout\"",
            b"\"extra\":1",
        ],
        TargetId::AppComponents => &[
            b"\x01\x00\x20",
            b"\x00\x20",
            b"\x09\x04",
            b"\x08\x07",
            b"\x40\x00",
            b"\x40\x40",
            b"\x60\x00",
            b"\x60\x01",
            b"\x80\x00\x00\x00",
            b"\x00\x1f\xff\xff\xff\xff\xff\xff",
            b"\x00\x20\x00\x00\x00\x00\x00\x00",
            b"\"target_ciphersuite\":32",
            b"\"request_id\":\"",
        ],
        TargetId::PqAppWire => &[
            b"\"v\":\"marmot-push-v2\"",
            b"\"tokens\":[",
            b"\"removals\":[",
            b"\"have\":[",
            b"\"platform\":\"apns\"",
            b"\"platform\":\"fcm\"",
            b"\"relay_hint\":\"wss://relay.example\"",
            b"\x64\x7a",
            b"\"v\":1",
            b"\"to\":\"",
            b"\"seed\":\"",
            b"\"from\":\"",
            b"\"chat\":\"",
            b"\"sealed\":\"",
            b"\"bundle\":\"",
            b"\"blossom\":[\"https://blossom.example/\"]",
        ],
    }
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "test fixtures create files, directories and sockets under temporary directories"
)]
mod tests {
    use super::*;
    use crate::privacy::check_report_json;

    #[cfg(unix)]
    fn exit_status_with_code(code: i32) -> ExitStatus {
        use std::os::unix::process::ExitStatusExt;
        ExitStatus::from_raw((code & 0xff) << 8)
    }

    #[cfg(windows)]
    fn exit_status_with_code(code: i32) -> ExitStatus {
        use std::os::windows::process::ExitStatusExt;
        ExitStatus::from_raw(code as u32)
    }

    fn test_worker_cfg(artifact_dir: PathBuf) -> FuzzConfig {
        FuzzConfig {
            target: TargetId::NostrPeeler,
            corpus_dir: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("corpus"),
            artifact_dir,
            iterations: 10,
            max_seconds: 1,
            workers: 1,
            seed: 1476,
        }
    }

    fn make_test_worker(dir: &Path, tag: &str) -> ActiveWorker {
        ActiveWorker {
            child: None,
            inflight_path: dir.join(format!("{tag}-inflight.bin")),
            progress_path: dir.join(format!("{tag}-progress.bin")),
            result_path: dir.join(format!("{tag}-result.json")),
            iterations: 3,
            last_started: 3,
            last_completed: 3,
            last_progress_at: Instant::now(),
        }
    }

    #[test]
    fn hard_deadline_cutoff_retains_natural_exit_2_as_cli_io_error() {
        let dir = tempfile::Builder::new()
            .prefix("marmot-fuzz-cutoff-exit2-")
            .tempdir()
            .expect("create tempdir");
        let cfg = test_worker_cfg(dir.path().join("artifacts"));

        let mut exit2_workers = vec![make_test_worker(dir.path(), "exit2")];
        let exit2_status = exit_status_with_code(i32::from(EXIT_CODE_CLI_OR_IO_ERROR));
        let err = classify_cutoff_outcomes(
            &cfg,
            1,
            4,
            Instant::now(),
            &mut exit2_workers,
            vec![Some(CutoffTermination::ExitedOnOwn(exit2_status))],
            None,
        )
        .expect_err("natural exit 2 right at cutoff must return CLI/IO error instead of ok");
        assert!(
            err.contains("CLI/IO error"),
            "expected CLI/IO error message, got: {err}"
        );

        let mut killed_workers = vec![make_test_worker(dir.path(), "killed")];
        let (report, crash_path) = classify_cutoff_outcomes(
            &cfg,
            1,
            4,
            Instant::now(),
            &mut killed_workers,
            vec![Some(CutoffTermination::KilledBySupervisor)],
            None,
        )
        .expect("supervisor-terminated progressing worker without failure stays clean cutoff");
        assert_eq!(report.status, "ok");
        assert!(report.failure.is_none());
        assert!(crash_path.is_none());
        assert_eq!(report.iterations, 3);
    }

    #[test]
    fn promote_timeout_preserves_other_worker_recorded_failure_and_keeps_valid_timeout() {
        let dir = tempfile::Builder::new()
            .prefix("marmot-fuzz-timeout-promote-")
            .tempdir()
            .expect("create tempdir");

        let panic_dir = dir.path().join("with-panic");
        fs::create_dir_all(&panic_dir).expect("create panic scenario dir");
        let w0 = make_test_worker(&panic_dir, "w0");
        write_private(&w0.inflight_path, b"stalled-on-w0").expect("write w0 inflight");
        let w1 = make_test_worker(&panic_dir, "w1");
        let panic_bytes = b"panic-on-w1";
        write_private(&w1.inflight_path, panic_bytes).expect("write w1 inflight");
        let w1_outcome = WorkerOutcome {
            iterations: 5,
            failure: Some(SanitizedFailure {
                input_sha256: sha256_hex(panic_bytes),
                input_len: panic_bytes.len(),
                error_class: "panic_runtime".to_owned(),
            }),
        };
        write_private(
            &w1.result_path,
            serde_json::to_vec(&w1_outcome)
                .expect("serialize w1 outcome")
                .as_slice(),
        )
        .expect("write w1 outcome");

        let mut workers = vec![w0, w1];
        let cfg_panic = test_worker_cfg(panic_dir.join("artifacts"));
        let (report, crash_path) = classify_cutoff_outcomes(
            &cfg_panic,
            2,
            4,
            Instant::now(),
            &mut workers,
            vec![
                Some(CutoffTermination::KilledBySupervisor),
                Some(CutoffTermination::ExitedOnOwn(exit_status_with_code(1))),
            ],
            Some(0),
        )
        .expect("late failure on worker 1 takes precedence over worker 0 timeout");
        assert_eq!(report.status, "failed");
        let failure = report.failure.expect("failure populated");
        assert_eq!(failure.error_class, "panic_runtime");
        assert_eq!(failure.input_sha256, sha256_hex(panic_bytes));
        let artifact = crash_path.expect("panic artifact saved");
        assert_eq!(
            fs::read(artifact).expect("read panic artifact"),
            panic_bytes
        );

        let timeout_dir = dir.path().join("timeout-only");
        fs::create_dir_all(&timeout_dir).expect("create timeout scenario dir");
        let t0 = make_test_worker(&timeout_dir, "t0");
        write_private(&t0.inflight_path, b"stalled-on-t0").expect("write t0 inflight");
        let t1 = make_test_worker(&timeout_dir, "t1");
        let mut timeout_workers = vec![t0, t1];
        let cfg_timeout = test_worker_cfg(timeout_dir.join("artifacts"));
        let (timeout_report, timeout_crash) = classify_cutoff_outcomes(
            &cfg_timeout,
            2,
            4,
            Instant::now(),
            &mut timeout_workers,
            vec![
                Some(CutoffTermination::KilledBySupervisor),
                Some(CutoffTermination::KilledBySupervisor),
            ],
            Some(0),
        )
        .expect("stalled worker promotes to timeout when no other failure occurred");
        assert_eq!(timeout_report.status, "failed");
        let timeout_failure = timeout_report.failure.expect("timeout failure populated");
        assert_eq!(timeout_failure.error_class, "timeout");
        assert_eq!(timeout_failure.input_sha256, sha256_hex(b"stalled-on-t0"));
        assert_eq!(
            fs::read(timeout_crash.expect("timeout artifact saved"))
                .expect("read timeout artifact"),
            b"stalled-on-t0"
        );

        let clean_dir = dir.path().join("clean-exit");
        fs::create_dir_all(&clean_dir).expect("create clean scenario dir");
        let c0 = make_test_worker(&clean_dir, "c0");
        let clean_outcome = WorkerOutcome {
            iterations: 4,
            failure: None,
        };
        write_private(
            &c0.result_path,
            serde_json::to_vec(&clean_outcome)
                .expect("serialize clean outcome")
                .as_slice(),
        )
        .expect("write clean outcome");
        let mut clean_workers = vec![c0];
        let cfg_clean = test_worker_cfg(clean_dir.join("artifacts"));
        let (clean_report, clean_crash) = classify_cutoff_outcomes(
            &cfg_clean,
            1,
            4,
            Instant::now(),
            &mut clean_workers,
            vec![Some(CutoffTermination::ExitedOnOwn(exit_status_with_code(
                0,
            )))],
            Some(0),
        )
        .expect("worker that exited cleanly before kill stays ok");
        assert_eq!(clean_report.status, "ok");
        assert!(clean_report.failure.is_none());
        assert!(clean_crash.is_none());
    }

    #[test]
    fn inflight_read_propagates_missing_file_verifies_digest_and_allows_empty_input() {
        let dir = tempfile::Builder::new()
            .prefix("marmot-fuzz-inflight-digest-")
            .tempdir()
            .expect("create tempdir");

        let missing = dir.path().join("missing-inflight.bin");
        let missing_err = read_inflight_input(&missing, None)
            .expect_err("missing inflight file must propagate read error");
        assert!(missing_err.contains("read private inflight file"));

        let inflight = dir.path().join("inflight.bin");
        write_private(&inflight, b"").expect("write empty inflight");
        let expected_nonempty = SanitizedFailure {
            input_sha256: sha256_hex(b"nonempty-original"),
            input_len: b"nonempty-original".len(),
            error_class: "panic_runtime".to_owned(),
        };
        let mismatch_err = read_inflight_input(&inflight, Some(&expected_nonempty))
            .expect_err("empty inflight must not satisfy nonempty worker failure digest");
        assert!(mismatch_err.contains("does not match worker failure digest"));

        let outcome = WorkerOutcomeRead::Valid(WorkerOutcome {
            iterations: 1,
            failure: Some(expected_nonempty),
        });
        let exit_err = classify_natural_worker_exit(exit_status_with_code(1), outcome, &inflight)
            .expect_err("digest mismatch must fail worker exit classification");
        assert!(exit_err.contains("does not match worker failure digest"));

        let ok_unverified =
            read_inflight_input(&inflight, None).expect("empty inflight without digest succeeds");
        assert!(ok_unverified.is_empty());

        let expected_empty = SanitizedFailure {
            input_sha256: sha256_hex(b""),
            input_len: 0,
            error_class: "panic_runtime".to_owned(),
        };
        let ok_verified = read_inflight_input(&inflight, Some(&expected_empty))
            .expect("empty inflight matching zero-byte digest succeeds");
        assert!(ok_verified.is_empty());
    }

    #[test]
    fn crash_artifact_withheld_when_candidate_fails_privacy_check_while_retaining_failure() {
        let dir = tempfile::Builder::new()
            .prefix("marmot-fuzz-withhold-artifact-")
            .tempdir()
            .expect("create tempdir");
        let artifact_dir = dir.path().join("artifacts");
        let cfg = test_worker_cfg(artifact_dir.clone());
        let workers = vec![make_test_worker(dir.path(), "w0")];
        let sensitive_candidate = b"panic-with-nsec1-secret-material";
        let failure = SanitizedFailure {
            input_sha256: sha256_hex(sensitive_candidate),
            input_len: sensitive_candidate.len(),
            error_class: "panic_runtime".to_owned(),
        };

        let (report, crash_path) = finalize_worker_failure(
            &cfg,
            1,
            4,
            Instant::now(),
            &workers,
            failure,
            sensitive_candidate,
        )
        .expect("finalize_worker_failure succeeds while withholding unsafe artifact");

        assert_eq!(report.status, "failed");
        assert!(report.failure.is_some());
        assert!(
            crash_path.is_none(),
            "candidate failing privacy check must not be saved to artifact_dir"
        );
        assert!(
            !artifact_dir.exists(),
            "artifact_dir should not be created when crash artifact is withheld"
        );
        let serialized = serde_json::to_string(&report).expect("serialize report");
        check_report_json(&serialized).expect("withheld-artifact report stays privacy-compliant");
    }
}
