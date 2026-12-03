//! Bounded corpus replay and killable subprocess multi-worker mutating fuzz runner.

use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use fs_private::{create_dir_all_private, set_private_file_mode, write_private};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde::{Deserialize, Serialize};

use crate::privacy::{SanitizedFailure, SanitizedReport, is_ignored_corpus_file, sha256_hex};
use crate::{
    EXIT_CODE_CLI_OR_IO_ERROR, EXIT_CODE_TIMEOUT, MAX_INPUT_BYTES, MAX_SECONDS_PER_TARGET,
    MAX_WORKERS, TargetId, engine_version,
};

const POLL_INTERVAL: Duration = Duration::from_millis(10);
/// Default per-input hang window before promoting a stalled single input to
/// a `timeout` crash artifact.
pub const DEFAULT_PER_INPUT_TIMEOUT_SECS: u64 = 15;
const MAX_CAPTURED_STDERR_BYTES: usize = 4096;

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

/// Replay all checked-in seeds and regressions for `target` under `corpus_root`.
pub fn replay_corpus(target: TargetId, corpus_root: &Path) -> Result<SanitizedReport, String> {
    let files = collect_corpus_files(corpus_root, target)?;
    if files.is_empty() {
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
        let bytes = fs::read(path)
            .map_err(|err| format!("failed reading seed {}: {err}", path.display()))?;
        if bytes.len() > MAX_INPUT_BYTES {
            return Err(format!(
                "corpus file {} ({} bytes) exceeds MAX_INPUT_BYTES ({MAX_INPUT_BYTES})",
                path.display(),
                bytes.len()
            ));
        }
        replayed += 1;
        if let Err(err) = target.run_caught(&bytes) {
            failure = Some(err);
            break;
        }
    }

    Ok(SanitizedReport {
        schema_version: 1,
        mode: "replay".to_owned(),
        target: target.as_str().to_owned(),
        engine_version: engine_version().to_owned(),
        seed: 0,
        workers: 1,
        corpus_seeds: files.len(),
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
    last_completed: u64,
    last_progress_at: Instant,
}

/// Execute a fresh-process command with captured private stderr up to
/// `poll_deadline`, killing and reaping the child if `poll_deadline` expires.
pub(crate) fn run_child_capture_stderr(
    mut command: Command,
    stderr_path: &Path,
    poll_deadline: Instant,
) -> Result<ChildStderrOutcome, String> {
    ensure_private_parent(stderr_path)?;
    let mut stderr_opts = OpenOptions::new();
    stderr_opts.write(true).create(true).truncate(true);
    set_private_file_mode(&mut stderr_opts);
    let stderr_file = stderr_opts.open(stderr_path).map_err(|err| {
        format!(
            "open private stderr capture file {}: {err}",
            stderr_path.display()
        )
    })?;

    let mut child = command
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .map_err(|err| format!("spawn subprocess: {err}"))?;

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let raw = fs::read(stderr_path).unwrap_or_default();
                let bounded_len = raw.len().min(MAX_CAPTURED_STDERR_BYTES);
                let stderr = String::from_utf8_lossy(&raw[..bounded_len]).into_owned();
                return Ok(ChildStderrOutcome::Exited { status, stderr });
            }
            Ok(None) => {
                let now = Instant::now();
                if now >= poll_deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Ok(ChildStderrOutcome::PollDeadlineReached);
                }
                let remaining = poll_deadline.saturating_duration_since(now);
                std::thread::sleep(remaining.min(POLL_INTERVAL));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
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
    let temp = tempfile::Builder::new()
        .prefix("marmot-fuzz-replay-")
        .tempdir()
        .map_err(|err| format!("create private replay temp dir: {err}"))?;
    let stderr_path = temp.path().join("replay-one.stderr");
    let deadline = Instant::now() + timeout.max(Duration::from_millis(1));
    match run_child_capture_stderr(command, &stderr_path, deadline)? {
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
    opts.write(true).create(true).truncate(true);
    set_private_file_mode(&mut opts);
    let mut file = opts
        .open(path)
        .map_err(|err| format!("open worker progress file {}: {err}", path.display()))?;
    write_progress_record(&mut file, started, completed);
    Ok(())
}

fn write_progress_record(file: &mut File, started: u64, completed: u64) {
    let mut record = [0_u8; 16];
    record[..8].copy_from_slice(&started.to_le_bytes());
    record[8..].copy_from_slice(&completed.to_le_bytes());
    let _ = file.seek(SeekFrom::Start(0));
    let _ = file.write_all(&record);
    let _ = file.flush();
}

fn read_worker_progress(path: &Path) -> Option<(u64, u64)> {
    let raw = fs::read(path).ok()?;
    if raw.len() < 16 {
        return None;
    }
    let started = u64::from_le_bytes(raw[..8].try_into().ok()?);
    let completed = u64::from_le_bytes(raw[8..16].try_into().ok()?);
    Some((started, completed))
}

fn promote_timeout_failure(
    config: &FuzzConfig,
    workers: usize,
    corpus_seeds: usize,
    started: Instant,
    active_workers: &mut [ActiveWorker],
    stalled_idx: usize,
) -> Result<(SanitizedReport, Option<PathBuf>), String> {
    let inflight_path = active_workers[stalled_idx].inflight_path.clone();
    kill_all_active(active_workers);
    for worker in active_workers.iter_mut() {
        if let Some(outcome) = read_worker_outcome(&worker.result_path) {
            worker.iterations = worker.iterations.max(outcome.iterations);
        }
    }
    let bytes = read_bounded_inflight(&inflight_path);
    let failure = SanitizedFailure {
        input_sha256: sha256_hex(&bytes),
        input_len: bytes.len(),
        error_class: "timeout".to_owned(),
    };
    let crash_path = save_crash_artifact(&config.artifact_dir, config.target, &failure, &bytes)?;
    let finished_iterations: u64 = active_workers.iter().map(|w| w.iterations).sum();
    let report = SanitizedReport {
        schema_version: 1,
        mode: "fuzz".to_owned(),
        target: config.target.as_str().to_owned(),
        engine_version: engine_version().to_owned(),
        seed: config.seed,
        workers,
        corpus_seeds,
        iterations: finished_iterations.max(1),
        elapsed_ms: started.elapsed().as_millis() as u64,
        status: "failed".to_owned(),
        failure: Some(failure),
    };
    Ok((report, Some(crash_path)))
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
    let max_seconds = config.max_seconds.clamp(1, MAX_SECONDS_PER_TARGET);
    let per_input_timeout =
        Duration::from_secs(DEFAULT_PER_INPUT_TIMEOUT_SECS).min(Duration::from_secs(max_seconds));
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
    if seed_files.is_empty() {
        return Err(format!(
            "no seed inputs loaded for target {} under {}",
            config.target.as_str(),
            config.corpus_dir.display()
        ));
    }

    let corpus_seeds = seed_files.len();
    let workers = config.workers.clamp(1, MAX_WORKERS);
    let max_seconds = config.max_seconds.clamp(1, MAX_SECONDS_PER_TARGET);
    let per_input_timeout = per_input_timeout
        .max(Duration::from_millis(1))
        .min(Duration::from_secs(max_seconds));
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
                    let outcome = read_worker_outcome(&active_workers[idx].result_path);
                    if let Some(ref parsed) = outcome {
                        active_workers[idx].iterations =
                            active_workers[idx].iterations.max(parsed.iterations);
                        if parsed.iterations > active_workers[idx].last_completed {
                            active_workers[idx].last_completed = parsed.iterations;
                        }
                    }
                    let failed_outcome = outcome.as_ref().and_then(|o| o.failure.clone());
                    if failed_outcome.is_some() || !status.success() {
                        if failed_outcome.is_none()
                            && status.code() == Some(i32::from(EXIT_CODE_CLI_OR_IO_ERROR))
                        {
                            kill_all_active(&mut active_workers);
                            return Err(format!(
                                "fuzz worker exited with CLI/IO error (exit code {EXIT_CODE_CLI_OR_IO_ERROR})"
                            ));
                        }
                        let bytes = read_bounded_inflight(&active_workers[idx].inflight_path);
                        let failure = failed_outcome.unwrap_or_else(|| SanitizedFailure {
                            input_sha256: sha256_hex(&bytes),
                            input_len: bytes.len(),
                            error_class: "worker_aborted".to_owned(),
                        });
                        first_failure = Some((failure, bytes));
                        break;
                    }
                }
                Ok(None) => {
                    any_running = true;
                    if let Some((_started_step, completed_step)) =
                        read_worker_progress(&active_workers[idx].progress_path)
                        && completed_step > active_workers[idx].last_completed
                    {
                        active_workers[idx].last_completed = completed_step;
                        active_workers[idx].iterations =
                            active_workers[idx].iterations.max(completed_step);
                        active_workers[idx].last_progress_at = Instant::now();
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
            let report = SanitizedReport {
                schema_version: 1,
                mode: "fuzz".to_owned(),
                target: config.target.as_str().to_owned(),
                engine_version: engine_version().to_owned(),
                seed: config.seed,
                workers,
                corpus_seeds,
                iterations: total_iterations,
                elapsed_ms: started.elapsed().as_millis() as u64,
                status: "ok".to_owned(),
                failure: None,
            };
            return Ok((report, None));
        }

        let now = Instant::now();
        if let Some(stalled_idx) = active_workers.iter().position(|w| {
            w.child.is_some()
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
            let stalled_idx = active_workers.iter().position(|w| {
                w.child.is_some()
                    && (w.last_completed == 0
                        || now.saturating_duration_since(w.last_progress_at) >= per_input_timeout)
            });
            if let Some(stalled_idx) = stalled_idx {
                return promote_timeout_failure(
                    config,
                    workers,
                    corpus_seeds,
                    started,
                    &mut active_workers,
                    stalled_idx,
                );
            }

            // Running workers made recent per-input progress and simply
            // reached the campaign wall-clock bound cleanly. Still preserve any
            // failure written by a worker before cleanup killed it.
            kill_all_active(&mut active_workers);
            let mut late_failure: Option<(SanitizedFailure, Vec<u8>)> = None;
            for worker in &mut active_workers {
                if let Some(outcome) = read_worker_outcome(&worker.result_path) {
                    worker.iterations = worker.iterations.max(outcome.iterations);
                    if late_failure.is_none()
                        && let Some(failure) = outcome.failure
                    {
                        let bytes = read_bounded_inflight(&worker.inflight_path);
                        late_failure = Some((failure, bytes));
                    }
                }
            }
            if let Some((failure, bytes)) = late_failure {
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
            let total_iterations: u64 = active_workers.iter().map(|w| w.iterations).sum();
            let report = SanitizedReport {
                schema_version: 1,
                mode: "fuzz".to_owned(),
                target: config.target.as_str().to_owned(),
                engine_version: engine_version().to_owned(),
                seed: config.seed,
                workers,
                corpus_seeds,
                iterations: total_iterations,
                elapsed_ms: started.elapsed().as_millis() as u64,
                status: "ok".to_owned(),
                failure: None,
            };
            return Ok((report, None));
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

    let mut inflight_opts = OpenOptions::new();
    inflight_opts.write(true).create(true).truncate(true);
    set_private_file_mode(&mut inflight_opts);
    let mut inflight_file = inflight_opts.open(&spec.inflight_path).map_err(|err| {
        format!(
            "open private inflight file {}: {err}",
            spec.inflight_path.display()
        )
    })?;

    let mut progress_opts = OpenOptions::new();
    progress_opts.write(true).create(true).truncate(true);
    set_private_file_mode(&mut progress_opts);
    let mut progress_file = progress_opts.open(&spec.progress_path).map_err(|err| {
        format!(
            "open private progress file {}: {err}",
            spec.progress_path.display()
        )
    })?;
    write_progress_record(&mut progress_file, 0, 0);

    let deadline = Instant::now() + Duration::from_millis(spec.soft_deadline_ms.max(1));
    let mut rng = StdRng::seed_from_u64(spec.seed);
    let mut buf = Vec::with_capacity(4096);
    let tokens = seam_tokens(spec.target);
    let mut executed = 0_u64;
    let mut failure: Option<SanitizedFailure> = None;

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

        write_inflight_input(&mut inflight_file, &buf, &spec.inflight_path)?;

        let current_step = executed + 1;
        write_progress_record(&mut progress_file, current_step, executed);

        executed = current_step;
        match spec.target.run_caught(&buf) {
            Ok(()) => {
                write_progress_record(&mut progress_file, executed, executed);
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
    let report = SanitizedReport {
        schema_version: 1,
        mode: "fuzz".to_owned(),
        target: config.target.as_str().to_owned(),
        engine_version: engine_version().to_owned(),
        seed: config.seed,
        workers,
        corpus_seeds,
        iterations: total_iterations.max(1),
        elapsed_ms: started.elapsed().as_millis() as u64,
        status: "failed".to_owned(),
        failure: Some(failure),
    };
    Ok((report, Some(crash_path)))
}

fn read_worker_outcome(path: &Path) -> Option<WorkerOutcome> {
    let raw = fs::read(path).ok()?;
    serde_json::from_slice(&raw).ok()
}

fn read_bounded_inflight(path: &Path) -> Vec<u8> {
    let mut bytes = fs::read(path).unwrap_or_default();
    if bytes.len() > MAX_INPUT_BYTES {
        bytes.truncate(MAX_INPUT_BYTES);
    }
    bytes
}

fn save_crash_artifact(
    artifact_dir: &Path,
    target: TargetId,
    failure: &SanitizedFailure,
    bytes: &[u8],
) -> Result<PathBuf, String> {
    create_dir_all_private(artifact_dir).map_err(|err| {
        format!(
            "create private artifact dir {}: {err}",
            artifact_dir.display()
        )
    })?;
    let path = artifact_dir.join(format!(
        "crash-{}-{}.bin",
        target.as_str(),
        &failure.input_sha256[..16]
    ));
    write_private(&path, bytes)
        .map_err(|err| format!("write crash artifact {}: {err}", path.display()))?;
    Ok(path)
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

fn load_seed_buffers(corpus_root: &Path, target: TargetId) -> Result<Vec<Vec<u8>>, String> {
    let files = collect_corpus_files(corpus_root, target)?;
    let mut out = Vec::with_capacity(files.len());
    for path in files {
        let mut bytes = fs::read(&path)
            .map_err(|err| format!("failed reading seed {}: {err}", path.display()))?;
        if bytes.len() > MAX_INPUT_BYTES {
            bytes.truncate(MAX_INPUT_BYTES);
        }
        out.push(bytes);
    }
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
    }
}
