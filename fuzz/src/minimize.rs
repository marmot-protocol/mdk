//! Bounded delta-debugging minimizer for crash and invariant reproducers.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use fs_private::write_private;

use crate::{MAX_INPUT_BYTES, TargetId};

/// Default maximum evaluation steps per minimization pass so CI/triage remains
/// bounded even on near-maximum 64 KiB inputs.
pub const DEFAULT_MINIMIZE_MAX_EVALS: usize = 512;
/// Default per-probe subprocess wall-clock cap before killing a hanging target.
pub const DEFAULT_PROBE_TIMEOUT_SECS: u64 = 15;
/// Default overall minimization wall-clock budget before returning best bytes.
pub const DEFAULT_MINIMIZE_MAX_SECS: u64 = 45;

const POLL_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProbeOutcome {
    Completed(bool),
    TimedOut,
    BudgetExpired,
}

/// Shrink `input` while `fails(&candidate)` remains `true`, preserving a compact
/// reproducer within `max_evals` predicate evaluations.
pub fn minimize_bytes<F>(input: &[u8], max_evals: usize, fails: F) -> Vec<u8>
where
    F: FnMut(&[u8]) -> bool,
{
    minimize_bytes_bounded(input, max_evals, None, fails)
}

/// Shrink `input` while `fails(&candidate)` remains `true`, stopping cleanly
/// once either `max_evals` evaluations or `deadline` is reached.
pub fn minimize_bytes_bounded<F>(
    input: &[u8],
    max_evals: usize,
    deadline: Option<Instant>,
    mut fails: F,
) -> Vec<u8>
where
    F: FnMut(&[u8]) -> bool,
{
    let bounded = &input[..input.len().min(MAX_INPUT_BYTES)];
    let mut best = bounded.to_vec();
    if best.is_empty() || !fails(&best) {
        return best;
    }

    let past_deadline = || deadline.is_some_and(|d| Instant::now() >= d);
    let evals = std::cell::Cell::new(0_usize);
    let mut run = |candidate: &[u8]| -> bool {
        if past_deadline() {
            return false;
        }
        let count = evals.get();
        if count >= max_evals {
            return false;
        }
        evals.set(count + 1);
        fails(candidate)
    };

    if past_deadline() {
        return best;
    }
    if run(&[]) {
        return Vec::new();
    }

    // Classic delta-debugging chunk reduction (ddmin) over decreasing chunk sizes.
    let mut granularity = 2_usize;
    while best.len() > 1 && evals.get() < max_evals && !past_deadline() {
        let len = best.len();
        let chunks = granularity.min(len);
        let chunk_size = len.div_ceil(chunks);
        let mut reduced = false;

        for idx in 0..chunks {
            if evals.get() >= max_evals || past_deadline() {
                break;
            }
            let start = idx * chunk_size;
            if start >= len {
                break;
            }
            let end = ((idx + 1) * chunk_size).min(len);
            // Try isolated chunk first, then complement with chunk removed.
            let subset = &best[start..end];
            if !subset.is_empty() && subset.len() < best.len() && run(subset) {
                best = subset.to_vec();
                granularity = 2;
                reduced = true;
                break;
            }
            if evals.get() >= max_evals || past_deadline() {
                break;
            }

            let mut complement = Vec::with_capacity(len - (end - start));
            complement.extend_from_slice(&best[..start]);
            complement.extend_from_slice(&best[end..]);
            if complement.len() < best.len() && run(&complement) {
                best = complement;
                granularity = granularity.saturating_sub(1).max(2);
                reduced = true;
                break;
            }
        }

        if !reduced {
            if granularity >= len {
                break;
            }
            granularity = granularity.saturating_mul(2).min(len);
        }
    }

    // Final single-byte deletion sweep when budget permits.
    let mut idx = 0;
    while idx < best.len() && evals.get() < max_evals && !past_deadline() {
        let mut candidate = Vec::with_capacity(best.len().saturating_sub(1));
        candidate.extend_from_slice(&best[..idx]);
        candidate.extend_from_slice(&best[idx + 1..]);
        if run(&candidate) {
            best = candidate;
        } else {
            idx += 1;
        }
    }

    best
}

/// Minimize `input` for `target` by replaying every candidate inside a fresh,
/// kill-bounded subprocess of `runner_exe` (`replay-one --target <t> --input <path>`).
///
/// Using an out-of-process boundary guarantees that process-global caches or
/// non-unwinding panics do not mask reproducibility and hanging probes are killed
/// after `probe_timeout`.
pub fn minimize_with_subprocess(
    runner_exe: &Path,
    target: TargetId,
    input: &[u8],
    max_evals: usize,
    probe_timeout: Duration,
    max_duration: Duration,
) -> Result<Vec<u8>, String> {
    minimize_with_command(
        input,
        max_evals,
        probe_timeout,
        max_duration,
        |probe_path| {
            let mut cmd = Command::new(runner_exe);
            cmd.args(["replay-one", "--target", target.as_str(), "--input"])
                .arg(probe_path);
            cmd
        },
    )
}

/// Minimize `input` against an arbitrary kill-bounded child command builder
/// receiving the temporary private probe input file path.
pub fn minimize_with_command<F>(
    input: &[u8],
    max_evals: usize,
    probe_timeout: Duration,
    max_duration: Duration,
    mut build_command: F,
) -> Result<Vec<u8>, String>
where
    F: FnMut(&Path) -> Command,
{
    let bounded = &input[..input.len().min(MAX_INPUT_BYTES)];
    let temp = tempfile::Builder::new()
        .prefix("marmot-fuzz-min-")
        .tempdir()
        .map_err(|err| format!("create private temp dir for minimization: {err}"))?;
    let probe_path = temp.path().join("probe.bin");
    let overall_deadline = Instant::now() + max_duration.max(Duration::from_millis(1));
    let probe_timeout = probe_timeout.max(Duration::from_millis(1));

    match run_probe_bounded(
        build_command(&probe_path),
        &probe_path,
        bounded,
        probe_timeout,
        overall_deadline,
    )? {
        ProbeOutcome::Completed(true) | ProbeOutcome::TimedOut => {}
        ProbeOutcome::Completed(false) => {
            return Err("initial input did not fail in fresh subprocess replay".to_owned());
        }
        ProbeOutcome::BudgetExpired => {
            return Err("minimization overall budget expired on initial probe".to_owned());
        }
    }

    let mut error: Option<String> = None;
    let mut budget_expired = false;
    let minimized =
        minimize_bytes_bounded(bounded, max_evals, Some(overall_deadline), |candidate| {
            if error.is_some() || budget_expired {
                return false;
            }
            match run_probe_bounded(
                build_command(&probe_path),
                &probe_path,
                candidate,
                probe_timeout,
                overall_deadline,
            ) {
                Ok(ProbeOutcome::Completed(crashed)) => crashed,
                Ok(ProbeOutcome::TimedOut) => true,
                Ok(ProbeOutcome::BudgetExpired) => {
                    budget_expired = true;
                    false
                }
                Err(err) => {
                    error = Some(err);
                    false
                }
            }
        });

    if let Some(err) = error {
        return Err(err);
    }

    if !budget_expired && Instant::now() < overall_deadline {
        match run_probe_bounded(
            build_command(&probe_path),
            &probe_path,
            &minimized,
            probe_timeout,
            overall_deadline,
        )? {
            ProbeOutcome::Completed(false) => {
                return Err(
                    "minimized input failed verification in fresh subprocess replay".to_owned(),
                );
            }
            ProbeOutcome::Completed(true)
            | ProbeOutcome::TimedOut
            | ProbeOutcome::BudgetExpired => {}
        }
    }

    Ok(minimized)
}

fn run_probe_bounded(
    mut command: Command,
    probe_path: &Path,
    bytes: &[u8],
    probe_timeout: Duration,
    overall_deadline: Instant,
) -> Result<ProbeOutcome, String> {
    write_private(probe_path, bytes).map_err(|err| {
        format!(
            "write private probe artifact {}: {err}",
            probe_path.display()
        )
    })?;

    let probe_deadline = Instant::now() + probe_timeout;
    let poll_deadline = probe_deadline.min(overall_deadline);

    let mut child = command
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| format!("spawn subprocess replay: {err}"))?;

    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(ProbeOutcome::Completed(!status.success())),
            Ok(None) => {
                let now = Instant::now();
                if now >= poll_deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    if now >= overall_deadline && overall_deadline <= probe_deadline {
                        return Ok(ProbeOutcome::BudgetExpired);
                    }
                    return Ok(ProbeOutcome::TimedOut);
                }
                let remaining = poll_deadline.saturating_duration_since(now);
                std::thread::sleep(remaining.min(POLL_INTERVAL));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("poll subprocess replay: {err}"));
            }
        }
    }
}
