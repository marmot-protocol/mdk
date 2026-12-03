//! Bounded delta-debugging minimizer for crash and invariant reproducers.

use std::path::Path;
use std::process::{Command, ExitStatus};
use std::time::{Duration, Instant};

use fs_private::write_private;

use crate::runner::{ChildStderrOutcome, run_child_capture_stderr};
use crate::{EXIT_CODE_CLI_OR_IO_ERROR, EXIT_CODE_TIMEOUT, MAX_INPUT_BYTES, TargetId};

/// Default maximum evaluation steps per minimization pass so CI/triage remains
/// bounded even on near-maximum 64 KiB inputs.
pub const DEFAULT_MINIMIZE_MAX_EVALS: usize = 512;
/// Default per-probe subprocess wall-clock cap before killing a hanging target.
pub const DEFAULT_PROBE_TIMEOUT_SECS: u64 = 15;
/// Default overall minimization wall-clock budget before returning best bytes.
pub const DEFAULT_MINIMIZE_MAX_SECS: u64 = 45;

#[derive(Clone, Debug, PartialEq, Eq)]
enum FailureSignature {
    TargetFailure {
        exit_code: Option<i32>,
        signal: Option<i32>,
        error_class: Option<String>,
    },
    TimedOut,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ProbeOutcome {
    Passed,
    Failed(FailureSignature),
    CliOrIoError(i32),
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
    fails: F,
) -> Vec<u8>
where
    F: FnMut(&[u8]) -> bool,
{
    minimize_bytes_inner(input, max_evals, deadline, true, fails)
}

fn minimize_bytes_inner<F>(
    input: &[u8],
    max_evals: usize,
    deadline: Option<Instant>,
    verify_baseline: bool,
    mut fails: F,
) -> Vec<u8>
where
    F: FnMut(&[u8]) -> bool,
{
    let bounded = &input[..input.len().min(MAX_INPUT_BYTES)];
    let mut best = bounded.to_vec();
    if best.is_empty() {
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

    if verify_baseline && !run(&best) {
        return best;
    }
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
    let started = Instant::now();
    let overall_deadline = started + max_duration.max(Duration::from_millis(1));
    let probe_timeout = probe_timeout.max(Duration::from_millis(1));
    // Reserve one full probe timeout (plus small process/poll headroom when the
    // budget permits) so shrinking leaves time for mandatory final verification.
    let final_reserve = probe_timeout.saturating_add(Duration::from_millis(100).min(probe_timeout));
    let shrink_deadline = overall_deadline
        .checked_sub(final_reserve)
        .unwrap_or(started);

    let expected_signature = match run_probe_bounded(
        build_command(&probe_path),
        &probe_path,
        bounded,
        probe_timeout,
        overall_deadline,
    )? {
        ProbeOutcome::Failed(sig) => sig,
        ProbeOutcome::Passed => {
            return Err("initial input did not fail in fresh subprocess replay".to_owned());
        }
        ProbeOutcome::CliOrIoError(code) => {
            return Err(format!(
                "minimization initial probe failed with CLI/IO error (exit code {code})"
            ));
        }
        ProbeOutcome::BudgetExpired => {
            return Err("minimization overall budget expired on initial probe".to_owned());
        }
    };

    let mut error: Option<String> = None;
    let mut shrink_budget_expired = false;
    let minimized = if Instant::now() < shrink_deadline {
        minimize_bytes_inner(
            bounded,
            max_evals,
            Some(shrink_deadline),
            false,
            |candidate| {
                if error.is_some() || shrink_budget_expired {
                    return false;
                }
                match run_probe_bounded(
                    build_command(&probe_path),
                    &probe_path,
                    candidate,
                    probe_timeout,
                    shrink_deadline,
                ) {
                    Ok(ProbeOutcome::Failed(sig)) => sig == expected_signature,
                    Ok(ProbeOutcome::Passed) => false,
                    Ok(ProbeOutcome::CliOrIoError(code)) => {
                        error = Some(format!(
                            "minimization probe failed with CLI/IO error (exit code {code})"
                        ));
                        false
                    }
                    Ok(ProbeOutcome::BudgetExpired) => {
                        shrink_budget_expired = true;
                        false
                    }
                    Err(err) => {
                        error = Some(err);
                        false
                    }
                }
            },
        )
    } else {
        bounded.to_vec()
    };

    if let Some(err) = error {
        return Err(err);
    }

    if Instant::now() >= overall_deadline {
        return Err(
            "minimized input final verification budget expired before fresh subprocess replay"
                .to_owned(),
        );
    }

    match run_probe_bounded(
        build_command(&probe_path),
        &probe_path,
        &minimized,
        probe_timeout,
        overall_deadline,
    )? {
        ProbeOutcome::Failed(sig) if sig == expected_signature => Ok(minimized),
        ProbeOutcome::BudgetExpired => Err(
            "minimized input final verification budget expired before confirming reproduction in fresh subprocess"
                .to_owned(),
        ),
        ProbeOutcome::Failed(_) => Err(
            "minimized input changed failure signature in fresh subprocess replay".to_owned(),
        ),
        ProbeOutcome::CliOrIoError(code) => Err(format!(
            "minimized input verification hit CLI/IO error (exit code {code})"
        )),
        ProbeOutcome::Passed => Err(
            "minimized input failed verification in fresh subprocess replay".to_owned(),
        ),
    }
}

fn run_probe_bounded(
    command: Command,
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

    match run_child_capture_stderr(command, poll_deadline)? {
        ChildStderrOutcome::Exited { status, stderr } => {
            if status.success() {
                return Ok(ProbeOutcome::Passed);
            }
            match status.code() {
                Some(code) if code == i32::from(EXIT_CODE_CLI_OR_IO_ERROR) => {
                    Ok(ProbeOutcome::CliOrIoError(code))
                }
                Some(code) if code == i32::from(EXIT_CODE_TIMEOUT) => {
                    Ok(ProbeOutcome::Failed(FailureSignature::TimedOut))
                }
                exit_code => Ok(ProbeOutcome::Failed(FailureSignature::TargetFailure {
                    exit_code,
                    signal: exit_signal(status),
                    error_class: extract_error_class(&stderr),
                })),
            }
        }
        ChildStderrOutcome::PollDeadlineReached => {
            if overall_deadline <= probe_deadline {
                Ok(ProbeOutcome::BudgetExpired)
            } else {
                Ok(ProbeOutcome::Failed(FailureSignature::TimedOut))
            }
        }
    }
}

fn extract_error_class(stderr: &str) -> Option<String> {
    let mut fallback = None;
    for line in stderr.lines() {
        let Some(pos) = line.find("class=") else {
            continue;
        };
        let token = line[pos + "class=".len()..]
            .split(char::is_whitespace)
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if token.is_none() {
            continue;
        }
        if line.contains("replay-one failed:") {
            return token;
        }
        if fallback.is_none() {
            fallback = token;
        }
    }
    fallback
}

#[cfg(unix)]
fn exit_signal(status: ExitStatus) -> Option<i32> {
    use std::os::unix::process::ExitStatusExt;
    status.signal()
}

#[cfg(not(unix))]
fn exit_signal(_status: ExitStatus) -> Option<i32> {
    None
}
