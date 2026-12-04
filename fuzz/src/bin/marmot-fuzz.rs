//! CLI for replaying synthetic corpora, running kill-bounded fuzz campaigns,
//! minimizing crash inputs out-of-process, and validating privacy constraints.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use fs_private::{create_dir_all_private, write_private};
use marmot_fuzz::minimize::{
    DEFAULT_MINIMIZE_MAX_EVALS, DEFAULT_MINIMIZE_MAX_SECS, DEFAULT_PROBE_TIMEOUT_SECS,
    minimize_with_subprocess,
};
use marmot_fuzz::privacy::{
    check_corpus_bytes, check_corpus_path, check_fixture_path, check_report_json,
};
use marmot_fuzz::runner::{
    FuzzConfig, ReplayOneOutcome, WorkerLaunchSpec, replay_corpus, run_fuzz_campaign,
    run_fuzz_worker, run_replay_one_bounded,
};
use marmot_fuzz::{
    EXIT_CODE_CLI_OR_IO_ERROR, EXIT_CODE_OK, EXIT_CODE_TARGET_FAILURE, EXIT_CODE_TIMEOUT,
    MAX_INPUT_BYTES, MAX_SECONDS_PER_TARGET, MAX_WORKERS, TargetId, install_sanitized_panic_hook,
    read_file_bounded,
};

#[derive(Parser)]
#[command(name = "marmot-fuzz", about = "Bounded parser fuzzing runner for MDK")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Replay checked-in synthetic seed and regression corpora.
    Replay {
        #[arg(long, default_value = "all")]
        target: String,
        #[arg(long)]
        corpus_dir: Option<PathBuf>,
        #[arg(long)]
        report_out: Option<PathBuf>,
    },
    /// Replay a single input file once and exit non-zero on panic/assertion or timeout.
    ReplayOne {
        #[arg(long)]
        target: String,
        #[arg(long)]
        input: PathBuf,
        /// Optional subprocess wall-clock cap; exceeded replays are killed and exit 124.
        #[arg(long)]
        timeout_seconds: Option<u64>,
    },
    /// Run a bounded deterministic mutating campaign against one target or all targets.
    Fuzz {
        #[arg(long, default_value = "all")]
        target: String,
        #[arg(long)]
        corpus_dir: Option<PathBuf>,
        #[arg(long)]
        artifact_dir: Option<PathBuf>,
        #[arg(long, default_value_t = 10_000)]
        iterations: u64,
        #[arg(long, default_value_t = 120)]
        max_seconds: u64,
        #[arg(long, default_value_t = MAX_WORKERS)]
        jobs: usize,
        #[arg(long, default_value_t = 1476)]
        seed: u64,
        #[arg(long)]
        report_out: Option<PathBuf>,
    },
    /// Internal worker subprocess executed by `marmot-fuzz fuzz`.
    #[command(hide = true)]
    FuzzWorker {
        #[arg(long)]
        target: String,
        #[arg(long)]
        corpus_dir: PathBuf,
        #[arg(long)]
        iterations: u64,
        #[arg(long)]
        soft_deadline_ms: u64,
        #[arg(long)]
        seed: u64,
        #[arg(long)]
        inflight_path: PathBuf,
        #[arg(long)]
        progress_path: PathBuf,
        #[arg(long)]
        result_path: PathBuf,
    },
    /// Minimize a failing input file via bounded fresh subprocess replays and verify privacy.
    Minimize {
        #[arg(long)]
        target: String,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value_t = DEFAULT_MINIMIZE_MAX_EVALS)]
        max_evals: usize,
        #[arg(long, default_value_t = DEFAULT_PROBE_TIMEOUT_SECS)]
        probe_timeout_seconds: u64,
        #[arg(long, default_value_t = DEFAULT_MINIMIZE_MAX_SECS)]
        max_seconds: u64,
    },
    /// Verify corpus files, fixture files, minimized reproducers, or report JSON pass privacy and bound checks.
    PrivacyCheck {
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long)]
        fixtures: Option<PathBuf>,
        #[arg(long)]
        report: Option<PathBuf>,
    },
}

fn default_corpus_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("corpus")
}

fn default_artifact_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("artifacts")
}

fn parse_targets(name: &str, report_out: Option<&Path>) -> Result<Vec<TargetId>, String> {
    if name == "all" {
        if report_out.is_some() {
            return Err(
                "--report-out cannot be combined with --target all; specify a single --target"
                    .to_owned(),
            );
        }
        Ok(TargetId::ALL.to_vec())
    } else {
        Ok(vec![name.parse::<TargetId>()?])
    }
}

fn write_sanitized_report(
    report: &impl serde::Serialize,
    report_out: Option<&Path>,
) -> Result<(), String> {
    let json =
        serde_json::to_string_pretty(report).map_err(|err| format!("serialize report: {err}"))?;
    check_report_json(&json).map_err(|errs| format!("sanitized report check failed: {errs:?}"))?;
    println!("{json}");
    if let Some(out_path) = report_out {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            create_dir_all_private(parent)
                .map_err(|err| format!("create report dir {}: {err}", parent.display()))?;
        }
        write_private(out_path, format!("{json}\n").as_bytes())
            .map_err(|err| format!("write report {}: {err}", out_path.display()))?;
    }
    Ok(())
}

fn run() -> Result<ExitCode, String> {
    let cli = Cli::parse();
    match cli.command {
        Command::Replay {
            target,
            corpus_dir,
            report_out,
        } => {
            let targets = parse_targets(&target, report_out.as_deref())?;
            let root = corpus_dir.unwrap_or_else(default_corpus_dir);
            let mut failed = false;
            for t in targets {
                let report = replay_corpus(t, &root)?;
                write_sanitized_report(&report, report_out.as_deref())?;
                if report.failure.is_some() {
                    failed = true;
                }
            }
            Ok(if failed {
                ExitCode::from(EXIT_CODE_TARGET_FAILURE)
            } else {
                ExitCode::from(EXIT_CODE_OK)
            })
        }
        Command::ReplayOne {
            target,
            input,
            timeout_seconds,
        } => {
            let target: TargetId = target.parse()?;
            if let Some(timeout_secs) = timeout_seconds {
                if timeout_secs == 0 {
                    return Err("--timeout-seconds must be >= 1".to_owned());
                }
                let _ = fs::File::open(&input)
                    .map_err(|err| format!("read input {}: {err}", input.display()))?;
                let bounded_secs = timeout_secs.clamp(1, MAX_SECONDS_PER_TARGET);
                let exe = std::env::current_exe()
                    .map_err(|err| format!("resolve current executable path: {err}"))?;
                let mut cmd = std::process::Command::new(exe);
                cmd.args(["replay-one", "--target", target.as_str(), "--input"])
                    .arg(&input);
                match run_replay_one_bounded(cmd, Duration::from_secs(bounded_secs))? {
                    ReplayOneOutcome::Passed => Ok(ExitCode::from(EXIT_CODE_OK)),
                    ReplayOneOutcome::TargetFailure { stderr, .. } => {
                        if !stderr.trim().is_empty() {
                            eprintln!("{}", stderr.trim_end());
                        }
                        Ok(ExitCode::from(EXIT_CODE_TARGET_FAILURE))
                    }
                    ReplayOneOutcome::TimedOut => {
                        eprintln!(
                            "replay-one timed out: target={} timeout_seconds={bounded_secs} class=timeout",
                            target.as_str()
                        );
                        Ok(ExitCode::from(EXIT_CODE_TIMEOUT))
                    }
                    ReplayOneOutcome::CliOrIoError { stderr, .. } => {
                        if !stderr.trim().is_empty() {
                            eprintln!("{}", stderr.trim_end());
                        }
                        Ok(ExitCode::from(EXIT_CODE_CLI_OR_IO_ERROR))
                    }
                }
            } else {
                let bytes = read_file_bounded(&input, MAX_INPUT_BYTES)
                    .map_err(|err| format!("read input {}: {err}", input.display()))?;
                match target.run_caught(&bytes) {
                    Ok(()) => Ok(ExitCode::from(EXIT_CODE_OK)),
                    Err(failure) => {
                        eprintln!(
                            "replay-one failed: target={} sha256={} len={} class={}",
                            target.as_str(),
                            failure.input_sha256,
                            failure.input_len,
                            failure.error_class
                        );
                        Ok(ExitCode::from(EXIT_CODE_TARGET_FAILURE))
                    }
                }
            }
        }
        Command::Fuzz {
            target,
            corpus_dir,
            artifact_dir,
            iterations,
            max_seconds,
            jobs,
            seed,
            report_out,
        } => {
            let targets = parse_targets(&target, report_out.as_deref())?;
            let corpus_dir = corpus_dir.unwrap_or_else(default_corpus_dir);
            let artifact_dir = artifact_dir.unwrap_or_else(default_artifact_dir);
            let clamped_seconds = max_seconds.clamp(1, MAX_SECONDS_PER_TARGET);
            let clamped_jobs = jobs.clamp(1, MAX_WORKERS);
            let mut failed = false;
            for (idx, t) in targets.iter().enumerate() {
                let cfg = FuzzConfig {
                    target: *t,
                    corpus_dir: corpus_dir.clone(),
                    artifact_dir: artifact_dir.clone(),
                    iterations,
                    max_seconds: clamped_seconds,
                    workers: clamped_jobs,
                    seed: seed.wrapping_add(idx as u64),
                };
                let (report, crash_path) = run_fuzz_campaign(&cfg)?;
                write_sanitized_report(&report, report_out.as_deref())?;
                if let Some(path) = crash_path {
                    eprintln!(
                        "crash artifact saved privately at {} (run fuzz/scripts/triage.sh {} {} <slug>)",
                        path.display(),
                        t.as_str(),
                        path.display()
                    );
                    failed = true;
                } else if report.failure.is_some() {
                    eprintln!(
                        "crash artifact withheld because candidate bytes failed privacy check (target={})",
                        t.as_str()
                    );
                    failed = true;
                }
            }
            Ok(if failed {
                ExitCode::from(EXIT_CODE_TARGET_FAILURE)
            } else {
                ExitCode::SUCCESS
            })
        }
        Command::FuzzWorker {
            target,
            corpus_dir,
            iterations,
            soft_deadline_ms,
            seed,
            inflight_path,
            progress_path,
            result_path,
        } => {
            let target: TargetId = target.parse()?;
            let ok = run_fuzz_worker(&WorkerLaunchSpec {
                target,
                corpus_dir,
                iterations,
                soft_deadline_ms,
                seed,
                inflight_path,
                progress_path,
                result_path,
            })?;
            Ok(if ok {
                ExitCode::from(EXIT_CODE_OK)
            } else {
                ExitCode::from(EXIT_CODE_TARGET_FAILURE)
            })
        }
        Command::Minimize {
            target,
            input,
            output,
            max_evals,
            probe_timeout_seconds,
            max_seconds,
        } => {
            let target: TargetId = target.parse()?;
            let bytes = read_file_bounded(&input, MAX_INPUT_BYTES)
                .map_err(|err| format!("read input {}: {err}", input.display()))?;
            let exe = std::env::current_exe()
                .map_err(|err| format!("resolve current executable path: {err}"))?;
            let probe_timeout =
                Duration::from_secs(probe_timeout_seconds.clamp(1, MAX_SECONDS_PER_TARGET));
            let max_duration = Duration::from_secs(max_seconds.clamp(1, MAX_SECONDS_PER_TARGET));
            let minimized = minimize_with_subprocess(
                &exe,
                target,
                &bytes,
                max_evals,
                probe_timeout,
                max_duration,
            )?;
            check_corpus_bytes(&minimized)
                .map_err(|errs| format!("minimized input failed privacy checks: {errs:?}"))?;
            if let Some(parent) = output.parent()
                && !parent.as_os_str().is_empty()
            {
                create_dir_all_private(parent)
                    .map_err(|err| format!("create output dir {}: {err}", parent.display()))?;
            }
            write_private(&output, &minimized)
                .map_err(|err| format!("write minimized output {}: {err}", output.display()))?;
            eprintln!(
                "minimized {} bytes -> {} bytes cleanly verified in fresh subprocess at {}",
                bytes.len(),
                minimized.len(),
                output.display()
            );
            Ok(ExitCode::SUCCESS)
        }
        Command::PrivacyCheck {
            path,
            fixtures,
            report,
        } => {
            if path.is_none() && fixtures.is_none() && report.is_none() {
                return Err(
                    "provide --path, --fixtures, and/or --report to privacy-check".to_owned(),
                );
            }
            let mut violations = Vec::new();
            let mut files_checked = 0_usize;
            if let Some(corpus_path) = path {
                match check_corpus_path(&corpus_path) {
                    Ok(count) => files_checked += count,
                    Err(errs) => violations.extend(errs),
                }
            }
            if let Some(fixtures_path) = fixtures {
                match check_fixture_path(&fixtures_path) {
                    Ok(count) => files_checked += count,
                    Err(errs) => violations.extend(errs),
                }
            }
            if let Some(report_path) = report {
                let bytes = read_file_bounded(&report_path, MAX_INPUT_BYTES + 1)
                    .map_err(|err| format!("read report {}: {err}", report_path.display()))?;
                if bytes.len() > MAX_INPUT_BYTES {
                    violations.push(format!(
                        "report exceeds MAX_INPUT_BYTES ({MAX_INPUT_BYTES}): {}",
                        report_path.display()
                    ));
                } else {
                    let raw = String::from_utf8(bytes)
                        .map_err(|err| format!("read report {}: {err}", report_path.display()))?;
                    if let Err(errs) = check_report_json(&raw) {
                        violations.extend(errs);
                    }
                }
            }
            if !violations.is_empty() {
                for issue in &violations {
                    eprintln!("privacy-check violation: {issue}");
                }
                return Ok(ExitCode::from(1));
            }
            println!("{{\"status\":\"ok\",\"files_checked\":{files_checked}}}");
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn main() -> ExitCode {
    install_sanitized_panic_hook();
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("marmot-fuzz error: {err}");
            ExitCode::from(EXIT_CODE_CLI_OR_IO_ERROR)
        }
    }
}
